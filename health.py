"""PC health for RamCapper: hardware readers, plain-language verdicts, CPU load test and the optional CPU temperature sensor.

Standard library + psutil only. Everything is read-only; nothing here needs administrator rights except the CPU temperature
sensor (PawnIO driver). The judge_* functions are pure so tools/test_health.py can check them without any hardware.
"""
import ctypes
import hashlib
import os
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import webbrowser
import xml.etree.ElementTree as ET
from ctypes import wintypes

import psutil

GOOD, WARN, BAD, UNKNOWN = "good", "warn", "bad", "unknown"
RANK = {UNKNOWN: 0, GOOD: 1, WARN: 2, BAD: 3}
NOWIN = 0x08000000
GB = 1024 ** 3
WATCH = 10          # seconds the check watches the CPU temperature

# set by the application
RES = os.path.dirname(os.path.abspath(__file__))   # folder that holds assets/
read_adapters = lambda: {}                         # luid -> {"name", "vram", "temp"}
on_result = lambda title, text: None               # called when a load test finishes
read_load = lambda: {}                             # luid -> utilisation %, from Windows' GPU counters


# ---------------------------------------------------------------- verdicts (pure)
def finding(level, text, expected="", action=""):
    return {"level": level, "text": text, "expected": expected, "action": action}


def tile(label, value, pct=None, level=None, note=""):
    """A headline reading on a card; pct (0-100) draws a meter, level colours it."""
    return {"label": label, "value": value, "pct": None if pct is None else max(0, min(100, pct)), "level": level, "note": note}


def card(cid, kind, title, metrics, findings, ok_text, measured=True, unknown_text="Can't measure this on this PC.", sub="", tiles=(),
         criteria=()):
    """criteria rows are (what is checked, when it is a Warning, when it is a Problem), for this particular part."""
    levels = [f["level"] for f in findings if f["level"] in (WARN, BAD)]
    if levels:
        status = max(levels, key=RANK.get)
        summary = next(f["text"] for f in findings if f["level"] == status)
    elif measured:
        status, summary = GOOD, ok_text
    else:
        status, summary = UNKNOWN, unknown_text
    tiles = [t for t in tiles if t["value"] not in (None, "")]
    shown = {t["label"] for t in tiles}
    return {"id": cid, "kind": kind, "title": title, "sub": sub, "status": status, "summary": summary, "tiles": tiles,
            "metrics": [[k, v] for k, v in metrics if v not in (None, "") and k not in shown], "findings": findings,
            "criteria": [list(r) for r in criteria]}


def over(value, warn, bad):
    return None if value is None else BAD if value >= bad else WARN if value >= warn else None


def temp_text(t):
    return None if t is None else f"{t:.0f} °C"


def judge_disk(d):
    f = []
    smart, nv = d.get("smart") or {}, d.get("nvme")
    raw = lambda i: smart[i][2] & 0xFFFFFFFF if i in smart else None
    if d.get("predict_fail"):
        f.append(finding(BAD, "The drive's own self-check predicts it is going to fail.", "No failure predicted", "Back up your files now and replace the drive."))
    metrics, tiles = [], []
    temp = d.get("temp")
    if nv:
        temp = nv["temp"]
        tiles.append(tile("Life used", f"{nv['used']} %", nv["used"], over(nv["used"], 80, 100)))
        metrics += [("Spare blocks", f"{nv['spare']} %"), ("Media errors", nv["media_errors"]), ("Power-on hours", nv["hours"]),
                    ("Unsafe shutdowns", nv["unsafe"])]
        if nv["critical"]:
            f.append(finding(BAD, f"The SSD raised a critical warning (code {nv['critical']}).", "No warnings", "Back up now and replace the drive."))
        if nv["spare"] < nv["spare_threshold"]:
            f.append(finding(BAD, f"Spare blocks are down to {nv['spare']} %.", f"At least {nv['spare_threshold']} %", "Replace the SSD."))
        lvl = over(nv["used"], 80, 100)
        if lvl:
            f.append(finding(lvl, f"The SSD has used {nv['used']} % of its rated life.", "Below 80 %", "Keep backups and plan a replacement."))
        if nv["media_errors"]:
            f.append(finding(WARN, f"The SSD recorded {nv['media_errors']} unrecoverable data errors.", "0", "Back up; if the number grows, replace the SSD."))
    elif smart:
        if 194 in smart or 190 in smart:
            temp = smart.get(194, smart.get(190))[2] & 0xFF
            if not 0 < temp < 120:                      # some vendors store something else here
                temp = None
        metrics += [("Reallocated sectors", raw(5)), ("Pending sectors", raw(197)), ("Uncorrectable sectors", raw(198)), ("Power-on hours", raw(9))]
        tiles.append(tile("Bad sectors", sum(raw(i) or 0 for i in (5, 197, 198)),
                          level=BAD if raw(197) or raw(198) else WARN if raw(5) else None))
        if raw(197) or raw(198):
            f.append(finding(BAD, f"The drive has unreadable sectors (pending {raw(197) or 0}, uncorrectable {raw(198) or 0}).", "0",
                             "Back up now and replace the drive."))
        if raw(5):
            f.append(finding(WARN, f"{raw(5)} bad sectors have been replaced by spares.", "0", "Back up regularly; replace the drive if the number grows."))
    warm, hot = (70, 80) if nv else (55, 65)            # NVMe SSDs are rated to run far warmer than hard disks
    lvl = over(temp, warm, hot)
    tiles.insert(0, tile("Temperature", temp_text(temp), temp, lvl))
    if lvl:
        f.append(finding(lvl, f"Drive temperature is {temp} °C.", f"Below {warm} °C", "Improve airflow; avoid blocking the vents."))
    for v in d.get("volumes", []):
        free = v["free"] / v["total"] * 100 if v["total"] else 100
        tiles.append(tile(f"Free on {v['letter']}", f"{v['free'] / GB:.0f} GB", 100 - free, WARN if free < 10 else None, f"{free:.0f} % free"))
        if free < 10:
            f.append(finding(WARN, f"Drive {v['letter']} has only {free:.0f} % free space.", "At least 10 % free", "Delete or move files (see the Storage page)."))
    if d.get("events"):
        f.append(finding(WARN, f"Windows logged {d['events']} read/write errors on this drive in the last 30 days.", "0",
                         "Back up, check the cable or connection, and watch whether the number grows."))
    measured = bool(nv or smart or d.get("predict_fail") is not None)
    sub = " · ".join(x for x in (d.get("bus"), f"{d['size'] / 1e9:.0f} GB" if d.get("size") else "") if x)
    # only what this drive actually reports is listed as checked
    crit = [("Drive predicts its own failure", "–", "Yes")] if d.get("predict_fail") is not None else []
    if nv or smart:
        crit.append(("Temperature", f"{warm} °C or more", f"{hot} °C or more"))
    if nv:
        crit += [("Rated life used", "80 % or more", "100 % or more"), ("Spare blocks", "–", f"Below {nv['spare_threshold']} %"),
                 ("Critical warning from the drive", "–", "Any"), ("Unrecoverable data errors", "1 or more", "–")]
    elif smart:
        if 5 in smart:
            crit.append(("Reallocated sectors", "1 or more", "–"))
        if 197 in smart or 198 in smart:
            crit.append(("Pending or uncorrectable sectors", "–", "1 or more"))
    if d.get("volumes"):
        crit.append(("Free space on each volume", "Under 10 %", "–"))
    crit.append(("Windows read/write errors, 30 days", "1 or more", "–"))
    return card(f"disk{d['number']}", "disk", d["name"], metrics, f, "No problems found.", measured,
                "This drive does not report health information.", sub, tiles, crit)


def cpu_limits(name="", vendor="", tjmax=None):
    """Temperature limits for one processor model, in °C: the chip's own maximum and the warn / bad / test-stop points.
    "by_design" chips are built to sit at their maximum under full load, so only going past it is a fault.
    shortcut: AMD maximums are per series (the chip can't be asked), add the model here when a series has an exception."""
    by_design = False
    if vendor == "GenuineIntel":
        limit = tjmax or 100                                    # read from the chip when the sensor driver is available
        by_design = bool(re.search(r"i[79]-1[234]\d{3}K", name))
    else:
        limit = 95
        m = re.search(r"Ryzen (?:\d )?(?:PRO )?(?:\d )?(\d{4})([A-Z0-9]*)", name)
        if "Threadripper" in name:
            limit = 68 if re.search(r"Threadripper (PRO )?[12]9", name) else 95
        elif "Ryzen AI" in name or re.search(r"Ryzen \d (PRO )?2\d\d\b", name):
            limit = 100
        elif m:
            model, suffix = int(m.group(1)), m.group(2)
            series, tens = model // 1000, model // 10 % 10
            if suffix.startswith(("H", "U")):                   # laptop chips
                if series in (3, 4):
                    limit = 105
                elif series == 5:
                    limit = 95 if model % 100 == 25 else 105
                elif series >= 7:
                    limit = 95 if series == 7 and tens in (2, 3) else 100
            elif series == 5:
                limit = 95 if suffix.startswith("G") or (model, suffix) == (5600, "X") else 90
            elif series in (7, 9):
                limit, by_design = 89 if series == 7 and "X3D" in suffix else 95, True
            elif (model, suffix) == (2700, "X"):
                limit = 85
    if by_design:
        warn, bad, stop = limit + 2, limit + 4, limit + 4
    else:
        warn = max(limit - 10, min(85, limit - 5))
        bad = max(limit - 3, min(90, limit))
        stop = bad + 1
    return {"limit": limit, "warn": warn, "bad": bad, "stop": stop, "by_design": by_design}


def judge_cpu(d):
    f = []
    temp, test = d.get("temp"), d.get("test")
    lim = d.get("limits") or cpu_limits()
    limit, warn, bad = lim["limit"], lim["warn"], lim["bad"]
    metrics = [("Maximum for this processor", None if temp is None else f"{limit} °C")]
    busy = (d.get("usage") or 0) >= 40
    light = (limit - 15, limit) if lim["by_design"] else (max(70, limit - 30), limit - 10)
    crit = [("Temperature while busy (40 % load or more)", f"{warn} °C or more", f"{bad} °C or more"),
            (f"Temperature at light load (stays that high for {WATCH} s)", f"Above {light[0]} °C", f"{light[1]} °C or more"),
            ("Load test: wrong calculation results", "–", "Any"),
            ("Load test: hottest temperature", f"{warn} °C or more", f"{bad} °C or more (test stops at {lim['stop']} °C)"),
            ("Load test: average speed, % of base clock", "Under 90 %", f"Under 70 % while {warn - 5} °C or hotter"),
            ("Windows hardware error log, 30 days", "Corrected errors", "Uncorrected errors")]
    if not busy:                                                # nearly idle: it should be well below its limit
        warn, bad = light
    low = d.get("temp_low")                                     # lowest reading while watched: at light load a brief spike isn't a fault
    judged = temp if busy or low is None else low
    now = None if judged is None else BAD if judged >= bad else WARN if (judged >= warn if busy else judged > warn) else None
    note = "not available" if temp is None else "" if low is None else f"lowest {low:.0f} °C in {WATCH} s"
    tiles = [tile("Temperature", "—" if temp is None else temp_text(temp), temp, now, note),
             tile("Load now", None if d.get("usage") is None else f"{d['usage']:.0f} %", d.get("usage")),
             tile("Speed now", None if d.get("perf") is None else f"{d['perf']:.0f} %", note="of base clock")]
    if now:
        text = (f"CPU temperature is {temp:.0f} °C under load." if busy else
                f"CPU temperature is {temp:.0f} °C at light load." if low is None else
                f"CPU temperature stayed at {low:.0f} °C or higher for {WATCH} seconds at light load.")
        f.append(finding(now, text, f"Below {warn} °C under load" if busy else f"{warn} °C or less at light load",
                         "Clean the vents and fan, use a hard flat surface or cooling pad, and consider new thermal paste."))
    hottest = max((t for t in (temp, test and test.get("max_temp")) if t is not None), default=None)
    if lim["by_design"] and hottest is not None and hottest >= limit - 7:
        f.append(finding("info", f"This processor is built to run up to {limit} °C under full load, so high readings are normal for it."))
    if d.get("whea_errors") or d.get("whea_warnings"):
        n = (d.get("whea_errors") or 0) + (d.get("whea_warnings") or 0)
        f.append(finding(BAD if d.get("whea_errors") else WARN, f"Windows recorded {n} hardware error(s) in the last 30 days.", "0",
                         "Remove any overclock, update the BIOS and chipset drivers; if they continue, have the hardware checked."))
    if test:
        metrics += [("Test length", f"{test['seconds'] / 60:.1f} min" + (" (stopped early)" if test.get("reason") != "finished" else "")),
                    ("Speed under load", None if test.get("avg_perf") is None else f"{test['avg_perf']:.0f} % of base (lowest {test['min_perf']:.0f} %)"),
                    ("Hottest in test", temp_text(test.get("max_temp"))), ("Wrong results", test.get("errors"))]
        if test.get("errors"):
            f.append(finding(BAD, f"The CPU produced {test['errors']} wrong calculation result(s).", "0",
                             "Remove any overclock or undervolt and update the BIOS; if it repeats the CPU or memory is faulty."))
        perf, peak = test.get("avg_perf"), test.get("max_temp")
        if perf is not None and perf < 90:
            hot = peak is not None and peak >= lim["warn"] - 5      # slow while cool (or unmeasured) points to power settings, not a fault
            f.append(finding(BAD if perf < 70 and hot else WARN, f"Under full load the CPU slowed to {perf:.0f} % of its base speed.", "100 % or more",
                             "Plug in the charger, pick a high-performance power mode and improve cooling; this is usually heat or power limits."))
        lvl = over(peak, lim["warn"], lim["bad"])
        if lvl or test.get("reason") == "temperature":
            f.append(finding(lvl or BAD, f"The CPU reached {peak or 0:.0f} °C in the load test.", f"Below {lim['warn']} °C",
                             "Clean the cooling system and replace the thermal paste."))
    measured = temp is not None or bool(test and test.get("seconds", 0) >= 60)
    ok = "Healthy under load." if test else "Temperature is normal. Run a load test for a full check."
    return card("cpu", "cpu", d.get("name") or "Processor", metrics, f, ok, measured, "Run the 5 minute test to check the CPU.",
                f"{d.get('cores')} cores · {d.get('threads')} threads", tiles, crit)


THERMAL_FLAGS = 0x8 | 0x20 | 0x40       # nvidia-smi: hardware slowdown, software thermal slowdown, hardware thermal slowdown
GPU_WARN, GPU_BAD, GPU_STOP = 83, 90, 92      # °C


def judge_gpu(d):
    f = []
    temp, test, nv = d.get("temp"), d.get("test"), d.get("nv") or {}
    if temp is None:
        temp = nv.get("temp")
    metrics = []
    clock = nv.get("clock") if nv.get("clock") and nv.get("clock_max") else None
    tiles = [tile("Temperature", "—" if temp is None else temp_text(temp), temp, over(temp, GPU_WARN, GPU_BAD), "not reported" if temp is None else ""),
             tile("Power", f"{nv['power']:.0f} W" if nv.get("power") is not None else None),
             tile("Clock", f"{clock:.0f} MHz" if clock else None, clock / nv["clock_max"] * 100 if clock else None,
                  note=f"of {nv['clock_max']:.0f}" if clock else "")]
    crit = [("Temperature", f"{GPU_WARN} °C or more", f"{GPU_BAD} °C or more")] if temp is not None else []
    if nv:
        crit.append(("Slowing itself down for heat or power", "Yes", "–"))
    crit += [("Display driver resets, 30 days", "–", "1 or more"), ("Load test: wrong images or crash", "–", "Any"),
             ("Load test: hottest temperature", f"{GPU_WARN} °C or more", f"{GPU_BAD} °C or more (test stops at {GPU_STOP} °C)")]
    lvl = over(temp, GPU_WARN, GPU_BAD)
    if lvl:
        f.append(finding(lvl, f"GPU temperature is {temp:.0f} °C.", f"Below {GPU_WARN} °C", "Clean the vents and fan and improve airflow."))
    if nv.get("flags", 0) & THERMAL_FLAGS:
        f.append(finding(WARN, "The graphics card is slowing itself down because of heat or power.", "No thermal slowdown", "Improve cooling."))
    if d.get("driver_resets"):
        f.append(finding(BAD, f"Windows had to reset the display driver {d['driver_resets']} time(s) in the last 30 days.", "0",
                         "Reinstall the graphics driver and remove any overclock; if it continues the card may be faulty."))
    if test and test.get("elsewhere"):
        f.append(finding("info", f"The last test ran on {test['elsewhere']}, not on this card: the browser chose that one.",
                         action="In Windows Settings > System > Display > Graphics, set Microsoft Edge to High performance (or Power saving "
                                "for the built-in card), restart the browser and test again."))
        test = None
    if test:
        metrics += [("Test length", f"{test['seconds'] / 60:.1f} min" + (" (stopped early)" if test.get("reason") != "finished" else "")),
                    ("Hottest in test", temp_text(test.get("max_temp"))), ("Wrong frames", test.get("errors"))]
        if test.get("errors") or test.get("lost"):
            f.append(finding(BAD, "The graphics card produced wrong images or crashed during the test.", "No errors",
                             "Update or reinstall the driver, remove any overclock; if it repeats the card is faulty."))
        lvl = over(test.get("max_temp"), GPU_WARN, GPU_BAD)
        if lvl or test.get("reason") == "temperature":
            f.append(finding(lvl or BAD, f"The graphics card reached {test.get('max_temp', 0):.0f} °C in the load test.", f"Below {GPU_WARN} °C",
                             "Clean the cooling system."))
        if test.get("throttled"):
            f.append(finding(WARN, "The graphics card slowed itself down during the test.", "No thermal slowdown", "Improve cooling."))
    measured = temp is not None or bool(test and test.get("seconds", 0) >= 60)
    return card(f"gpu{d['luid']}", "gpu", d["name"], metrics, f, "No problems found.", measured,
                "This graphics card does not report its temperature. A load test can still check it for errors.",
                f"{d['vram'] / GB:.1f} GB video memory" if d.get("vram") else "Graphics card", tiles, crit)


def judge_battery(d):
    f = []
    health = d["full"] / d["design"] * 100 if d.get("full") and d.get("design") else None
    metrics = [("Full charge", f"{d['full'] / 1000:.1f} Wh" if d.get("full") else None), ("When new", f"{d['design'] / 1000:.1f} Wh" if d.get("design") else None)]
    tiles = [tile("Capacity left", None if health is None else f"{min(health, 100):.0f} %", health,
                  BAD if health is not None and health < 50 else WARN if health is not None and health < 80 else None, "of new"),
             tile("Charge now", None if d.get("percent") is None else f"{d['percent']:.0f} %", d.get("percent")),
             tile("Charge cycles", d.get("cycles"))]
    if health is not None and health < 80:
        f.append(finding(BAD if health < 50 else WARN, f"The battery holds {health:.0f} % of what it did when new.", "80 % or more",
                         "Plan to replace the battery." if health >= 50 else "Replace the battery."))
    return card("battery", "battery", "Battery", metrics, f, "Battery capacity is good.", health is not None, "Windows did not report the battery capacity.",
                {True: "Plugged in", False: "On battery"}.get(d.get("plugged"), ""), tiles,
                [("Capacity left compared with new", "Under 80 %", "Under 50 %")])


def judge_gone(d):
    f = [finding(WARN, f"{d['count']} drive errors were logged for a drive that is not connected now (last on {d['last']}).", "0",
                 "If that was an external drive or USB stick, back it up and check its cable before using it again.")]
    return card("disk-gone", "log", "A drive no longer connected", [], f, "", sub="From the Windows event log",
                tiles=[tile("Errors (30 days)", d["count"], level=WARN), tile("Last error", d["last"])],
                criteria=[("Errors logged for a drive not connected now, 30 days", "1 or more", "–")])


def decode_tctl(raw, name=""):
    """AMD Zen SMN register 0x59800: bits 31:21 in 0.125 °C steps, minus 49 °C when the range bit (19) is set."""
    t = (raw >> 21) * 0.125
    if raw & 0x80000:
        t -= 49
    for models, offset in ((("1600X", "1700X", "1800X"), 20), (("2700X",), 10), (("Threadripper 19", "Threadripper 29"), 27)):
        if any(m in name for m in models):               # these report an inflated "control" temperature
            t -= offset
    return t


def decode_intel(target, package, core=0):
    """Intel MSRs 0x1A2, 0x1B1, 0x19C -> (temperature or None, the chip's maximum). Readings are degrees below that maximum."""
    tjmax = target >> 16 & 0xFF
    if not 60 <= tjmax <= 125:
        tjmax = 100
    if package:                                          # all zero means the register isn't there (old chips, virtual machines)
        return tjmax - (package >> 16 & 0x7F), tjmax
    if core & 0x80000000:                                # one core's reading, flagged valid
        return tjmax - (core >> 16 & 0x7F), tjmax
    return None, tjmax


def decode_nvme(b):
    """NVMe health log page -> dict, or None when the bytes aren't a believable log (some RAID drivers answer with filler)."""
    if len(b) < 192:
        return None
    n = lambda a: int.from_bytes(b[a:a + 16], "little")
    temp = int.from_bytes(b[1:3], "little") - 273
    if not -20 <= temp <= 120 or b[3] > 100 or b[4] > 100:
        return None
    return {"critical": b[0], "temp": temp, "spare": b[3], "spare_threshold": b[4], "used": b[5], "hours": n(128), "unsafe": n(144),
            "media_errors": n(160)}


def parse_smart(table):
    """The 512-byte ATA SMART table: 30 entries of 12 bytes after a 2-byte version -> {id: (current, worst, raw)}."""
    out = {}
    for i in range(30):
        e = table[2 + i * 12:14 + i * 12]
        if len(e) == 12 and e[0]:
            out[e[0]] = (e[3], e[4], int.from_bytes(e[5:11], "little"))
    return out


def parse_events(xml_text):
    """wevtutil /f:xml output -> [{"id", "level", "time", "data"}]."""
    ns = "{http://schemas.microsoft.com/win/2004/08/events/event}"
    out = []
    for ev in ET.fromstring("<r>" + xml_text + "</r>").iter(ns + "Event"):
        s = ev.find(ns + "System")
        out.append({"id": int(s.findtext(ns + "EventID") or 0), "level": int(s.findtext(ns + "Level") or 0),
                    "time": (s.find(ns + "TimeCreated").get("SystemTime") or "")[:10],
                    "data": " ".join((x.text or "") for x in ev.iter(ns + "Data"))})
    return out


# ---------------------------------------------------------------- readers
_cache = {}


def cached(key, seconds, fn):
    t, v = _cache.get(key, (0, None))
    if time.time() - t > seconds:
        v = fn()
        _cache[key] = (time.time(), v)
    return v


def events(provider, ids=(), days=30):
    """System log events of one provider, newest first (capped at 1000). None when the log can't be read."""
    cond = f"Provider[@Name='{provider}'] and TimeCreated[timediff(@SystemTime) <= {days * 86400000}]"
    if ids:
        cond += " and (" + " or ".join(f"EventID={i}" for i in ids) + ")"
    try:
        r = subprocess.run(["wevtutil", "qe", "System", f"/q:*[System[{cond}]]", "/c:1000", "/rd:true", "/f:xml"],
                           capture_output=True, timeout=30, creationflags=NOWIN)
        return parse_events(r.stdout.decode("utf-8", "replace")) if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError, ET.ParseError):
        return None


_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_k32.CreateFileW.restype = wintypes.HANDLE
_k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
_k32.DeviceIoControl.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                                 ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_k32.CreateMutexW.restype = wintypes.HANDLE
_k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
_k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_k32.ReleaseMutex.argtypes = [wintypes.HANDLE]
_k32.GetCurrentThread.restype = wintypes.HANDLE
_k32.SetThreadPriority.argtypes = [wintypes.HANDLE, ctypes.c_int]


def _open(path):
    h = _k32.CreateFileW(path, 0, 3, None, 3, 0, None)      # zero access: query-only, works without administrator rights
    return None if h in (None, wintypes.HANDLE(-1).value) else h


def _ioctl(h, code, inbuf, outsize):
    out = ctypes.create_string_buffer(outsize)
    got = wintypes.DWORD()
    ok = _k32.DeviceIoControl(h, code, inbuf, len(inbuf) if inbuf else 0, out, outsize, ctypes.byref(got), None)
    return out.raw[:got.value] if ok else None


def read_disks():
    volumes = {}
    for part in psutil.disk_partitions(all=False):
        letter = part.device[:2]
        target = ctypes.create_unicode_buffer(256)
        _k32.QueryDosDeviceW(letter, target, 256)
        if not target.value.startswith("\\Device\\HarddiskVolume"):    # skip virtual drives (cloud storage, mapped folders)
            continue
        h = _open(r"\\.\%s" % letter)
        if not h:
            continue
        ext = _ioctl(h, 0x00560000, None, 256)               # which physical disk holds the volume (virtual drives have none)
        _k32.CloseHandle(h)
        try:
            u = psutil.disk_usage(part.mountpoint)
        except OSError:
            continue
        if ext and len(ext) >= 12:
            volumes.setdefault(struct.unpack_from("<I", ext, 8)[0], []).append({"letter": letter, "free": u.free, "total": u.total})
    disks = []
    for n in range(32):
        h = _open(r"\\.\PhysicalDrive%d" % n)
        if not h:
            continue
        d = {"number": n, "name": f"Disk {n}", "bus": "", "size": 0, "volumes": volumes.get(n, []), "smart": None, "nvme": None,
             "predict_fail": None, "temp": None}
        try:
            _read_disk(h, d)
        except Exception:       # an odd device keeps its card with whatever was read, instead of hiding every drive
            pass
        finally:
            _k32.CloseHandle(h)
        if d["bus"] in ("USB", "SD card") and not d["size"] and not d["volumes"]:
            continue            # an empty card reader slot
        disks.append(d)
    return disks


def _read_disk(h, d):
    buses = {3: "ATA", 7: "USB", 8: "RAID", 10: "SAS", 11: "SATA", 12: "SD card", 17: "NVMe"}
    desc = _ioctl(h, 0x002D1400, struct.pack("<III", 0, 0, 0), 1024)      # device descriptor
    if desc and len(desc) > 32:
        def text(off):
            o = struct.unpack_from("<I", desc, off)[0]
            return desc[o:desc.find(b"\0", o)].decode("ascii", "replace").strip() if 0 < o < len(desc) else ""
        d["name"] = " ".join(x for x in (text(12), text(16)) if x) or d["name"]
        d["bus"] = buses.get(struct.unpack_from("<I", desc, 28)[0], "")
    geo = _ioctl(h, 0x000700A0, None, 256)                                # drive geometry (size at offset 24)
    if geo and len(geo) >= 32:
        d["size"] = struct.unpack_from("<q", geo, 24)[0]
    if d["bus"] in ("NVMe", "RAID", ""):          # Intel RST / VMD laptops present their NVMe SSD as RAID
        q = struct.pack("<II", 50, 0) + struct.pack("<IIIIII", 3, 2, 2, 0, 40, 512) + bytes(16) + bytes(512)   # NVMe log page 2 (health)
        r = _ioctl(h, 0x002D1400, q, len(q))
        if r:
            d["nvme"] = decode_nvme(r[48:])
    pf = _ioctl(h, 0x002D1100, None, 516)                                 # failure prediction (+ SMART table on SATA)
    if pf and len(pf) >= 4:
        d["predict_fail"] = bool(struct.unpack_from("<I", pf)[0])
        if d["bus"] in ("SATA", "ATA", "RAID", "") and not d["nvme"]:
            smart = parse_smart(pf[4:])
            if d["bus"] in ("SATA", "ATA") or any(i in smart for i in (5, 9, 194)):     # behind other drivers: only a believable table
                d["smart"] = smart or None


def disk_events(numbers, letters):
    """Count drive errors per disk number; errors for numbers that no longer exist are returned separately."""
    evs = (events("disk", (7, 51, 153)) or []) + (events("Microsoft-Windows-Ntfs", (55,)) or [])
    per, gone, last = {}, 0, ""
    for e in evs:
        m = re.search(r"Harddisk(\d+)", e["data"])
        n = int(m.group(1)) if m else None
        if n is None:
            lm = re.search(r"\b([A-Z]:)", e["data"])
            n = letters.get(lm.group(1)) if lm else None
        if n in numbers:
            per[n] = per.get(n, 0) + 1
        else:
            gone, last = gone + 1, max(last, e["time"])
    return per, ({"count": f"{gone}+" if gone >= 1000 else gone, "last": last} if gone else None)


def nvidia():
    """name -> readings from nvidia-smi (installed with the NVIDIA driver)."""
    exe = shutil.which("nvidia-smi") or os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "nvidia-smi.exe")
    if not os.path.exists(exe):
        return {}
    for reasons in ("clocks_event_reasons.active", "clocks_throttle_reasons.active"):      # renamed in newer drivers
        try:
            r = subprocess.run([exe, f"--query-gpu=name,temperature.gpu,power.draw,clocks.sm,clocks.max.sm,{reasons}", "--format=csv,noheader,nounits"],
                               capture_output=True, text=True, timeout=10, creationflags=NOWIN)
        except (OSError, subprocess.SubprocessError):
            return {}
        if r.returncode == 0:
            def num(x):
                try:
                    return float(x)
                except ValueError:
                    return None
            out = {}
            for line in r.stdout.strip().splitlines():
                p = [x.strip() for x in line.split(",")]
                if len(p) == 6:
                    out[p[0]] = {"temp": num(p[1]), "power": num(p[2]), "clock": num(p[3]), "clock_max": num(p[4]),
                                 "flags": int(p[5], 16) if p[5].startswith("0x") else 0}
            return out
    return {}


def parse_battery_report(path):
    root = ET.parse(path).getroot()
    ns = root.tag[:root.tag.find("}") + 1]
    total = {"design": 0, "full": 0, "cycles": None}
    for b in root.iter(ns + "Battery"):
        total["design"] += int(b.findtext(ns + "DesignCapacity") or 0)
        total["full"] += int(b.findtext(ns + "FullChargeCapacity") or 0)
        c = b.findtext(ns + "CycleCount")
        if c and c.isdigit() and int(c):
            total["cycles"] = int(c)
    return total


def battery_report():
    path = os.path.join(tempfile.gettempdir(), f"ramcapper-battery-{os.getpid()}.xml")
    try:
        r = subprocess.run(["powercfg", "/batteryreport", "/xml", "/output", path], capture_output=True, timeout=60, creationflags=NOWIN)
        return parse_battery_report(path) if r.returncode == 0 else {}
    except (OSError, subprocess.SubprocessError, ET.ParseError, ValueError):
        return {}
    finally:
        if os.path.exists(path):
            os.remove(path)


class PerfCounter:
    """One Windows performance counter, not capped at 100 (CPU speed goes above base clock when boosting)."""

    def __init__(self, path=r"\Processor Information(_Total)\% Processor Performance"):
        self.pdh = ctypes.WinDLL("pdh")
        pv = ctypes.c_void_p
        self.pdh.PdhOpenQueryW.argtypes = [wintypes.LPCWSTR, pv, ctypes.POINTER(pv)]
        self.pdh.PdhAddEnglishCounterW.argtypes = [pv, wintypes.LPCWSTR, pv, ctypes.POINTER(pv)]
        self.pdh.PdhCollectQueryData.argtypes = [pv]
        self.pdh.PdhCloseQuery.argtypes = [pv]
        self.pdh.PdhGetFormattedCounterValue.argtypes = [pv, wintypes.DWORD, pv, pv]
        self.q, self.c = pv(), pv()
        self.ok = not self.pdh.PdhOpenQueryW(None, None, ctypes.byref(self.q)) and \
            not self.pdh.PdhAddEnglishCounterW(self.q, path, None, ctypes.byref(self.c))
        if self.ok:
            self.pdh.PdhCollectQueryData(self.q)

    def read(self):
        class Val(ctypes.Structure):
            _fields_ = [("status", wintypes.DWORD), ("v", ctypes.c_double)]
        val = Val()
        if not self.ok or self.pdh.PdhCollectQueryData(self.q) or \
                self.pdh.PdhGetFormattedCounterValue(self.c, 0x200 | 0x8000, None, ctypes.byref(val)):
            return None
        return val.v

    def close(self):
        if self.ok:
            self.pdh.PdhCloseQuery(self.q)
            self.ok = False


def cpu_info():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as k:
            name = winreg.QueryValueEx(k, "ProcessorNameString")[0].strip()
            ident = winreg.QueryValueEx(k, "Identifier")[0]
            vendor = winreg.QueryValueEx(k, "VendorIdentifier")[0]
    except OSError:
        return {"name": "Processor", "family": 0, "vendor": ""}
    m = re.search(r"Family (\d+)", ident)
    return {"name": name, "family": int(m.group(1)) if m else 0, "vendor": vendor}


# ---------------------------------------------------------------- CPU temperature (PawnIO driver, AMD Zen and Intel)
class CpuSensor:
    """Reads the processor's temperature register through the signed PawnIO driver and its signed modules. Read functions only."""
    MODULES = {"amd": "AMDFamily17.bin", "intel": "IntelMSR.bin"}
    handle = None
    mutex = None
    lib = None
    tjmax = None          # the maximum an Intel chip reports for itself
    lock = threading.Lock()

    def library(self):
        return os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "PawnIO", "PawnIOLib.dll")

    def kind(self):
        i = cpu_info()
        if i["vendor"] == "AuthenticAMD" and 0x17 <= i["family"] <= 0x1A:
            return "amd"
        return "intel" if i["vendor"] == "GenuineIntel" and i["family"] >= 6 else None

    def limits(self):
        i = cpu_info()
        return cpu_limits(i["name"], i["vendor"], self.tjmax)

    def _open(self, kind):
        with open(os.path.join(RES, "assets", "pawnio", self.MODULES[kind]), "rb") as fh:
            blob = fh.read()
        lib = ctypes.WinDLL(self.library())
        pu64 = ctypes.POINTER(ctypes.c_ulonglong)
        for fn, args in (("pawnio_open", [ctypes.POINTER(wintypes.HANDLE)]), ("pawnio_load", [wintypes.HANDLE, ctypes.c_char_p, ctypes.c_size_t]),
                         ("pawnio_execute", [wintypes.HANDLE, ctypes.c_char_p, pu64, ctypes.c_size_t, pu64, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]),
                         ("pawnio_close", [wintypes.HANDLE])):
            f = getattr(lib, fn)
            f.argtypes, f.restype = args, ctypes.c_long
        h = wintypes.HANDLE()
        hr = lib.pawnio_open(ctypes.byref(h))
        if hr < 0:
            raise (PermissionError if hr & 0xFFFF == 5 else OSError)(f"open failed 0x{hr & 0xFFFFFFFF:08X}")
        hr = lib.pawnio_load(h, blob, len(blob))
        if hr < 0:
            lib.pawnio_close(h)
            raise OSError(f"module load failed 0x{hr & 0xFFFFFFFF:08X}")
        self.lib, self.handle = lib, h
        if kind == "amd":
            self.mutex = _k32.CreateMutexW(None, False, r"Global\Access_PCI")      # shared with other monitoring tools

    def _call(self, function, value):
        """One module read: the value, or None when the module refuses or the register doesn't exist."""
        inp, out, n = (ctypes.c_ulonglong * 1)(value), (ctypes.c_ulonglong * 1)(), ctypes.c_size_t()
        return out[0] if self.lib.pawnio_execute(self.handle, function, inp, 1, out, 1, ctypes.byref(n)) >= 0 else None

    def read(self):
        """(temperature or None, status): ok | unsupported | missing | admin | error."""
        kind = self.kind()
        if not kind:
            return None, "unsupported"
        if not os.path.exists(self.library()):
            return None, "missing"
        with self.lock:
            try:
                if self.handle is None:
                    self._open(kind)
                if kind == "intel":
                    target, package, core = (self._call(b"ioctl_read_msr", r) or 0 for r in (0x1A2, 0x1B1, 0x19C))
                    t, self.tjmax = decode_intel(target, package, core)
                else:
                    if self.mutex and _k32.WaitForSingleObject(self.mutex, 200) not in (0, 0x80):
                        return None, "error"
                    try:
                        raw = self._call(b"ioctl_read_smn", 0x00059800)
                    finally:
                        if self.mutex:
                            _k32.ReleaseMutex(self.mutex)
                    t = None if raw is None else decode_tctl(raw, cpu_info()["name"])
                return (t, "ok") if t is not None and -20 < t < 130 else (None, "error")
            except PermissionError:
                return None, "admin"
            except (OSError, AttributeError):
                return None, "error"


SENSOR = CpuSensor()


def install_driver():
    """Start the official PawnIO installer through winget in a visible window (only ever on the user's click)."""
    if shutil.which("winget"):
        subprocess.Popen(["cmd", "/c", "winget install --id namazso.PawnIO -e --source winget & pause"], creationflags=0x00000010)
        return "winget"
    webbrowser.open("https://pawnio.eu")
    return "web"


def busiest(loads, least=30):
    """The adapter with the highest average utilisation over the samples, or None if none was really loaded."""
    total = {}
    for sample in loads:
        for luid, u in sample.items():
            total[luid] = total.get(luid, 0) + u / len(loads)
    best = max(total, key=total.get, default=None)
    return best if best and total[best] >= least else None


# ---------------------------------------------------------------- load tests
class Test:
    """One load test at a time. The CPU load runs here; the GPU load runs in the Health page (WebGL) while this watches."""
    lock = threading.Lock()
    state = None          # dict while a test runs
    results = {}          # "cpu" / "gpu<luid>" -> result of the last test
    last = ""             # one-line outcome of the last finished test

    @classmethod
    def start(cls, kind, seconds, target=None):
        if kind not in ("cpu", "gpu"):
            raise ValueError("Unknown test.")
        bat = psutil.sensors_battery()
        if bat is not None and bat.power_plugged is False:
            raise ValueError("Plug in the charger first: a load test on battery gives wrong results and drains it.")
        with cls.lock:
            if cls.state:
                raise ValueError("A test is already running.")
            cls.state = {"kind": kind, "seconds": max(5.0, min(float(seconds), 600.0)), "started": time.time(), "poll": time.time(),
                         "stop": None, "errors": 0, "lost": 0, "samples": [], "throttled": False, "target": target}
        threading.Thread(target=cls._run, args=(cls.state,), daemon=True).start()

    @classmethod
    def stop(cls, reason="stopped"):
        s = cls.state
        if s and not s["stop"]:
            s["stop"] = reason

    @classmethod
    def poll(cls):
        s = cls.state
        if not s:
            return {"running": False, "last": cls.last}
        s["poll"] = time.time()
        sample = s["samples"][-1] if s["samples"] else {}
        return {"running": True, "kind": s["kind"], "elapsed": time.time() - s["started"], "seconds": s["seconds"], "stop": s["stop"],
                "errors": s["errors"], "sample": sample}

    @classmethod
    def gpu_report(cls, body):
        s = cls.state
        if s and s["kind"] == "gpu":
            s["errors"] = max(s["errors"], int(body.get("errors", 0)))
            s["lost"] = max(s["lost"], int(body.get("lost", 0)))
            s["poll"] = time.time()

    @staticmethod
    def _work():
        # runs ~0.1 s without Python's lock, so the app's other threads cannot starve the load threads
        return hashlib.pbkdf2_hmac("sha256", b"ramcapper", b"health", 200000)

    @classmethod
    def _burn(cls, s, reference):
        _k32.SetThreadPriority(_k32.GetCurrentThread(), -1)          # below normal, so the PC and this page stay responsive
        while not s["stop"]:
            if cls._work() != reference:
                s["errors"] += 1

    @classmethod
    def _run(cls, s):
        workers, perf = [], None
        try:
            if s["kind"] == "cpu":
                reference = cls._work()
                perf = PerfCounter()
                psutil.cpu_percent(None)
                workers = [threading.Thread(target=cls._burn, args=(s, reference), daemon=True) for _ in range(os.cpu_count() or 1)]
                for w in workers:
                    w.start()
            while not s["stop"]:
                time.sleep(2)
                now = time.time()
                if s["kind"] == "cpu":
                    temp = SENSOR.read()[0]
                    sample = {"t": now - s["started"], "temp": temp, "perf": perf.read(), "usage": psutil.cpu_percent(None)}
                    limit = SENSOR.limits()["stop"]
                else:
                    temps = {l: a.get("temp") for l, a in read_adapters().items()}
                    nv = nvidia()
                    temps_nv = [v["temp"] for v in nv.values() if v["temp"] is not None]
                    temp = max([t for t in temps.values() if t] + temps_nv, default=None)
                    s["throttled"] = s["throttled"] or any(v["flags"] & THERMAL_FLAGS for v in nv.values())
                    load = read_load()
                    busy = busiest([load])
                    sample = {"t": now - s["started"], "temp": temp, "temps": temps, "load": load,
                              "card": read_adapters().get(busy, {}).get("name")}
                    limit = GPU_STOP
                s["samples"].append(sample)
                bat = psutil.sensors_battery()
                if temp is not None and temp >= limit:
                    s["stop"] = "temperature"
                elif bat is not None and bat.power_plugged is False:
                    s["stop"] = "unplugged"
                elif now - s["poll"] > 30:
                    s["stop"] = "page closed"
                elif now - s["started"] >= s["seconds"]:
                    s["stop"] = "finished"
        except Exception as e:
            s["stop"] = f"error: {e}"
        finally:
            s["stop"] = s["stop"] or "stopped"
            for w in workers:
                w.join(timeout=5)
            if perf:
                perf.close()
            cls._finish(s)

    @classmethod
    def _finish(cls, s):
        elapsed = time.time() - s["started"]
        after = [x for x in s["samples"] if x["t"] >= 10] or s["samples"]          # skip the first seconds of ramp-up
        temps = [x["temp"] for x in s["samples"] if x.get("temp") is not None]
        res = {"seconds": elapsed, "reason": s["stop"], "errors": s["errors"], "max_temp": max(temps, default=None)}
        if s["kind"] == "cpu":
            perfs = [x["perf"] for x in after if x.get("perf") is not None]
            res.update(avg_perf=sum(perfs) / len(perfs) if perfs else None, min_perf=min(perfs, default=None))
            cls.results["cpu"] = res
        else:
            res.update(lost=s["lost"], throttled=s["throttled"])
            # which card was tested is measured, not asked: the browser's own answer can name a card that stays idle
            luid = busiest([x.get("load", {}) for x in after])
            name = read_adapters().get(luid, {}).get("name")
            if luid:
                own = [x["temps"][luid] for x in s["samples"] if x.get("temps", {}).get(luid)]
                res["max_temp"] = max(own, default=None)
                cls.results["gpu" + luid] = res
                if s["target"] and s["target"] != luid:
                    cls.results["gpu" + s["target"]] = {"elsewhere": name}
        verdict = "errors found" if res["errors"] or res.get("lost") else "no errors"
        text = (f"{elapsed / 60:.1f} min, {verdict}" + (f", hottest {res['max_temp']:.0f} °C" if res["max_temp"] else "")
                + (f" ({res['reason']})" if res["reason"] != "finished" else ""))
        if s["kind"] == "gpu":
            text = (f"on {name}: " if name else "no graphics card was kept busy: ") + text
        cls.last = f"{s['kind'].upper()} test: {text}"
        cls.state = None
        on_result(f"{s['kind'].upper()} test", text)


# ---------------------------------------------------------------- the check
running = {"since": 0.0, "expected": None, "step": ""}     # the check in progress; expected = seconds it should take, once known


def check_progress():
    """For the page's progress bar: how far the check is, judged by the clock so it keeps moving, and what it is doing."""
    r = dict(running)
    if r["step"] == "Done":
        return {"done": 1.0, "step": "Done"}
    done = min(0.95, (time.time() - r["since"]) / r["expected"]) if r["expected"] else 0.0
    return {"done": done, "step": r["step"]}


def check():
    cards, sensor = [], ""
    running.update(since=time.time(), expected=None, step="Reading the processor")

    def section(kind, title, build):
        try:
            cards.extend(build())
        except Exception as e:      # an unusual PC must not lose the whole page to one reading
            cards.append(card(f"{kind}-error", kind, title, [("Reason", f"{type(e).__name__}: {e}")], [], "", False,
                              "This check failed on this PC."))

    def processor():
        nonlocal sensor
        info = cpu_info()
        pc = PerfCounter()
        temp, sensor = SENSOR.read()
        temps, loads = [temp], []
        # the reading jumps with every brief spike and fades slowly, so watch it for a while; without a sensor don't make anyone wait
        # typical seconds: the temperature watch, about 1 for drives and graphics, 3 for a battery report that isn't cached
        report = psutil.sensors_battery() is not None and time.time() - _cache.get("battery", (0, None))[0] > 600
        running["expected"] = (WATCH if temp is not None else 0.5) + 1 + (3 if report else 0)
        for second in range(WATCH if temp is not None else 0):
            running["step"] = f"Watching the processor temperature: {WATCH - second} s left"
            loads.append(psutil.cpu_percent(1))
            temps.append(SENSOR.read()[0])
        usage = sum(loads) / len(loads) if loads else psutil.cpu_percent(0.5)
        perf = pc.read()
        pc.close()
        temps = [t for t in temps if t is not None]
        whea = cached("whea", 300, lambda: events("Microsoft-Windows-WHEA-Logger"))
        return [judge_cpu({"name": info["name"], "cores": psutil.cpu_count(False), "threads": psutil.cpu_count(), "usage": usage, "perf": perf,
                           "temp": temps[-1] if temps else None, "temp_low": min(temps) if len(temps) > 1 else None,
                           "limits": SENSOR.limits(), "whea_errors": sum(1 for e in whea or [] if e["level"] in (1, 2)),
                           "whea_warnings": sum(1 for e in whea or [] if e["level"] == 3), "test": Test.results.get("cpu")})]

    def storage():
        running["step"] = "Checking the drives"
        disks = read_disks()
        letters = {v["letter"]: d["number"] for d in disks for v in d["volumes"]}
        per, gone = cached("diskev", 300, lambda: disk_events({d["number"] for d in disks}, letters))
        for d in disks:
            section("disk", d["name"], lambda d=d: [judge_disk(dict(d, events=per.get(d["number"], 0)))])
        return [judge_gone(gone)] if gone else []

    def graphics():
        running["step"] = "Checking the graphics cards"
        resets =cached("tdr", 300, lambda: events("Display", (4101,)))
        nv = nvidia()
        return [judge_gpu({"luid": luid, "name": a["name"], "vram": a.get("vram"), "temp": a.get("temp"), "nv": nv.get(a["name"]),
                           "driver_resets": len(resets or []), "test": Test.results.get("gpu" + luid)})
                for luid, a in read_adapters().items() if "basic render" not in a["name"].lower()]

    def power():
        bat = psutil.sensors_battery()
        if bat is None:
            return []
        running["step"] = "Checking the battery"
        rep = cached("battery", 600, battery_report)
        return [judge_battery({"percent": bat.percent, "plugged": bat.power_plugged, **rep})]

    # the processor comes first: the other checks are work of their own and would heat it up before it is measured
    section("cpu", "Processor", processor)
    section("disk", "Drives", storage)
    section("gpu", "Graphics", graphics)
    section("battery", "Battery", power)
    running["step"] = "Done"
    overall = max((c["status"] for c in cards), key=RANK.get, default=UNKNOWN)
    return {"checked": time.time(), "overall": overall, "cards": cards, "sensor": sensor}
