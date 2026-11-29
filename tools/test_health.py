"""Self-check for health.py: verdicts, decoders and parsers with fixed inputs (no hardware needed).  python tools/test_health.py"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import health as h  # noqa: E402

# temperature register: bits 31:21 in 0.125 degree steps, bit 19 = 49 degree offset
assert h.decode_tctl(400 << 21) == 50.0
assert h.decode_tctl((792 << 21) | 0x80000) == 50.0
assert h.decode_tctl(560 << 21, "AMD Ryzen 7 2700X Eight-Core Processor") == 60.0

# SMART table: entry = id, flags(2), current, worst, raw(6), reserved
table = bytes(2) + bytes([5, 0, 0, 100, 100, 3, 0, 0, 0, 0, 0, 0]) + bytes([194, 0, 0, 27, 50, 27, 0, 0, 0, 9, 0, 0])
table += bytes(512 - len(table))
smart = h.parse_smart(table)
assert smart[5] == (100, 100, 3) and smart[194][2] & 0xFF == 27

disk = {"number": 0, "name": "x", "bus": "SATA", "size": 5e11, "volumes": [], "nvme": None, "predict_fail": False, "events": 0}
assert h.judge_disk(dict(disk, smart={5: (100, 100, 0), 194: (30, 50, 30)}))["status"] == "good"
assert h.judge_disk(dict(disk, smart={5: (100, 100, 3)}))["status"] == "warn"
assert h.judge_disk(dict(disk, smart={197: (100, 100, 1)}))["status"] == "bad"
assert h.judge_disk(dict(disk, smart=None, predict_fail=None))["status"] == "unknown"
assert h.judge_disk(dict(disk, smart=None, predict_fail=True))["status"] == "bad"
nv = {"critical": 0, "temp": 40, "spare": 100, "spare_threshold": 10, "used": 17, "hours": 1, "unsafe": 0, "media_errors": 0}
assert h.judge_disk(dict(disk, smart=None, nvme=nv))["status"] == "good"
assert h.judge_disk(dict(disk, smart=None, nvme=dict(nv, used=85)))["status"] == "warn"
assert h.judge_disk(dict(disk, smart=None, nvme=dict(nv, spare=5)))["status"] == "bad"
full = dict(disk, smart=None, nvme=nv, volumes=[{"letter": "C:", "free": 1, "total": 100}])
assert h.judge_disk(full)["status"] == "warn"

cpu = {"name": "c", "cores": 8, "threads": 16, "usage": 5, "perf": 110, "temp": None}
assert h.judge_cpu(cpu)["status"] == "unknown"
assert h.judge_cpu(dict(cpu, temp=50))["status"] == "good"
assert h.judge_cpu(dict(cpu, temp=76))["status"] == "warn"
assert h.judge_cpu(dict(cpu, temp=70))["status"] == "good"
assert h.judge_cpu(dict(cpu, temp=76, usage=90))["status"] == "good"
assert h.judge_cpu(dict(cpu, temp=96, usage=90))["status"] == "bad"
run = {"seconds": 300, "reason": "finished", "errors": 0, "avg_perf": 110, "min_perf": 100, "max_temp": None}
assert h.judge_cpu(dict(cpu, test=run))["status"] == "good"
assert h.judge_cpu(dict(cpu, test=dict(run, avg_perf=80)))["status"] == "warn"
assert h.judge_cpu(dict(cpu, test=dict(run, avg_perf=60, max_temp=60)))["status"] == "warn"     # slow but cool: power settings
assert h.judge_cpu(dict(cpu, test=dict(run, avg_perf=60)))["status"] == "warn"                  # heat unknown: can't call it a fault
assert h.judge_cpu(dict(cpu, test=dict(run, avg_perf=60, max_temp=84)))["status"] == "bad"
assert h.judge_cpu(dict(cpu, test=dict(run, errors=1)))["status"] == "bad"
assert h.judge_cpu(dict(cpu, test=dict(run, seconds=20)))["status"] == "unknown"
assert h.judge_cpu(dict(cpu, whea_warnings=2))["status"] == "warn"

gpu = {"luid": "a", "name": "g", "vram": 0, "temp": 40, "driver_resets": 0}
assert h.judge_gpu(gpu)["status"] == "good"
assert h.judge_gpu(dict(gpu, temp=85))["status"] == "warn"
assert h.judge_gpu(dict(gpu, temp=None))["status"] == "unknown"
assert h.judge_gpu(dict(gpu, driver_resets=1))["status"] == "bad"
assert h.judge_gpu(dict(gpu, nv={"flags": 0x40}))["status"] == "warn"
assert h.judge_gpu(dict(gpu, test=dict(run, errors=2, lost=0, throttled=False)))["status"] == "bad"
assert h.judge_gpu(dict(gpu, test={"elsewhere": "other card"}))["status"] == "good"
assert h.busiest([{"a": 2, "b": 95}, {"a": 40, "b": 90}]) == "b" and h.busiest([{"a": 5}]) is None and h.busiest([]) is None

assert h.judge_battery({"full": 45000, "design": 50000})["status"] == "good"
assert h.judge_battery({"full": 36000, "design": 50000})["status"] == "warn"
assert h.judge_battery({"full": 20000, "design": 50000})["status"] == "bad"
assert h.judge_battery({"full": 0, "design": 0})["status"] == "unknown"
shown = h.judge_battery({"full": 36000, "design": 50000, "percent": 100, "plugged": True})
assert [t["label"] for t in shown["tiles"]] == ["Capacity left", "Charge now"] and shown["tiles"][0]["level"] == "warn"
assert not {m[0] for m in shown["metrics"]} & {t["label"] for t in shown["tiles"]}
assert h.judge_gone({"count": 2, "last": "2026-11-09"})["kind"] == "log"

xml = ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>51</EventID><Level>3</Level>"
       "<TimeCreated SystemTime='2026-11-09T20:58:14Z'/></System><EventData><Data>\\Device\\Harddisk2\\DR3</Data></EventData></Event>")
ev = h.parse_events(xml * 2)
assert len(ev) == 2 and ev[0]["id"] == 51 and ev[0]["time"] == "2026-11-09" and "Harddisk2" in ev[0]["data"]
h._cache.clear()
real, h.events = h.events, lambda provider, ids=(), days=30: ev if provider == "disk" else []
per, gone = h.disk_events({0, 1}, {"C:": 1})
assert per == {} and gone == {"count": 2, "last": "2026-11-09"}
per, gone = h.disk_events({2}, {})
assert per == {2: 2} and gone is None
h.events = real

report = ("<BatteryReport xmlns='http://schemas.microsoft.com/battery/2012'><Batteries><Battery><DesignCapacity>45000</DesignCapacity>"
          "<FullChargeCapacity>36040</FullChargeCapacity><CycleCount>411</CycleCount></Battery></Batteries></BatteryReport>")
path = os.path.join(tempfile.gettempdir(), "rc-test-battery.xml")
open(path, "w", encoding="utf-8").write(report)
assert h.parse_battery_report(path) == {"design": 45000, "full": 36040, "cycles": 411}
os.remove(path)

# limits per processor model: (name, vendor, chip-reported maximum) -> (limit, built to run at it)
AMD, INTEL = "AuthenticAMD", "GenuineIntel"
for name, vendor, tjmax, limit, by_design in (
        ("AMD Ryzen 7 4800H with Radeon Graphics", AMD, None, 105, False),
        ("AMD Ryzen 5 PRO 5650U with Radeon Graphics", AMD, None, 105, False),
        ("AMD Ryzen 5 5625U with Radeon Graphics", AMD, None, 95, False),
        ("AMD Ryzen 5 2500U with Radeon Vega Mobile Gfx", AMD, None, 95, False),
        ("AMD Ryzen 7 6800H with Radeon Graphics", AMD, None, 95, False),
        ("AMD Ryzen 7 7735HS with Radeon Graphics", AMD, None, 95, False),
        ("AMD Ryzen 7 7840HS w/ Radeon 780M Graphics", AMD, None, 100, False),
        ("AMD Ryzen 9 9955HX3D 16-Core Processor", AMD, None, 100, False),
        ("AMD Ryzen AI 9 HX 370 w/ Radeon 890M", AMD, None, 100, False),
        ("AMD Ryzen 7 250 w/ Radeon 780M Graphics", AMD, None, 100, False),
        ("AMD Ryzen 7 2700X Eight-Core Processor", AMD, None, 85, False),
        ("AMD Ryzen 5 3600 6-Core Processor", AMD, None, 95, False),
        ("AMD Ryzen 7 5800X 8-Core Processor", AMD, None, 90, False),
        ("AMD Ryzen 5 5600X 6-Core Processor", AMD, None, 95, False),
        ("AMD Ryzen 7 5700G with Radeon Graphics", AMD, None, 95, False),
        ("AMD Ryzen 7 7800X3D 8-Core Processor", AMD, None, 89, True),
        ("AMD Ryzen 9 7950X 16-Core Processor", AMD, None, 95, True),
        ("AMD Ryzen 7 8700G w/ Radeon 780M Graphics", AMD, None, 95, False),
        ("AMD Ryzen 7 9800X3D 8-Core Processor", AMD, None, 95, True),
        ("AMD Ryzen Threadripper 2990WX 32-Core Processor", AMD, None, 68, False),
        ("AMD Ryzen Threadripper 3970X 32-Core Processor", AMD, None, 95, False),
        ("12th Gen Intel(R) Core(TM) i7-12700H", INTEL, None, 100, False),
        ("Intel(R) Core(TM) i9-14900K", INTEL, 100, 100, True),
        ("Intel(R) Atom(TM) CPU", INTEL, 90, 90, False),
        ("Something unknown", "", None, 95, False)):
    got = h.cpu_limits(name, vendor, tjmax)
    assert (got["limit"], got["by_design"]) == (limit, by_design), (name, got)
    assert got["warn"] < got["bad"] <= got["stop"], (name, got)

load = lambda name, t, vendor=AMD: h.judge_cpu(dict(cpu, temp=t, usage=95, limits=h.cpu_limits(name, vendor)))["status"]
assert [load("AMD Ryzen 7 4800H", t) for t in (92, 96, 103)] == ["good", "warn", "bad"]
assert [load("AMD Ryzen 9 7950X 16-Core Processor", t) for t in (95.4, 97, 99)] == ["good", "warn", "bad"]
assert load("AMD Ryzen 7 5800X 8-Core Processor", 84) == "good"
assert h.judge_cpu(dict(cpu, temp=84, usage=5, limits=h.cpu_limits("AMD Ryzen 7 4800H", AMD)))["status"] == "warn"
hot = h.judge_cpu(dict(cpu, temp=95, usage=95, limits=h.cpu_limits("AMD Ryzen 9 7950X", AMD)))
assert hot["findings"][0]["level"] == "info" and hot["tiles"][0]["level"] is None

# Intel registers: maximum in 0x1A2 bits 23:16, readings are degrees below it
assert h.decode_intel(100 << 16, 30 << 16) == (70, 100)
assert h.decode_intel(105 << 16, 0, 0x80000000 | (25 << 16)) == (80, 105)
assert h.decode_intel(0, 0, 25 << 16) == (None, 100)         # not flagged valid
assert h.decode_intel(0, 0, 0) == (None, 100)

page = bytearray(512)
assert h.decode_nvme(bytes(page)) is None                    # all zeros is not a drive
page[1:3] = (313).to_bytes(2, "little")
page[3], page[4], page[5] = 100, 10, 3
assert h.decode_nvme(bytes(page))["temp"] == 40 and h.decode_nvme(bytes(page))["used"] == 3
assert h.decode_nvme(b"\xff" * 512) is None and h.decode_nvme(b"") is None
assert h.judge_disk(dict(disk, smart=None, nvme=dict(nv, temp=65)))["status"] == "good"
assert h.judge_disk(dict(disk, smart=None, nvme=dict(nv, temp=72)))["status"] == "warn"
assert h.judge_disk(dict(disk, smart={194: (1, 1, 200)}))["tiles"][0]["label"] != "Temperature"

# a reading that blows up on an unfamiliar PC costs its own card only
def boom(*a):
    raise RuntimeError("odd hardware")


saved = h.read_disks, h.SENSOR.read, h.events, h.nvidia, h.battery_report, h.read_adapters
h._cache.clear()
h.read_disks, h.events, h.nvidia, h.battery_report = boom, lambda *a, **k: [], lambda: {}, lambda: {}
h.SENSOR.read = lambda: (None, "unsupported")
h.read_adapters = lambda: {"a": {"name": "g", "vram": 0, "temp": 40}}
got = {c["id"]: c for c in h.check()["cards"]}
assert got["disk-error"]["status"] == "unknown" and "odd hardware" in got["disk-error"]["metrics"][0][1] and "cpu" in got and "gpua" in got
h.SENSOR.read = boom
got = {c["id"] for c in h.check()["cards"]}
assert {"cpu-error", "disk-error", "gpua"} <= got

# at light load a spike is ignored: only a temperature that stayed high counts, while under load the current reading does
spiky = dict(cpu, temp=84, temp_low=66, limits=h.cpu_limits("AMD Ryzen 7 4800H", AMD))
calm = h.judge_cpu(spiky)
assert calm["status"] == "good" and calm["tiles"][0]["level"] is None and "lowest 66" in calm["tiles"][0]["note"]
assert h.judge_cpu(dict(spiky, temp_low=78))["status"] == "warn"
assert h.judge_cpu(dict(spiky, temp=96, usage=95))["status"] == "warn"

# the check watches the sensor for WATCH seconds and hands over the latest and the lowest reading
readings = iter([83.0, 64.0] + [84.0] * h.WATCH)
h.SENSOR.read = lambda: (next(readings), "ok")
real_percent, h.psutil.cpu_percent = h.psutil.cpu_percent, lambda *a: 5.0
tile = next(c for c in h.check()["cards"] if c["id"] == "cpu")["tiles"][0]
h.psutil.cpu_percent = real_percent
assert (tile["value"], tile["level"], tile["note"]) == ("84 °C", None, f"lowest 64 °C in {h.WATCH} s"), tile
assert len(list(readings)) == 1                              # one reading up front plus one per second
h.read_disks, h.SENSOR.read, h.events, h.nvidia, h.battery_report, h.read_adapters = saved

# the progress bar only moves forward, names each step, stays under 100 % while checking and ends there
h._cache.clear()
h.read_disks, h.events, h.nvidia, h.battery_report = lambda: [], lambda *a, **k: [], lambda: {}, lambda: {}
h.SENSOR.read = lambda: (50.0, "ok")
seen = []
real_percent, h.psutil.cpu_percent = h.psutil.cpu_percent, lambda *a: seen.append(h.check_progress()) or 5.0
h.nvidia = lambda: seen.append(h.check_progress()) or {}
h.check()
h.psutil.cpu_percent = real_percent
done = [p["done"] for p in seen]
assert len(seen) == h.WATCH + 1 and done == sorted(done) and done[-1] < 1 and all(p["step"] for p in seen), seen
assert h.check_progress() == {"done": 1.0, "step": "Done"} and h.running["expected"] >= h.WATCH
h.running.update(since=0.0, expected=10, step="Checking the drives")      # a slow PC: the bar waits just short of the end
assert h.check_progress()["done"] == 0.95
h.read_disks, h.SENSOR.read, h.events, h.nvidia, h.battery_report, h.read_adapters = saved

# each card says what it checked and where the limits are, matching the verdicts for that particular part
rows = lambda c: {r[0]: r[1:] for r in c["criteria"]}
assert rows(h.judge_disk(dict(disk, smart=None, nvme=nv)))["Temperature"] == ["70 °C or more", "80 °C or more"]
sata = rows(h.judge_disk(dict(disk, smart={5: (100, 100, 0), 194: (30, 50, 30)})))
assert sata["Temperature"][0] == "55 °C or more" and "Reallocated sectors" in sata and "Pending or uncorrectable sectors" not in sata
assert "Temperature" not in rows(h.judge_disk(dict(disk, smart=None, predict_fail=None)))
laptop = rows(h.judge_cpu(dict(cpu, temp=50, limits=h.cpu_limits("AMD Ryzen 7 4800H", AMD))))
assert laptop["Temperature while busy (40 % load or more)"] == ["95 °C or more", "102 °C or more"]
assert laptop[f"Temperature at light load (stays that high for {h.WATCH} s)"] == ["Above 75 °C", "95 °C or more"]
assert rows(h.judge_gpu(gpu))["Temperature"] == ["83 °C or more", "90 °C or more"]
assert all(c["criteria"] for c in (h.judge_battery({"full": 1, "design": 2}), h.judge_gone({"count": 1, "last": ""})))
print("health self-check passed")
