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
assert h.judge_cpu(dict(cpu, temp=70))["status"] == "warn"
assert h.judge_cpu(dict(cpu, temp=70, usage=90))["status"] == "good"
assert h.judge_cpu(dict(cpu, temp=96, usage=90))["status"] == "bad"
run = {"seconds": 300, "reason": "finished", "errors": 0, "avg_perf": 110, "min_perf": 100, "max_temp": None}
assert h.judge_cpu(dict(cpu, test=run))["status"] == "good"
assert h.judge_cpu(dict(cpu, test=dict(run, avg_perf=80)))["status"] == "warn"
assert h.judge_cpu(dict(cpu, test=dict(run, avg_perf=60)))["status"] == "bad"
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
print("health self-check passed")
