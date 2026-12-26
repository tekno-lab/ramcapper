"""Self-check: settings and history are never half-written or silently lost. Works in a throwaway folder."""
import json
import os
import sqlite3
import sys
import tempfile

data = tempfile.mkdtemp()
os.environ["RAMCAPPER_DATA"] = data    # importing ramcapper opens a database; keep it away from the real one
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ramcapper as rc  # noqa: E402

bad = os.path.join(data, "config.bad.json")


def on_disk(raw):
    with open(rc.CFG_PATH, "wb") as f:
        f.write(raw)


assert rc.load_cfg()["rules"] == [] and not os.path.exists(bad)     # no file yet: nothing to keep
on_disk(b'\xef\xbb\xbf{"rules": [1]}')
assert rc.load_cfg()["rules"] == [1]                               # a byte-order mark is fine
for broken in (b'{"rules": [', b"[1]", b"\xff\xfe{\0}\0"):
    on_disk(broken)
    assert rc.load_cfg()["rules"] == []
    with open(bad, "rb") as f:
        assert f.read() == broken, "the unreadable file was not kept"
rc.save_cfg()
with open(rc.CFG_PATH, encoding="utf-8") as f:
    assert json.load(f) == rc.CFG and not os.path.exists(rc.CFG_PATH + ".tmp")

copy = os.path.join(data, "copy.db")
with open(copy + ".tmp", "w") as f:
    f.write("half a database from last time")
rc.log_event("info", "x", "kept")
rc.backup_whole(rc.wdb, copy)
db = sqlite3.connect(copy)
assert db.execute("SELECT COUNT(*) FROM events WHERE detail='kept'").fetchone()[0] == 1
db.close()
assert not os.path.exists(copy + ".tmp")
print("settings and history files: ok")
