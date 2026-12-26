"""Self-check: a hard RAM cap is really switched off again. Caps only a child process started here."""
import ctypes
import os
import subprocess
import sys
import tempfile
from ctypes import wintypes

os.environ["RAMCAPPER_DATA"] = tempfile.mkdtemp()  # importing ramcapper opens a database; keep it away from the real one
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ramcapper as rc  # noqa: E402

rc.k32.GetProcessWorkingSetSizeEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_size_t),
                                              ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(wintypes.DWORD)]


def hard_max(pid):
    lo, hi, flags = ctypes.c_size_t(), ctypes.c_size_t(), wintypes.DWORD()
    assert rc._with_handle(pid, lambda h: rc.k32.GetProcessWorkingSetSizeEx(h, lo, hi, flags))
    return bool(flags.value & rc.HARDWS_MAX_ENABLE)


child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
try:
    assert not hard_max(child.pid)
    assert rc.cap_pid(child.pid, 100 * rc.MB) and hard_max(child.pid), "cap was not applied"
    assert rc.uncap_pid(child.pid) and not hard_max(child.pid), "cap is still on after release"
finally:
    child.kill()
print("cap release: ok")
