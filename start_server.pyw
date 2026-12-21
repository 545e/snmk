"""Start the SNMK server without a console window and append logs to a file.

Used by the "SNMK Server" Windows scheduled task so the platform keeps
running across logons/restarts independently of any terminal window.
"""

import os
import runpy
import sys

# Give this process a hidden console when launched without one (pythonw,
# Task Scheduler, double-click). Every console child (nuclei, nmap, git,
# gitleaks, ...) inherits the parent console - so without this, each scan
# tool pops up its own black window that flashes on screen.
if os.name == "nt":
    import ctypes

    _kernel32 = ctypes.windll.kernel32
    if _kernel32.GetConsoleWindow() == 0:
        if _kernel32.AllocConsole():
            _hwnd = _kernel32.GetConsoleWindow()
            if _hwnd:
                ctypes.windll.user32.ShowWindow(_hwnd, 0)  # SW_HIDE

ROOT = os.path.dirname(os.path.abspath(__file__))
os.chdir(ROOT)
sys.path.insert(0, ROOT)
os.environ.setdefault("HEADLESS", "1")

log_path = os.path.join(ROOT, "data", "server-console.log")
os.makedirs(os.path.dirname(log_path), exist_ok=True)

with open(log_path, "a", buffering=1, encoding="utf-8", errors="replace") as log:
    sys.stdout = log
    sys.stderr = log
    runpy.run_path(os.path.join(ROOT, "run.py"), run_name="__main__")
