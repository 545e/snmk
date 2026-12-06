"""Start the SNMK server without a console window and append logs to a file.

Used by the "SNMK Server" Windows scheduled task so the platform keeps
running across logons/restarts independently of any terminal window.
"""

import os
import runpy
import sys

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
