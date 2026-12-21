"""Keep child-process console windows hidden when SNMK runs without a console.

When the server is started by a GUI-subsystem interpreter (``pythonw.exe``) or
by a detached scheduled task, it has no console of its own.  On Windows every
console child it spawns (nmap, nuclei, git, bandit, ...) then gets its own
visible console window -- those empty black windows that pop up during scans
and tool inventory probes.

Installing ``CREATE_NO_WINDOW`` as the default creation flag keeps the windows
hidden while leaving stdout/stderr pipes fully functional.

The install is:
- a no-op off Windows or when the parent already has a (possibly hidden) console,
- idempotent,
- non-destructive: an explicit ``creationflags`` value is never overridden.
"""

from __future__ import annotations

import os
import subprocess
import sys

_INSTALLED_ATTR = "_snmk_console_guard"


def _parent_has_console() -> bool:
    if os.name != "nt":
        return sys.stderr is not None
    try:
        import ctypes

        return ctypes.windll.kernel32.GetConsoleWindow() != 0
    except Exception:
        return True


def hide_child_consoles() -> bool:
    """Hide console windows of children spawned from this process.

    Returns True when the guard is (now) active, False when it was not needed.
    """
    if os.name != "nt" or _parent_has_console():
        return False
    if getattr(subprocess, _INSTALLED_ATTR, False):
        return True

    original_init = subprocess.Popen.__init__

    def _popen_init(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        if not kwargs.get("creationflags"):
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        original_init(self, *args, **kwargs)

    subprocess.Popen.__init__ = _popen_init  # type: ignore[method-assign]
    setattr(subprocess, _INSTALLED_ATTR, True)
    return True
