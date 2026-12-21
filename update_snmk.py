"""Fast-forward this SNMK installation and restart its own run.py instance."""
import http.client
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import webbrowser

import psutil

ROOT = Path(__file__).resolve().parent


def git(*args):
    return subprocess.run(
        ["git", *args], cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"}, timeout=150,
    ).stdout.strip()


def git_bytes(*args, data=None):
    return subprocess.run(
        ["git", *args], cwd=ROOT, input=data, stdout=subprocess.PIPE,
        check=True, timeout=150,
    ).stdout


def tracked_count():
    entries = git_bytes("ls-files", "-v", "-z").split(b"\0")[:-1]
    if any(not entry.startswith(b"H ") for entry in entries):
        raise RuntimeError("Incomplete or hidden index entries. Check sparse checkout and index flags.")
    return len(entries)


def lock_path():
    return Path(git("rev-parse", "--absolute-git-dir")) / "snmk-update.lock"


def check_checkout():
    if git("branch", "--show-current") != "main":
        raise RuntimeError("Switch to main first. Your current branch was left untouched.")
    tracked_count()
    changes = git_bytes("status", "--porcelain", "-z", "--untracked-files=no")
    if any(row and not row.startswith(b" D ") for row in changes.split(b"\0")):
        raise RuntimeError("Save staged or modified local changes first. Nothing was reset.")


def synchronize(target):
    # Fetch may take minutes. Recheck before writing into the working tree.
    check_checkout()
    # Only materialize absent files. Without --force, checkout-index refuses an
    # existing path even if a user recreated it after the missing-file check.
    missing = git_bytes("ls-files", "--deleted", "-z")
    if missing:
        git_bytes("checkout-index", "-z", "--stdin", data=missing)
        print("Restored", missing.count(b"\0"), "missing tracked files.", flush=True)
    git("merge", "--ff-only", "--no-overwrite-ignore", target)
    if git("rev-parse", "HEAD") != target:
        raise RuntimeError("Unexpected checkout after update. Restart cancelled.")
    count = tracked_count()
    if git_bytes("ls-files", "--deleted", "-z") or git_bytes(
        "status", "--porcelain", "-z", "--untracked-files=no"
    ):
        raise RuntimeError("Tracked files differ from main. Restart cancelled.")
    git("diff", "--quiet", "--no-ext-diff", target, "--")
    print(f"Verified {count} tracked files against {target[:12]}.", flush=True)


def prepare():
    if Path(git("rev-parse", "--show-toplevel")).resolve() != ROOT:
        raise RuntimeError("Run from the SNMK repository root.")
    origin = git("remote", "get-url", "origin")
    if not re.fullmatch(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)545e/snmk(?:\.git)?/?", origin, re.I):
        raise RuntimeError("Expected origin to point to github.com/545e/snmk.")
    check_checkout()
    git("fetch", "--no-tags", "origin", "refs/heads/main:refs/remotes/origin/main")
    target = git("rev-parse", "refs/remotes/origin/main")
    if git("merge-base", "HEAD", target) != git("rev-parse", "HEAD"):
        raise RuntimeError("Local main has unpublished commits. Resolve them before updating.")
    return target


def recorded_pid():
    record = ROOT / ".swa.pid"
    try:
        value = record.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        return None
    if not value:
        return None
    pid = int(value)
    if pid <= 0:
        raise RuntimeError("Invalid SNMK PID file.")
    return pid


def current_server():
    pid = recorded_pid()
    if pid is None:
        return None
    try:
        proc = psutil.Process(pid)
        args = proc.cmdline()
        if (len(args) == 2 and Path(args[0]).stem.lower().startswith("python")
                and Path(proc.cwd()).resolve() == ROOT
                and (ROOT / args[1]).resolve() == ROOT / "run.py"):
            return proc
    except psutil.NoSuchProcess:
        return None
    raise RuntimeError("PID does not match this SNMK installation. No process was stopped.")


def server_ports(owner):
    # Prefer the launcher's actual fallback port. Older launchers expose only a PID.
    try:
        record = (ROOT / ".swa.pid.launch.pid").read_text(encoding="ascii")
        pid, port = map(int, record.split())
        if pid == owner.pid and 0 < port <= 65535:
            return [port]
    except (OSError, ValueError):
        # A launcher can still be writing the record during the first probe.
        return listener_ports(owner)
    return listener_ports(owner)


def listener_ports(owner):
    connections = getattr(owner, "net_connections", None) or owner.connections
    # macOS runners may not expose ``tcp4`` consistently through psutil.
    # ``inet`` covers IPv4 and IPv6 while retaining the listener filter.
    try:
        listeners = connections(kind="inet")
    except (OSError, psutil.Error):
        listeners = connections(kind="tcp4")
    return [c.laddr.port for c in listeners
            if c.status == psutil.CONN_LISTEN
            and c.laddr.ip in ("127.0.0.1", "0.0.0.0")]


def ready(proc, timeout=90):
    deadline = time.monotonic() + timeout
    phase = "process verification"
    while time.monotonic() < deadline:
        if not proc.is_running() or proc.status() == psutil.STATUS_ZOMBIE:
            raise RuntimeError("Server exited. Check the server console and any existing SNMK instance.")
        # Windows virtual environments can launch a separate interpreter process.
        pid = recorded_pid()
        owner = proc if pid == proc.pid else None
        if pid and owner is None:
            owner = next((child for child in proc.children(recursive=True) if child.pid == pid), None)
        if owner is None:
            phase = f"process verification (started {proc.pid}, recorded {pid})"
            time.sleep(0.5)
            continue
        phase = "listener discovery"
        for port in server_ports(owner):
            phase = "HTTP readiness"
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            try:
                client.request("GET", "/health/ready")
                if client.getresponse().status == 200 and owner.is_running():
                    return f"http://127.0.0.1:{port}/#/map"
            except (OSError, http.client.HTTPException):
                # The listener may be bound while the application is still starting.
                continue
            finally:
                client.close()
        time.sleep(0.5)
    raise RuntimeError(f"Readiness timed out during {phase}. Check the SNMK server console before retrying.")


def update():
    print("Checking SNMK and fetching main...", flush=True)
    target = prepare()
    old = current_server()
    synchronize(target)
    subprocess.run([sys.executable, "-c", "import fastapi, uvicorn, httpx, pydantic, bs4"],
                   cwd=ROOT, check=True)
    print(f"Installed {target[:12]}. Restarting SNMK...", flush=True)
    if old and old.is_running():
        old.terminate()
        old.wait(timeout=20)
    child = subprocess.Popen(
        [sys.executable, str(ROOT / "run.py")], cwd=ROOT,
        env={**os.environ, "HEADLESS": "1", "SNMK_UPDATER": "1"},
        creationflags=subprocess.CREATE_NEW_CONSOLE if os.name == "nt" else 0,
    )
    url = ready(psutil.Process(child.pid))
    print(f"SNMK ready at {url}", flush=True)
    webbrowser.open(url)


if __name__ == "__main__":
    try:
        if os.name != "nt":
            raise RuntimeError("Use Update-SNMK.bat on Windows.")
        import msvcrt

        with lock_path().open("a+b") as lock:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            update()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError, psutil.Error) as exc:
        sys.exit(f"SNMK update stopped: {exc}")
