#!/usr/bin/env python3
"""
SNMK — Autonomous Cybersecurity Platform - Launcher
Execute this script to start the background Web UI on http://127.0.0.1:8000
Automatically opens browser and manages port conflicts.
"""

from http.client import HTTPConnection, HTTPException
from pathlib import Path
import logging
import sys
import os
import socket
import threading
import time
import webbrowser
import uvicorn

if hasattr(sys.stdout, "reconfigure"):
    try:
        # Line buffering keeps the startup banner and the "Listening on ..."
        # line visible to supervisors/harnesses that read stdout through a
        # pipe (piped stdout is block-buffered by default and may never flush).
        sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
        sys.stderr.reconfigure(encoding="utf-8", line_buffering=True)
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.env_loader import load_env_file
load_env_file()

def is_port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.5)
            return s.connect_ex((host, port)) == 0
    except Exception:
        return False

def find_available_port(start_port: int = 8000, max_attempts: int = 10, host: str = "127.0.0.1") -> int:
    for p in range(start_port, min(65536, start_port + max_attempts)):
        if not is_port_in_use(p, host):
            return p
    raise RuntimeError(f"No free port found from {start_port} to {min(65535, start_port + max_attempts - 1)}. Set SWA_PORT to a free port.")


def dashboard_matches(port: int) -> bool:
    """Compare raw static files. The root page rewrites asset URLs at runtime."""
    static = Path(__file__).resolve().parent / "web" / "static"
    # Direct loopback requests avoid proxies and never follow redirects.
    connection = HTTPConnection("127.0.0.1", port, timeout=1.5)
    try:
        for name in ("index.html", "map-v4.js", "map-v4.css", "app.js"):
            expected = (static / name).read_bytes()
            connection.request("GET", "/static/" + name)
            with connection.getresponse() as response:
                if response.status != 200 or response.read(len(expected) + 1) != expected:
                    return False
        return True
    except (HTTPException, OSError):
        return False
    finally:
        connection.close()


def find_running_instance(start_port: int = 8000, max_attempts: int = 10, host: str = "127.0.0.1") -> int | None:
    """Return the port of an SNMK server serving this dashboard and MAP build.

    Launching a second copy used to open a second dashboard on the next free
    port, which looked like "multiple screens" of the same application.
    """
    import json
    import urllib.request

    for p in range(start_port, min(65536, start_port + max_attempts)):
        if not is_port_in_use(p, host):
            continue
        try:
            # Loopback health probe with an http scheme and an integer port.
            with urllib.request.urlopen(f"http://{host}:{p}/api/health", timeout=0.8) as resp:  # nosec B310 - fixed http scheme, loopback host, integer port
                if resp.status == 200:
                    payload = json.loads(resp.read().decode("utf-8", errors="replace"))
                    if str(payload.get("app", "")).upper() == "SNMK":
                        if dashboard_matches(p):
                            return p
                        print(f"[i] Skipping SNMK on port {p}: dashboard or MAP files differ or could not be verified.")
        except Exception:
            continue
    return None

def wait_for_ready(url: str, timeout: float = 45.0) -> bool:
    """Wait for the actual server before opening a browser tab.

    A fixed sleep is unreliable on cold Windows starts and can open a dead
    localhost tab while imports or database setup are still running.
    """
    import urllib.request

    deadline = time.monotonic() + timeout
    probe_url = f"{url.rstrip('/')}/health/ready"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(probe_url, timeout=1.5) as response:  # nosec B310 - URL is generated from local bind settings
                if response.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def open_browser(url: str, delay: float = 0.1):
    def _open():
        time.sleep(delay)
        if not wait_for_ready(url):
            logging.getLogger(__name__).error(
                "SNMK did not become ready within 45 seconds; browser was not opened. Check the server traceback above."
            )
            return
        try:
            # webbrowser.open uses the platform launcher without a shell, so
            # the URL can never be interpreted as shell syntax.
            webbrowser.open(url)
        except Exception:
            try:
                webbrowser.open(url)
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
    threading.Thread(target=_open, daemon=True).start()

if __name__ == "__main__":
    banner = """
  ==============================================
   SNMK — Authorized VAPT Platform
   Assessment Dashboard and MAP V4
  ==============================================
    """
    print(banner)

    host = os.environ.get("SWA_HOST", "127.0.0.1")
    try:
        target_port = int(os.environ.get("SWA_PORT", "8000"))
        if not 1 <= target_port <= 65535:
            raise ValueError
    except ValueError:
        raise SystemExit("SWA_PORT must be an integer from 1 to 65535.") from None

    # Single-instance guard: reuse the running server instead of starting a
    # second copy on the next free port and opening another dashboard window.
    running_port = find_running_instance(target_port, host="127.0.0.1")
    if running_port is not None:
        existing_url = f"http://127.0.0.1:{running_port}"
        print(f"[i] SNMK is already running at {existing_url}")
        print("[i] Reusing the existing instance instead of starting another one.")
        print("[i] The server keeps running in the background; this window can be closed.")
        if not os.environ.get("DOCKER_CONTAINER") and not os.environ.get("HEADLESS"):
            # Open synchronously: the process exits right after this, which
            # would kill the daemon thread used by open_browser().
            print(f"[+] Opening {existing_url} in your browser...")
            try:
                webbrowser.open(existing_url)
            except Exception:
                logging.getLogger(__name__).debug("Could not open browser", exc_info=True)
        raise SystemExit(0)

    # Check if port is occupied
    try:
        actual_port = find_available_port(target_port, host="127.0.0.1")
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from None
    if actual_port != target_port:
        print(f"[!] Notice: Port {target_port} is currently in use by another process.")
        print(f"[+] Automatically switching to available port: {actual_port}")
    
    display_host = "127.0.0.1" if host == "0.0.0.0" else host  # nosec B104 - comparison for display URL, not a bind address
    server_url = f"http://{display_host}:{actual_port}"
    os.environ["SWA_ACTIVE_HOST"] = host
    os.environ["SWA_ACTIVE_PORT"] = str(actual_port)
    print("[+] Launching SNMK Authorized VAPT Dashboard...")
    print(f"[i] Web interface will be available at: {server_url} after /health/ready succeeds (binding {host}:{actual_port})")
    
    # Auto-open browser if not running in container or headless mode
    if not os.environ.get("DOCKER_CONTAINER") and not os.environ.get("HEADLESS"):
        print(f"[+] Opening browser automatically at {server_url} ...")
        open_browser(server_url)
    print("[i] Keep this terminal window open while using SNMK.\n")

    pid_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".swa.pid")
    try:
        with open(pid_file, "w", encoding="utf-8") as f:
            f.write(str(os.getpid()))
        if os.environ.get("SNMK_UPDATER") == "1":
            with open(pid_file + ".launch.pid", "w", encoding="ascii") as info:
                info.write(f"{os.getpid()} {actual_port}")
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

    try:
        # Start Uvicorn
        uvicorn.run("web.server:app", host=host, port=actual_port, log_level="info", server_header=False)
    finally:
        if os.environ.get("SNMK_UPDATER") == "1":
            try:
                os.remove(pid_file + ".launch.pid")
            except OSError:
                logging.getLogger(__name__).debug("Could not remove updater port record")
        if os.path.exists(pid_file):
            try:
                os.remove(pid_file)
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)
