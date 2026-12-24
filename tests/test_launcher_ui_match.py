"""Use only loopback fixtures. No real dashboard or network tools are started."""
import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import run


@contextmanager
def instance(overrides):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/api/health":
                data = json.dumps({"app": "SNMK", "status": "HEALTHY"}).encode()
            elif self.path in overrides:
                data = overrides[self.path]
            elif self.path in {"/static/index.html", "/static/app.js",
                               "/static/map-v4.js", "/static/map-v4.css"}:
                data = (Path(run.__file__).parent / "web" / self.path[1:]).read_bytes()
            else:
                return self.send_error(404)
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def test_legacy_dashboard_is_skipped():
    with instance({"/static/index.html": b"SNMK SOC"}) as port:
        assert run.find_running_instance(port, 1) is None


def test_current_dashboard_is_reused():
    with instance({}) as port:
        assert run.find_running_instance(port, 1) == port


def test_stale_map_bundle_is_skipped():
    with instance({"/static/map-v4.js": b"old bundle"}) as port:
        assert run.find_running_instance(port, 1) is None


def test_launcher_keeps_old_server_and_uses_free_port(monkeypatch, tmp_path):
    import runpy
    import shutil
    from unittest.mock import patch

    launcher = tmp_path / "run.py"
    shutil.copyfile(run.__file__, launcher)
    shutil.copytree(Path(run.__file__).parent / "web", tmp_path / "web")
    with instance({"/static/index.html": b"SNMK SOC"}) as port:
        monkeypatch.setenv("SWA_PORT", str(port))
        monkeypatch.setenv("HEADLESS", "1")
        monkeypatch.setenv("SWA_ACTIVE_HOST", "")
        monkeypatch.setenv("SWA_ACTIVE_PORT", "")
        monkeypatch.setenv("SWA_HOST", "127.0.0.1")
        with patch("uvicorn.run") as launch, patch("webbrowser.open") as browser:
            runpy.run_path(str(launcher), run_name="__main__")
            launch.assert_called_once()
            assert launch.call_args.kwargs["port"] > port
            browser.assert_not_called()
        assert run.is_port_in_use(port)
