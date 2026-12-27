"""SNMK MAP V5 — dashboard regression tests.

Verifies the existing VAPT dashboard and branding are untouched, the V4 MAP
workspace remains mounted alongside the new V5 MAP workspace, and nothing
existing is removed or replaced.
"""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVER_PY = REPO_ROOT / "web" / "server.py"
INDEX_HTML = REPO_ROOT / "web" / "static" / "index.html"
APP_JS = REPO_ROOT / "web" / "static" / "app.js"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def test_vapt_dashboard_and_branding_preserved() -> None:
    """The main VAPT dashboard view, nav, and branding remain."""
    html = _read(INDEX_HTML)
    assert 'id="navItemDashboard"' in html
    assert 'id="navItemMap"' in html
    assert "SNMK" in html and "VAPT" in html
    assert 'swa-sidebar-brand' in html


def test_no_legacy_soc_restored() -> None:
    """The legacy SOC interface must not be silently restored."""
    html = _read(INDEX_HTML)
    assert "soc-dashboard" not in html.lower()


def test_map_v4_and_v5_side_by_side_in_server() -> None:
    """server.py mounts V4 MAP and V5 MAP without replacing V4."""
    server = _read(SERVER_PY)
    assert "from web.map_v4_api import" in server
    assert "app.include_router(v4_map_router)" in server
    assert "app.include_router(v4_case_router)" in server
    assert "from web.map_v5_api import map_v5_router as v5_map_router" in server
    assert "app.include_router(v5_map_router)" in server


def test_map_v4_view_container_and_routing_preserved() -> None:
    """The MAP V4 view container and app.js routing remain."""
    html = _read(INDEX_HTML)
    assert 'id="viewMapV4"' in html
    js = _read(APP_JS)
    assert "'map': 'viewMapV4'" in js
    assert "initMapV4" in js
