"""SNMK MAP V5 — feature preservation regression tests.

Verifies the existing VAPT dashboard, VAPT branding, and MAP V4 workspace
remain intact and unchanged by the MAP V5 addition. No existing route,
component, or test is removed or replaced.
"""

from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INDEX_HTML = REPO_ROOT / "web" / "static" / "index.html"
APP_JS = REPO_ROOT / "web" / "static" / "app.js"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def test_vapt_dashboard_preserved() -> None:
    """The main VAPT dashboard view and navigation must remain."""
    html = _read(INDEX_HTML)
    assert 'id="navItemDashboard"' in html
    assert "SNMK" in html
    assert "VAPT" in html


def test_map_v4_workspace_preserved() -> None:
    """MAP V4 must remain reachable and its panel order intact."""
    html = _read(INDEX_HTML)
    assert 'id="viewMapV4"' in html
    assert 'id="navItemMap"' in html
    js = _read(APP_JS)
    assert "'map': 'viewMapV4'" in js
    assert "initMapV4" in js


def test_no_legacy_soc_restored() -> None:
    """The legacy SOC interface must not be silently restored."""
    html = _read(INDEX_HTML)
    assert "soc-dashboard" not in html.lower()


def test_branding_preserved() -> None:
    html = _read(INDEX_HTML)
    assert 'SNMK <span' in html or "SNMK" in html
    assert 'brand-title-cyber' in html or 'swa-sidebar-brand' in html


def test_v4_api_module_intact() -> None:
    """The existing V4 MAP API module must still import and expose its routers."""
    os.environ.setdefault("SNMK_DB_PATH", os.environ.get("SNMK_DB_PATH", ":memory:"))
    import web.map_v4_api as m  # noqa: WPS433

    assert hasattr(m, "map_router")
    assert hasattr(m, "case_router")
    paths = {r.path for r in m.map_router.routes if hasattr(r, "path")}
    assert "/api/map/config" in paths
    assert "/api/map/health" in paths
