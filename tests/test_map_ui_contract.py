"""Source-level contract for the screenshot-aligned SNMK V4 MAP workspace."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_map_workspace_keeps_the_approved_v45_shell_contract():
    css = (ROOT / "web/static/map-v4.css").read_text(encoding="utf-8")
    controller = (ROOT / "web/static/map-v4.js").read_text(encoding="utf-8")
    panels = (ROOT / "web/static/map-v4-panels.js").read_text(encoding="utf-8")

    # These are deliberate UI contracts, not mocked API output.
    assert ".v4-map-shell" in css
    assert ".v4-tabs" in css
    assert ".v4-inspector" in css
    assert ".v4-workspace-kicker" in css
    assert 'id="v4MapShell"' in controller
    assert 'id="v4Tabs"' in controller
    assert 'id="v4Inspector"' in controller
    assert 'id="v4FeatureRail"' in controller
    for feature in ("Network Overview", "Packet Analyzer", "Traffic Flows", "Network Origin", "Geolocation &amp; Coordinates", "Device Discovery", "Network Topology", "DNS Intelligence"):
        assert feature in controller
    assert ".v4-feature-rail" in css

    # Mobile Number must remain the first, selected workspace.
    assert 'activeTab: "phone"' in controller
    assert 'NS.panelOrder = ["phone", "email", "location", "wifi", "shared", "network", "flows", "file", "more"]' in panels
    assert 'title: "Traffic Flows"' in panels
    assert '/api/network/flows' in panels
    assert ".v4-flow-table" in css
    assert 'title: "Mobile Number"' in panels
    assert 'data-mob-sub="gps"' in panels
    assert 'data-mob-sub="shared"' in panels
