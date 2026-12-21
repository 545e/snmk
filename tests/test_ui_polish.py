"""Static contract checks for the SOC dashboard UI polish."""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "web" / "static"

INDEX = (STATIC / "index.html").read_text(encoding="utf-8")
APP_JS = (STATIC / "app.js").read_text(encoding="utf-8")
MAP_JS = (STATIC / "map.js").read_text(encoding="utf-8")
ENHANCE_CSS = (STATIC / "snmk-enhance.css").read_text(encoding="utf-8")


def test_no_fabricated_counts_in_dashboard_html():
    for stale in ("472 Detections", ">472<", ">470<", "85 Agents", "Loading 85"):
        assert stale not in INDEX, f"Stale hardcoded figure remains: {stale}"


def test_filter_controls_are_labelled():
    for control_id in (
        "vfFilterSeverity",
        "vfFilterLifecycle",
        "vfFilterRemediation",
        "vfFilterPoc",
        "vfSortBy",
    ):
        assert f'id="{control_id}"' in INDEX
    assert 'aria-label="Filter by severity"' in INDEX
    assert 'aria-label="Sort findings"' in INDEX
    assert 'aria-label="Filter assets by domain, IP, CNAME, or source"' in INDEX


def test_table_headers_use_scope():
    assert '<th scope="col">PoC Verification</th>' in INDEX
    assert '<th scope="col">Discovery Source</th>' in INDEX


def test_findings_rows_are_event_wired_not_inline_script():
    assert "javascript:void(0)" not in APP_JS
    assert "vf-row-select" in APP_JS
    assert ".vf-detail-link" in APP_JS
    assert "addEventListener('change'" in APP_JS


def test_asset_table_is_styled_and_escaped():
    assert ".custom-table" in ENHANCE_CSS
    assert ".table-container" in ENHANCE_CSS
    asset_render = APP_JS[APP_JS.index("function renderAssetsTable"):APP_JS.index("function filterAssetsTable")]
    assert "esc(a.subdomain)" in asset_render
    assert "escapeHtml(a.sources" not in asset_render  # sources are rendered as individual tags
    assert "source-tag" in asset_render


def test_asset_export_uses_filtered_rows():
    export_fn = APP_JS[APP_JS.index("function exportAssetsCsv"):APP_JS.index("// --- 2. Scan Comparison")]
    assert "visibleAssets" in export_fn
    assert "Blob(" in export_fn
    assert "window.open" not in export_fn


def test_map_api_data_is_escaped_before_innerhtml():
    for raw in ("${p.info}", "${d.hostname || 'None'}", "${e}</li>", "${h.isp || 'Backbone'}"):
        assert raw not in MAP_JS, f"Unescaped API-derived sink: {raw}"
    assert "${esc(p.info)}" in MAP_JS
    assert "${escapeHtml(d.hostname || 'None')}" in MAP_JS
    assert "escapeHtml(out.response || '')" in MAP_JS


def test_evidence_payload_is_not_inlined_into_js_source():
    assert "${JSON.stringify(ev.raw_data)}" not in APP_JS
    assert "data-evidence-payload=" in APP_JS


def test_empty_findings_state_never_claims_a_clean_target():
    assert "Zero Security Flaws Detected" not in APP_JS
    assert "No assessment selected" in APP_JS
    assert "No findings for this assessment" in APP_JS


def test_workspace_badges_sync_from_live_data():
    assert "async function syncWorkspaceTabBadges" in APP_JS
    init_fn = APP_JS[APP_JS.index("function initSwaDashboard"):]
    init_fn = init_fn[: init_fn.index("\n}\n") + 3]
    assert "syncWorkspaceTabBadges()" in init_fn


def test_scope_indicator_uses_the_authoritative_backend_check():
    segment = APP_JS[APP_JS.index("function syncSocTargetScope()"):]
    segment = segment[: segment.index("// Keep the VAPT workspace summary")]
    # Scope is decided by the backend policy endpoint, not inferred in JS.
    assert "/api/scope/check?target=" in segment
    assert "lab_mode_globally_enabled" not in segment


def test_long_running_calls_raise_the_client_timeout():
    for marker in (
        "body: JSON.stringify(payload),\n            timeout: 600000",
        "body: JSON.stringify({ target: target, lab_mode: isLab }),\n                timeout: 600000",
        "timeout: 900000",
    ):
        assert marker in APP_JS


def test_background_polling_is_leader_elected():
    assert "function snmkTabIsLeader()" in APP_JS
    assert "if (snmkTabIsLeader()) fetchToolHealthSummary();" in APP_JS
    assert "setInterval(fetchToolHealthSummary, 45000);" not in APP_JS


def test_autofix_approval_center_is_wired_and_escaped():
    assert 'id="autofixProposalList"' in INDEX
    assert 'onclick="createAutoFixProposal()"' in INDEX
    for fn in ("loadAutoFixProposals", "createAutoFixProposal", "approveAutoFixProposal", "rollbackAutoFixProposal"):
        assert f"async function {fn}(" in APP_JS
    segment = APP_JS[APP_JS.index("async function loadAutoFixProposals()"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "/api/auto-fix/proposals" in segment
    assert "${escapeHtml(p.finding_id)}" in segment
    assert "${escapeHtml(p.diff)}" in segment
    assert "${p.diff}" not in segment


def test_login_overlay_is_wired_to_auth_failures():
    assert 'id="authLoginOverlay"' in INDEX
    assert 'id="authLoginTotp"' in INDEX
    assert 'id="authLoginRecovery"' in INDEX
    assert "async function submitAuthLogin(event)" in APP_JS
    assert "document.addEventListener('snmk:auth-failure', showAuthLoginOverlay);" in APP_JS
    assert "if (crossOrigin) localStorage.setItem('snmk_token', data.token)" in APP_JS
    segment = APP_JS[APP_JS.index("async function submitAuthLogin(event)"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "errEl.textContent" in segment
    assert "innerHTML" not in segment


def test_http_transactions_panel_is_wired_and_escaped():
    assert 'id="httpTransactionsTableBody"' in INDEX
    assert 'onclick="loadHttpTransactions()"' in INDEX
    for fn in ("loadHttpTransactions", "showHttpTransactionDetail"):
        assert f"async function {fn}(" in APP_JS
    segment = APP_JS[APP_JS.index("async function loadHttpTransactions()"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "/api/http-transactions?" in segment
    assert "NO RESPONSE" in segment
    assert "${escapeHtml(t.endpoint_path)}" in segment
    assert "${t.endpoint_path}" not in segment


def test_api_failure_monitor_is_wired_and_escaped():
    assert 'id="apiFailureList"' in INDEX
    assert 'onclick="loadApiFailures()"' in INDEX
    assert "async function loadApiFailures()" in APP_JS
    assert "async function replayApiFailure(" in APP_JS
    assert "/api/api-monitoring/failures" in APP_JS
    segment = APP_JS[APP_JS.index("async function loadApiFailures()"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "${escapeHtml(f.method)}" in segment
    assert "${escapeHtml(f.id)}" in segment
    assert "${f.method}" not in segment


def test_report_preview_is_wired_and_escaped():
    assert 'id="reportPreviewFrame"' in INDEX
    assert 'id="reportPreviewMode"' in INDEX
    assert "async function loadReportPreview()" in APP_JS
    segment = APP_JS[APP_JS.index("async function loadReportPreview()"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "format=html&mode=" in segment
    assert "/api/reports/risk-heatmap" in segment
    assert "${escapeHtml(value)}" in segment
    assert "${escapeHtml(label)}" in segment
    assert "${value}" not in segment


def test_scan_comparison_uses_the_comparison_api_and_escapes():
    segment = APP_JS[APP_JS.index("async function executeScanComparison()"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "/api/assessments/compare" in segment
    assert "${escapeHtml(f.title || 'Untitled')}" in segment
    assert "${escapeHtml(note)}" in segment
    assert "${f.title}" not in segment
    assert 'id="diffUnconfirmedCount"' in INDEX


def test_empty_assessment_feed_is_honest():
    assert "No Vulnerabilities Detected" not in APP_JS
    assert "Target verified clean & secured" not in APP_JS
    assert "No findings for this assessment" in APP_JS
    assert "globalMetrics" in APP_JS
    assert "/api/findings/metrics" in APP_JS


def test_metadata_table_is_sortable_and_copyable():
    assert 'data-sort-key="category"' in INDEX
    assert 'onclick="sortMetadataTable(this.dataset.sortKey)"' in INDEX
    assert "function sortMetadataTable(key)" in MAP_JS
    assert "function copyMetadataValue(cell)" in MAP_JS
    assert "onclick=\"copyMetadataValue(this)\"" in MAP_JS
    assert "aria-sort" in MAP_JS


def test_accessible_interactions():
    assert 'role="dialog" aria-modal="true"' in INDEX
    assert 'role="tab" aria-selected="true" data-metadata-subtab="viewer"' in INDEX
    assert "vfDrawerReturnFocus" in APP_JS
    assert "event.key === 'Escape'" in APP_JS
    assert "event.key !== 'Tab'" in APP_JS, "focus trap must handle Tab"
    assert "btn.scrollIntoView({ inline: 'center', block: 'nearest' })" in MAP_JS
    assert "button.setAttribute('aria-selected'" in MAP_JS
    assert ".btn:disabled" in ENHANCE_CSS
    assert "cursor: not-allowed" in ENHANCE_CSS


def test_axe_audited_controls_have_accessible_names():
    """Regression for the axe-core run: unnamed selects and a scrollable region.

    These elements were flagged by axe (select-name critical,
    scrollable-region-focusable serious) and fixed; keep them named.
    """
    for select_id, label in (
        ("topbarWorkspaceSelect", "Workspace"),
        ("topbarProjectSelect", "Security project"),
        ("topbarAssessmentSelect", "Assessment context"),
        ("copilotActiveAgentSelect", "Active Copilot agent"),
        ("vfPageSize", "Findings per page"),
        ("reportScanSelect", "Assessment for report"),
    ):
        assert f'id="{select_id}"' in INDEX, select_id
        assert f'aria-label="{label}"' in INDEX, f"{select_id} must keep its accessible name"
    assert 'id="recentActivityList" tabindex="0"' in INDEX
    assert 'role="log"' in INDEX



def test_metadata_internal_navigation():
    assert INDEX.count("metadata-subtab-btn") == 5
    for name in ("viewer", "gps", "removal", "forensic", "evidence"):
        assert f'data-metadata-subtab="{name}"' in INDEX
        assert f"switchMetadataSubtab('{name}', this)" in INDEX
    for pane in ("metadataSubViewer", "metadataSubGps", "metadataSubRemoval",
                 "metadataSubForensic", "metadataSubEvidence"):
        assert f'id="{pane}"' in INDEX
    assert "function switchMetadataSubtab(name, btn)" in MAP_JS
    assert "const METADATA_SUBPANES = {" in MAP_JS


def test_forensic_autopsy_panel_is_wired_and_escaped():
    for element in ("forensicHealthPanel", "forensicCaseList", "forensicCaseDetail"):
        assert f'id="{element}"' in INDEX, element
    for fn in ("loadForensicHealth", "loadForensicCases", "createForensicCaseFromUi",
               "openForensicCase", "analyzeForensicFile"):
        assert f"async function {fn}(" in MAP_JS, fn
    assert "/api/forensics/health" in MAP_JS
    assert "/api/forensics/cases" in MAP_JS
    segment = MAP_JS[MAP_JS.index("async function openForensicCase("):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "${escapeHtml(f.filename)}" in segment
    assert "${f.filename}" not in segment


def test_metadata_tab_is_in_the_map_navigation():
    assert 'id="tabBtn_metadata"' in INDEX
    assert 'onclick="switchMapTab(\'metadata\')"' in INDEX
    assert 'id="tabPane_metadata"' in INDEX
    assert "Metadata" in INDEX
    for element in ("metadataFileInput", "metadataUrlInput", "metadataTableBody",
                    "metadataGpsPanel", "metadataVerificationPanel", "metadataComparisonPanel"):
        assert f'id="{element}"' in INDEX, element
    # Existing MAP tabs are preserved.
    for existing in ("tabBtn_overview", "tabBtn_packets", "tabBtn_flows", "tabBtn_origin",
                     "tabBtn_geolocation", "tabBtn_devices", "tabBtn_topology", "tabBtn_dns"):
        assert f'id="{existing}"' in INDEX
    assert "} else if (tabName === 'metadata') {" in MAP_JS

    # The Metadata button must sit right after DNS Intelligence in the top row.
    positions = [
        INDEX.index('id="tabBtn_dns"'),
        INDEX.index('id="tabBtn_metadata"'),
        INDEX.index('id="tabBtn_routing"'),
    ]
    assert positions == sorted(positions), "Metadata must be immediately after DNS Intelligence"


def test_metadata_ui_escapes_api_values_and_isolates_gps_layer():
    assert "async function analyzeMetadata()" in MAP_JS
    assert "async function removeMetadataFromImage()" in MAP_JS
    assert "function viewImageGpsOnMap()" in MAP_JS
    assert "function clearImageGpsOverlay()" in MAP_JS
    segment = MAP_JS[MAP_JS.index("function renderMetadataTable("):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "${escapeHtml(e.tag)}" in segment
    assert "${escapeHtml(e.formatted_value)}" in segment
    assert "${e.tag}" not in segment

    gps_fn = MAP_JS[MAP_JS.index("function viewImageGpsOnMap()"):]
    gps_fn = gps_fn[: gps_fn.index("\n}\n") + 3]
    # The image GPS marker lives in its own layer and never reuses the
    # vantage-point/network marker.
    assert "imageGpsLayer = L.layerGroup().addTo(mapLeafletInstance)" in gps_fn
    assert "updateMapVantagePoint" not in gps_fn
    # The map lives in the Overview pane; the action must make it visible.
    assert "switchMapTab('overview')" in gps_fn
    assert "invalidateSize()" in gps_fn

    for fn in ("renderMetadataCategoryFilters", "filterMetadataByCategory",
               "copyMetadataCoordinates", "saveMetadataAnalysis"):
        assert f"function {fn}(" in MAP_JS
    assert 'id="metadataCategoryFilters"' in INDEX
    assert 'id="metadataSaveBtn"' in INDEX
    assert 'id="metadataGpsOsmLink"' in INDEX


def test_evidence_explorer_is_wired_and_escaped():
    assert 'id="evidenceExplorerList"' in INDEX
    assert 'id="evidenceFindingFilter"' in INDEX
    assert 'onclick="loadEvidenceExplorer()"' in INDEX
    for fn in ("loadEvidenceExplorer", "showEvidenceDetail"):
        assert f"async function {fn}(" in APP_JS
    segment = APP_JS[APP_JS.index("async function loadEvidenceExplorer()"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "/api/evidence" in segment
    assert "${escapeHtml(r.evidence_type)}" in segment
    assert "${escapeHtml(r.id)}" in segment
    assert "${r.id}" not in segment
    detail = APP_JS[APP_JS.index("async function showEvidenceDetail("):]
    detail = detail[: detail.index("\n}\n") + 3]
    assert "${escapeHtml(data.content || '(empty)')}" in detail


def test_platform_security_panel_is_wired_and_escaped():
    assert 'id="settingsTabPlatformSecurity"' in INDEX
    assert 'id="tabBtnPlatformSecurity"' in INDEX
    for element in ("wafOverviewContainer", "wafConfigResults", "infrastructureSecurityContainer",
                    "infrastructureDriftContainer"):
        assert f'id="{element}"' in INDEX, element
    for fn in ("loadWafOverview", "analyzeWafConfigText", "loadInfrastructureSecurityPanel",
               "captureInfrastructureSnapshot"):
        assert f"async function {fn}(" in APP_JS, fn
    assert "switchSettingsTab('platform_security')" in INDEX
    segment = APP_JS[APP_JS.index("async function loadInfrastructureSecurityPanel()"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "/api/infrastructure/security" in segment
    assert "${escapeHtml(f.title)}" in segment
    assert "${f.title}" not in segment


def test_remediation_summary_strip_is_wired_and_escaped():
    assert 'id="remediationSummary"' in INDEX
    assert "async function loadRemediationSummary()" in APP_JS
    assert "/api/remediation/summary" in APP_JS
    segment = APP_JS[APP_JS.index("async function loadRemediationSummary()"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "${escapeHtml(label)}: ${escapeHtml(value)}" in segment
    assert "${label}: ${value}" not in segment


def test_risk_heatmap_panel_is_wired_and_escaped():
    assert 'id="riskHeatmapGrid"' in INDEX
    assert 'onclick="loadRiskHeatmap()"' in INDEX
    assert "async function loadRiskHeatmap()" in APP_JS
    assert "/api/reports/risk-heatmap" in APP_JS
    segment = APP_JS[APP_JS.index("async function loadRiskHeatmap()"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "${escapeHtml(cell.risk)}" in segment
    assert "${escapeHtml(f.title)}" in APP_JS
    assert "${cell.risk}" not in segment


def test_api_security_analyzer_panel_is_wired_and_escaped():
    assert 'id="apiSpecInput"' in INDEX
    assert 'id="apiSpecResults"' in INDEX
    assert 'onclick="analyzeOpenApiSpecFromUi()"' in INDEX
    segment = APP_JS[APP_JS.index("async function analyzeOpenApiSpecFromUi()"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "/api/api-security/openapi/analyze" in segment
    assert "${escapeHtml(f.title)}" in segment
    assert "${escapeHtml(f.evidence)}" in segment
    assert "${f.title}" not in segment
    assert "Invalid JSON" in segment


def test_health_center_panel_is_wired_and_escaped():
    assert 'id="integrationHealthGrid"' in INDEX
    assert 'onclick="loadIntegrationHealthCenter()"' in INDEX
    segment = APP_JS[APP_JS.index("async function loadIntegrationHealthCenter()"):]
    segment = segment[: segment.index("\n}\n") + 3]
    assert "/api/integrations/health-center" in segment
    assert "${escapeHtml(c.name)}" in segment
    assert "${c.name}" not in segment
    assert "loadIntegrationHealthCenter();" in APP_JS


def test_map_basemap_is_keyless():
    assert "basemaps.cartocdn.com" not in MAP_JS
    assert "https://tile.openstreetmap.org/{z}/{x}/{y}.png" in MAP_JS
    assert "map-tiles-dark" in MAP_JS
    assert ".map-tiles-dark" in ENHANCE_CSS


def test_agent_sync_badge_is_not_hardcoded():
    assert "85 AGENTS SYNCED" not in INDEX
    assert 'id="allToolsAgentsBadge"' in INDEX
    assert "allToolsAgentsBadge" in APP_JS


def test_network_launch_failure_is_explained():
    assert "Cannot reach the SNMK server." in APP_JS
    assert "isNetworkError" in APP_JS


def test_dashboard_agent_kpis_are_not_hardcoded():
    assert "elWfReg.textContent = '85'" not in APP_JS
    assert "elWfInit.textContent = '85'" not in APP_JS
    assert "const workforceTotal = agentRegistryTotal" in APP_JS


def test_visible_swa_branding_is_removed():
    for stale in ("Consulting SWA AI Security Copilot", "Target in SWA", "SWA AI Enterprise"):
        assert stale not in APP_JS
