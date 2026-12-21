/* global L */
/**
 * SNMK MAP — Enterprise Network Intelligence, Wireshark Forensics & Geolocation Controller
 * Real-time packet inspection, traffic flow correlation, speed benchmarking, Leaflet mapping & AI
 */

let mapLeafletInstance = null;
let mapWsConnection = null;
let mapSelectedPacketNo = null;
let mapCurrentAssessmentId = "MAP-" + Math.random().toString(36).substring(2, 8).toUpperCase();
let mapCurrentTarget = "";
let mapCaptureActive = false;

function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

// Refresh the dynamically imported workspace once per page load. The HTML
// asset versioner only covers scripts referenced directly by index.html.
const mapWorkspaceUrl = "/static/map-workspace.js?v=" + Date.now();

// Initialize MAP View when navigated to
async function initMapView() {
    const view = document.getElementById("viewMap");
    const legacy = view?.querySelector(".map-workspace");
    if (!legacy) return;
    const notice = view.querySelector(".map-load-error");
    notice?.remove();
    legacy.hidden = true;
    for (const entry of legacy.querySelectorAll("[data-map-entry]")) {
        entry.onclick = async () => {
            if (!view.querySelector("#snmkMap nav")) await initMapView();
            const tab = view.querySelector('#snmkMap nav button[data-mode="' + entry.dataset.mapEntry + '"]');
            if (!tab) {
                view.querySelector(".map-load-error")?.scrollIntoView({ block: "center" });
                return;
            }
            tab.click();
            (view.querySelector(".snmk-map-actions") || view.querySelector("#snmkMap")).scrollIntoView({ block: "nearest" });
            view.querySelector("#smPanel input")?.focus({ preventScroll: true });
        };
    }
    try {
        const workspace = notice
            ? await import(mapWorkspaceUrl + "&retry=" + Date.now())
            : await import(mapWorkspaceUrl);
        if (view.classList.contains("active")) workspace.mount(view, legacy, initNetworkMap);
    } catch (error) {
        console.error("MAP workspace failed to load", error.name);
        view.querySelector("#snmkMap")?.remove();
        legacy.hidden = false;
        const alert = document.createElement("div");
        alert.className = "map-load-error";
        alert.setAttribute("role", "alert");
        alert.textContent = "Mobile Number and Email could not load. If retry fails, use Update-SNMK.bat to verify your files. ";
        const retry = document.createElement("button");
        retry.type = "button";
        retry.className = "btn btn-secondary";
        retry.textContent = "Retry MAP";
        retry.onclick = initMapView;
        alert.append(retry);
        view.prepend(alert);
    }
}

async function initNetworkMap() {
    // Local, permission-based location helper. No coordinates enter the network map.
    const localLocationMap = document.getElementById("mapLeafletContainer");
    if (localLocationMap && !document.getElementById("mapLocalLocationLink")) {
        const link = document.createElement("a");
        link.id = "mapLocalLocationLink";
        link.href = "/static/map-location.html";
        link.className = "btn btn-secondary";
        link.textContent = "Local Location & Calling Codes";
        localLocationMap.before(link);
    }
    console.log("[MAP] Initializing Enterprise Network Intelligence Workspace...");
    const tsEl = document.getElementById("mapLastUpdated");
    if (tsEl) tsEl.textContent = new Date().toLocaleTimeString();

    const assessIdEl = document.getElementById("mapAssessmentId");
    if (assessIdEl) assessIdEl.textContent = mapCurrentAssessmentId;

    // Initialize Leaflet Map before loading cards so vantage marker plots immediately
    initMapLeaflet();
    // Load Local Posture and Cards
    await loadMapHeaderAndCards();
    // Load Interfaces into selector
    await loadMapInterfaces();
    if (mapLeafletInstance) {
        setTimeout(() => mapLeafletInstance.invalidateSize(), 200);
    }
    // Connect WebSocket stream
    connectMapWebSocket();
    // Load initial devices & packets
    await loadDiscoveredDevices();
    await loadCapturedPackets(0, 100);
    await loadTrafficFlows();
}

// Bounded retry for the MAP cards: a single transient failure used to leave
// ISP/ASN/location blank until the page was reloaded.
async function _mapFetchJson(url, attempts = 3) {
    for (let attempt = 0; attempt < attempts; attempt += 1) {
        try {
            const res = await apiFetch(url);
            if (res.ok) return await res.json();
        } catch (e) { /* retry below */ }
        await new Promise(resolve => setTimeout(resolve, 600 * (attempt + 1)));
    }
    return {};
}

// 1. Load Header & 12 Metrics Cards
async function loadMapHeaderAndCards() {
    try {
        const [localRes, publicRes, captureRes] = await Promise.all([
            _mapFetchJson('/api/network/local-info'),
            _mapFetchJson('/api/network/public-ip'),
            _mapFetchJson('/api/network/capture/status')
        ]);

        const posture = localRes.posture || {};
        const publicIp = publicRes.ip || "Unreachable";

        // Update Header Strip
        const ifaceEl = document.getElementById("mapActiveIfaceBadge");
        if (ifaceEl) ifaceEl.textContent = posture.primary_interface || "Wi-Fi";

        const driverEl = document.getElementById("mapDriverBadge");
        if (driverEl) driverEl.textContent = posture.capture_driver_type || "Socket Monitor";

        // Card 1: Public IP
        const cardPubIp = document.getElementById("cardPublicIp");
        if (cardPubIp) cardPubIp.textContent = publicIp;

        // Card 2: Local IP
        const cardLocIp = document.getElementById("cardLocalIp");
        if (cardLocIp) cardLocIp.textContent = posture.local_ipv4 || "127.0.0.1";

        // Overview Vantage Point card
        const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
        setTxt("overviewHost", posture.hostname || "Unknown");
        setTxt("overviewLocalIp", posture.local_ipv4 || "—");
        setTxt("overviewGateway", posture.gateway_ip || "—");
        setTxt("overviewSubnet", posture.subnet_cidr || "—");
        setTxt("overviewDns", Array.isArray(posture.dns_servers) && posture.dns_servers.length ? posture.dns_servers.join(", ") : "—");
        setTxt("overviewPubIp", publicIp || "— (not measured)");

        // Card 10: Total Captured Packets
        const cardPkts = document.getElementById("cardTotalPackets");
        if (cardPkts) cardPkts.textContent = captureRes.packet_count || "0";

        // Card 11: Active Flows
        const cardFlows = document.getElementById("cardActiveFlows");
        if (cardFlows) cardFlows.textContent = captureRes.flow_count || "0";

        // Fetch IP Intelligence for Public IP to populate ISP, ASN, Location
        if (publicIp && publicIp !== "Unreachable") {
            const intelRes = await _mapFetchJson(`/api/network/ip-intelligence?ip=${encodeURIComponent(publicIp)}`);
            if (intelRes.success) {
                const isp = intelRes.isp || {};
                const geo = intelRes.geolocation || {};

                // Card 3: ISP
                const cardIsp = document.getElementById("cardIsp");
                if (cardIsp) cardIsp.textContent = (isp.isp || "Unknown ISP").substring(0, 24);

                // Card 4: ASN
                const cardAsn = document.getElementById("cardAsn");
                if (cardAsn) cardAsn.textContent = isp.asn || "AS-UNKNOWN";

                // Card 5: Location
                const cardLoc = document.getElementById("cardLocation");
                if (cardLoc) cardLoc.textContent = `${geo.city || "Unknown"}, ${geo.country || "Unknown"}`;

                // Overview Active Origin Infrastructure card
                setTxt("overviewIsp", isp.isp || "Unknown ISP");
                setTxt("overviewAsn", isp.asn || "AS-UNKNOWN");
                setTxt("overviewRegion", [geo.region, geo.country_code || geo.country].filter(Boolean).join(", ") || "Unknown");
                if (geo.latitude != null && geo.longitude != null) {
                    const latNum = Number(geo.latitude);
                    const lonNum = Number(geo.longitude);
                    setTxt("overviewCoords", `${latNum.toFixed(4)}°, ${lonNum.toFixed(4)}°`);
                    window._snmkGeoCoords = { lat: latNum, lon: lonNum };
                    setTxt("geoDecimalCoords", `${latNum.toFixed(4)}, ${lonNum.toFixed(4)}`);
                    if (geo.lat_dms && geo.lon_dms) setTxt("geoDmsCoords", `${geo.lat_dms}, ${geo.lon_dms}`);
                    if (geo.accuracy_radius_km) setTxt("geoAccuracy", `~${geo.accuracy_radius_km} km (${geo.source_provider || 'IP Intelligence'})`);
                    if (geo.timezone) setTxt("geoTimeZone", geo.timezone);
                }

                // Update Leaflet marker with public IP location
                if (Number.isFinite(geo.latitude) && Number.isFinite(geo.longitude) && mapLeafletInstance) {
                    updateMapVantagePoint(geo.latitude, geo.longitude, publicIp, isp.isp, geo.city);
                }
            } else {
                setTxt("cardIsp", "Unavailable");
                setTxt("cardLocation", "Unavailable");
            }
        } else {
            // Offline or no public address: do not leave the cards at "Resolving...".
            setTxt("cardIsp", "Unavailable (offline)");
            setTxt("cardLocation", "Unavailable (offline)");
        }
    } catch (err) {
        console.error("[MAP] Error loading posture:", err);
        // Never leave the cards stuck on "Resolving..." after a failed lookup.
        const setFallback = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
        setFallback("cardIsp", "Unavailable");
        setFallback("cardLocation", "Unavailable");
    }
}

// 2. Load Network Interfaces dropdown
async function loadMapInterfaces() {
    try {
        const res = await apiFetch('/api/network/interfaces').then(r => r.json());
        const sel = document.getElementById("mapInterfaceSelect");
        if (!sel || !res.interfaces) return;

        sel.innerHTML = "";
        const defaultOpt = document.createElement("option");
        defaultOpt.value = "default";
        defaultOpt.textContent = "Primary Host Interface (Auto)";
        sel.appendChild(defaultOpt);

        res.interfaces.forEach(ifc => {
            const opt = document.createElement("option");
            opt.value = ifc.name;
            const ipStr = ifc.ipv4_addresses.length ? `(${ifc.ipv4_addresses[0]})` : `(${ifc.interface_type})`;
            opt.textContent = `${ifc.name} ${ipStr} - ${ifc.is_up ? 'UP' : 'DOWN'}`;
            sel.appendChild(opt);
        });
    } catch (err) {
        console.error("[MAP] Error loading interfaces:", err);
    }
}

// 3. Connect WebSocket for live streaming
function connectMapWebSocket() {
    if (mapWsConnection && mapWsConnection.readyState === WebSocket.OPEN) return;
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/api/network/ws`;

    try {
        mapWsConnection = new WebSocket(wsUrl);
        mapWsConnection.onmessage = function(event) {
            try {
                const data = JSON.parse(event.data);
                if (data.type === "CAPTURE_STATUS") {
                    const st = data.status || {};
                    const cardPkts = document.getElementById("cardTotalPackets");
                    if (cardPkts && st.packet_count !== undefined) cardPkts.textContent = st.packet_count;

                    const cardFlows = document.getElementById("cardActiveFlows");
                    if (cardFlows && st.flow_count !== undefined) cardFlows.textContent = st.flow_count;

                    const statusPill = document.getElementById("mapSessionStatusPill");
                    if (statusPill) {
                        if (st.is_running) {
                            statusPill.className = "map-badge-pill badge-active";
                            statusPill.textContent = "CAPTURE ACTIVE (" + st.packet_count + " PKTS)";
                        } else {
                            statusPill.className = "map-badge-pill";
                            statusPill.textContent = "CAPTURE IDLE";
                        }
                    }
                }
            } catch (e) {}
        };
        mapWsConnection.onclose = function() {
            setTimeout(connectMapWebSocket, 5000);
        };
    } catch (e) {
        console.debug("[MAP] WebSocket initialization:", e);
    }
}

// 4. Start / Stop Analysis
async function startMapAnalysis() {
    const targetInput = document.getElementById("mapTargetInput");
    const target = targetInput ? targetInput.value.trim() : "";
    const ifaceSel = document.getElementById("mapInterfaceSelect");
    const iface = ifaceSel ? ifaceSel.value : "default";

    const authCheck = document.getElementById("mapAuthCheck");
    if (authCheck && !authCheck.checked) {
        alert("Please confirm authorization to assess this network scope before starting analysis.");
        return;
    }

    mapCurrentTarget = target;
    mapCaptureActive = true;
    mapCurrentAssessmentId = "MAP-" + Math.random().toString(36).substring(2, 8).toUpperCase();
    document.getElementById("mapAssessmentId").textContent = mapCurrentAssessmentId;

    const statusPill = document.getElementById("mapSessionStatusPill");
    if (statusPill) {
        statusPill.className = "map-badge-pill badge-active";
        statusPill.textContent = "ANALYSIS RUNNING";
    }

    // Start Packet Capture
    try {
        await apiFetch('/api/network/capture/start', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
                interface: iface,
                packet_limit: 200,
                duration_limit: 30
            })
        });
    } catch (e) {}

    // Start Device Discovery
    try {
        apiFetch('/api/network/discovery/start', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ authorized_confirmation: true })
        }).then(r => r.json()).then(data => {
            if (data.devices) renderDeviceTable(data.devices, data.comparison);
        });
    } catch (e) {}

    // Investigate target origin if specified
    if (target) {
        investigateOriginTarget(target);
    }

    // Poll captured packets after short delay
    setTimeout(() => {
        loadCapturedPackets(0, 100);
        loadTrafficFlows();
    }, 1500);
}

async function stopMapAnalysis() {
    mapCaptureActive = false;
    try {
        await apiFetch('/api/network/capture/stop', { method: 'POST' });
    } catch (e) {}

    const statusPill = document.getElementById("mapSessionStatusPill");
    if (statusPill) {
        statusPill.className = "map-badge-pill badge-online";
        statusPill.textContent = "ASSESSMENT COMPLETED";
    }
    loadCapturedPackets(0, 100);
    loadTrafficFlows();
}

function clearMapResults() {
    const targetInput = document.getElementById("mapTargetInput");
    if (targetInput) targetInput.value = "";
    document.getElementById("packetTableBody").innerHTML = `<tr><td colspan="10" style="text-align:center; padding:30px; color:#64748b;">No packet capture in progress. Click Start Analysis or Import PCAP.</td></tr>`;
    document.getElementById("packetTreeContent").innerHTML = `<div style="color:#64748b; padding:15px;">Select a packet from the list above to inspect its protocol layers.</div>`;
    document.getElementById("packetHexBytes").textContent = "0000  -- -- -- -- -- -- -- --  -- -- -- -- -- -- -- --";
    document.getElementById("packetHexAscii").textContent = "................";
}

function setQuickTarget(val) {
    const input = document.getElementById("mapTargetInput");
    if (input) {
        input.value = val;
        input.focus();
    }
}

// 5. Tab Switching
function switchMapTab(tabName) {
    document.querySelectorAll('.map-tab-btn').forEach(btn => btn.classList.remove('active'));
    document.querySelectorAll('.map-tab-pane').forEach(pane => pane.classList.remove('active'));

    const btn = document.getElementById(`tabBtn_${tabName}`);
    if (btn) {
        btn.classList.add('active');
        // The MAP tab strip scrolls horizontally: keep the active tab visible.
        try { if (tabName === 'overview' && btn.closest('.snmk-unified')) {
            btn.parentElement.scrollLeft = 0;
        } else btn.scrollIntoView({ inline: 'center', block: 'nearest' }); } catch (e) { /* older browsers */ }
    }

    const pane = document.getElementById(`tabPane_${tabName}`);
    if (pane) pane.classList.add('active');

    // Trigger specific loaders based on tab
    if (tabName === 'overview' && mapLeafletInstance) {
        setTimeout(() => mapLeafletInstance.invalidateSize(), 150);
    } else if (tabName === 'packets') {
        loadCapturedPackets(0, 100);
    } else if (tabName === 'flows') {
        loadTrafficFlows();
    } else if (tabName === 'devices') {
        loadDiscoveredDevices();
    } else if (tabName === 'wifi') {
        loadWifiIntelligence();
    } else if (tabName === 'geolocation') {
        setTimeout(() => { if (mapLeafletInstance) mapLeafletInstance.invalidateSize(); }, 150);
    } else if (tabName === 'metadata') {
        loadMetadataEngineHealth();
        if (typeof loadForensicHealth === 'function') loadForensicHealth();
    }
}

// 6. Packet Analyzer (Wireshark Grid & Inspector)
async function loadCapturedPackets(offset = 0, limit = 100) {
    const filterInput = document.getElementById("packetFilterInput");
    const filterQuery = filterInput ? filterInput.value.trim() : "";

    try {
        const url = `/api/network/capture/packets?offset=${offset}&limit=${limit}&filter=${encodeURIComponent(filterQuery)}`;
        const res = await apiFetch(url).then(r => r.json());
        const tbody = document.getElementById("packetTableBody");
        if (!tbody) return;

        if (!res.packets || res.packets.length === 0) {
            tbody.innerHTML = `<tr><td colspan="10" style="text-align:center; padding:30px; color:#64748b;">No frames match current filter. Start capture or upload PCAP.</td></tr>`;
            return;
        }

        tbody.innerHTML = "";
        res.packets.forEach(p => {
            const tr = document.createElement("tr");
            tr.className = "packet-row";
            if (mapSelectedPacketNo === p.no) tr.classList.add("selected");
            tr.onclick = () => selectPacket(p.no, tr);

            const esc = escapeHtml;
            const protoRaw = String(p.protocol || 'unknown').toLowerCase().replace(/[^a-z0-9_-]/g, '');
            const protoBadge = `<span class="proto-badge proto-${protoRaw}">${esc(p.protocol)}</span>`;

            tr.innerHTML = `
                <td>${esc(p.no)}</td>
                <td>${esc(p.time_str)}</td>
                <td>${esc(p.source_ip)}</td>
                <td>${esc(p.destination_ip)}</td>
                <td>${esc(p.source_port || '-')}</td>
                <td>${esc(p.destination_port || '-')}</td>
                <td>${protoBadge}</td>
                <td>${esc(p.length)}</td>
                <td>${esc(p.interface)}</td>
                <td style="max-width:320px; overflow:hidden; text-overflow:ellipsis;">${esc(p.info)}</td>
            `;
            tbody.appendChild(tr);
        });
    } catch (err) {
        console.error("[MAP] Error loading packets:", err);
    }
}

async function selectPacket(pktNo, rowEl) {
    mapSelectedPacketNo = pktNo;
    document.querySelectorAll(".packet-row").forEach(r => r.classList.remove("selected"));
    if (rowEl) rowEl.classList.add("selected");

    try {
        const res = await apiFetch(`/api/network/capture/packet/${pktNo}`).then(r => r.json());
        if (!res.success || !res.packet) return;

        const pkt = res.packet;
        const treeContainer = document.getElementById("packetTreeContent");
        if (treeContainer) {
            let treeHtml = "";
            // Frame info
            treeHtml += `<div class="tree-node"><div class="tree-header">? Frame ${escapeHtml(pkt.frame_info['Frame Number'])}: ${escapeHtml(pkt.frame_info['Frame Length'])} on interface ${escapeHtml(pkt.frame_info['Capture Interface'])}</div><div class="tree-fields">`;
            for (const [k, v] of Object.entries(pkt.frame_info)) {
                treeHtml += `<div class="tree-field"><span>${escapeHtml(k)}:</span><strong>${escapeHtml(v)}</strong></div>`;
            }
            treeHtml += `</div></div>`;

            // Layer details
            for (const [layerName, fields] of Object.entries(pkt.layer_fields || {})) {
                treeHtml += `<div class="tree-node"><div class="tree-header">? ${escapeHtml(layerName)}</div><div class="tree-fields">`;
                for (const [k, v] of Object.entries(fields)) {
                    treeHtml += `<div class="tree-field"><span>${escapeHtml(k)}:</span><strong>${escapeHtml(v)}</strong></div>`;
                }
                treeHtml += `</div></div>`;
            }

            treeContainer.innerHTML = treeHtml;
        }

        // Wireshark Raw Hex Dump
        const hexBytes = document.getElementById("packetHexBytes");
        const hexAscii = document.getElementById("packetHexAscii");
        if (hexBytes && hexAscii) {
            hexBytes.textContent = pkt.hex_dump || "No payload";
            hexAscii.textContent = pkt.ascii_dump || "";
        }
    } catch (err) {
        console.error("[MAP] Error selecting packet:", err);
    }
}

function applyPacketFilter() {
    loadCapturedPackets(0, 100);
}

// 7. PCAP File Upload & Dissection
async function uploadPcapFile(inputEl) {
    if (!inputEl.files || !inputEl.files[0]) return;
    const file = inputEl.files[0];

    const formData = new FormData();
    formData.append("file", file);

    const btn = document.getElementById("btnImportPcap");
    if (btn) btn.textContent = "Analyzing PCAP...";

    try {
        const res = await apiFetch('/api/network/pcap/upload', {
            method: 'POST',
            body: formData
        }).then(r => r.json());

        if (res.success) {
            alert(`PCAP Analysis Complete: ${res.total_packets} frames parsed across ${res.flows_count} communication flows. SHA256: ${res.sha256.substring(0, 16)}...`);
            loadCapturedPackets(0, 100);
            loadTrafficFlows();
            switchMapTab('packets');
        } else {
            alert(`PCAP Analysis Failed: ${res.error || 'Invalid file format.'}`);
        }
    } catch (err) {
        alert(`Upload error: ${err.message}`);
    } finally {
        if (btn) btn.textContent = "Import PCAP/PCAPNG";
        inputEl.value = "";
    }
}

// 8. Traffic Flows (Conversations)
async function loadTrafficFlows() {
    try {
        const res = await apiFetch('/api/network/flows').then(r => r.json());
        const tbody = document.getElementById("flowsTableBody");
        if (!tbody) return;

        if (!res.flows || res.flows.length === 0) {
            tbody.innerHTML = `<tr><td colspan="8" style="text-align:center; padding:25px; color:#64748b;">No active conversations recorded. Start an assessment or import a PCAP.</td></tr>`;
            return;
        }

        tbody.innerHTML = "";
        res.flows.forEach(f => {
            const tr = document.createElement("tr");
            const protoClass = String(f.protocol || 'unknown').toLowerCase().replace(/[^a-z0-9_-]/g, '');
            tr.innerHTML = `
                <td><code>${escapeHtml(f.source_ip)}:${escapeHtml(f.source_port)}</code></td>
                <td><code>${escapeHtml(f.destination_ip)}:${escapeHtml(f.destination_port)}</code></td>
                <td><span class="proto-badge proto-${protoClass}">${escapeHtml(f.protocol)}</span></td>
                <td>${escapeHtml(f.packets_sent)} / ${escapeHtml(f.packets_received)}</td>
                <td>${(Number(f.bytes_sent) / 1024).toFixed(1)} KB / ${(Number(f.bytes_received) / 1024).toFixed(1)} KB</td>
                <td>${escapeHtml(f.first_seen)}</td>
                <td>${escapeHtml(f.last_seen)}</td>
                <td><span class="map-badge-pill badge-online">${escapeHtml(f.state)}</span></td>
            `;
            tbody.appendChild(tr);
        });
    } catch (err) {
        console.error("[MAP] Error loading flows:", err);
    }
}

// 9. Device Discovery Table
async function loadDiscoveredDevices() {
    try {
        const res = await apiFetch('/api/network/devices').then(r => r.json());
        if (res.devices) {
            renderDeviceTable(res.devices, null);
            const cardDevs = document.getElementById("cardConnectedDevices");
            if (cardDevs) cardDevs.textContent = `${res.devices.length} Devices`;
        }
    } catch (err) {
        console.error("[MAP] Error loading devices:", err);
    }
}

function renderDeviceTable(devices, comparison) {
    const tbody = document.getElementById("devicesTableBody");
    if (!tbody) return;

    if (!devices || devices.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding:25px; color:#64748b;">No local devices discovered. Ensure interface has subnet access.</td></tr>`;
        return;
    }

    tbody.innerHTML = "";
    devices.forEach(d => {
        const tr = document.createElement("tr");
        const statusBadge = d.is_gateway
            ? `<span class="map-badge-pill badge-purple">GATEWAY</span>`
            : (d.status === 'NEW' ? `<span class="map-badge-pill badge-active">NEW</span>` : `<span class="map-badge-pill badge-online">ACTIVE</span>`);

        tr.innerHTML = `
            <td><code>${escapeHtml(d.ip)}</code></td>
            <td><code>${escapeHtml(d.mac_address || 'Unresolved')}</code></td>
            <td>${escapeHtml(d.vendor || 'Unknown Vendor')}</td>
            <td>${escapeHtml(d.hostname || 'None')}</td>
            <td>${escapeHtml(d.device_type)}</td>
            <td>${d.response_time_ms ? escapeHtml(d.response_time_ms) + ' ms' : 'Reachability OK'}</td>
            <td>${statusBadge}</td>
        `;
        tbody.appendChild(tr);
    });

    // Update diff alert if comparison present
    const diffEl = document.getElementById("discoveryDiffAlert");
    if (diffEl && comparison) {
        diffEl.style.display = "block";
        diffEl.innerHTML = `<strong>Baseline Comparison:</strong> ${escapeHtml(comparison.current_count)} active endpoints | ${escapeHtml(comparison.new_devices_count)} new devices detected | ${escapeHtml(comparison.changed_devices_count)} MAC changes`;
    }
}

// 10. Origin Investigation
async function investigateOriginTarget(target) {
    try {
        const res = await apiFetch('/api/network/origin/investigate', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ target: target, authorized_confirmation: true })
        }).then(r => r.json());

        if (res.success && res.origin) {
            const o = res.origin;
            const targetEl = document.getElementById("originTargetDisplay");
            if (targetEl) targetEl.textContent = o.target;

            const classEl = document.getElementById("originClassificationDisplay");
            if (classEl) classEl.textContent = o.origin_classification;

            const ispEl = document.getElementById("originIspDisplay");
            if (ispEl && o.isp_info) ispEl.textContent = `${o.isp_info.isp} (${o.isp_info.asn})`;

            const geoEl = document.getElementById("originGeoDisplay");
            if (geoEl && o.geo_info) geoEl.textContent = `${o.geo_info.city || 'Unknown'}, ${o.geo_info.country || 'N/A'} [${o.geo_info.latitude}, ${o.geo_info.longitude}]`;

            const evList = document.getElementById("originEvidenceList");
            if (evList && o.classification_evidence) {
                evList.innerHTML = o.classification_evidence.map(e => `<li>${escapeHtml(e)}</li>`).join('');
            }
        }
    } catch (err) {
        console.error("[MAP] Origin investigation error:", err);
    }
}

// 11. DNS Intelligence
async function runDnsLookup() {
    const input = document.getElementById("dnsTargetInput");
    const domain = input?.value.trim();
    const tbody = document.getElementById("dnsRecordsTableBody");
    const button = document.getElementById("dnsResolveButton");
    if (!tbody || button?.disabled) return;
    const statusEl = document.getElementById("dnsSecStatusDisplay");
    const tunnelEl = document.getElementById("dnsTunnelDisplay");
    const showMessage = message => {
        const cell = document.createElement("td");
        cell.colSpan = 5;
        cell.setAttribute("role", "status");
        cell.textContent = message;
        const row = document.createElement("tr");
        row.appendChild(cell);
        tbody.replaceChildren(row);
    };
    if (statusEl) statusEl.textContent = "Not checked";
    if (tunnelEl) {
        tunnelEl.textContent = "Not checked";
        tunnelEl.style.color = "";
    }
    if (!domain) return showMessage("Enter a domain or IP address.");
    showMessage("Waiting for DNS results…");
    if (button) button.disabled = true;
    input.readOnly = true;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 30000);
    try {
        const res = await apiFetch(`/api/network/dns?target=${encodeURIComponent(domain)}`, {signal: controller.signal}).then(r => r.json());
        if (!Array.isArray(res?.records)) return showMessage("Invalid DNS response. Check server logs.");
        if (!res.records.length) return showMessage("No DNS records returned.");
        tbody.replaceChildren();
        res.records.forEach(r => {
            const tr = document.createElement("tr");
            tr.innerHTML = `
                <td><strong>${escapeHtml(r.record_type)}</strong></td>
                <td><code>${escapeHtml(r.value)}</code></td>
                <td>${escapeHtml(r.ttl)}s</td>
                <td>${escapeHtml(r.response_time_ms)} ms</td>
                <td>${escapeHtml(r.resolver)}</td>
            `;
            tbody.appendChild(tr);
        });

        if (statusEl) statusEl.textContent = res.dnssec_status || "Unknown";
        if (tunnelEl) {
            tunnelEl.textContent = res.heuristic_evaluation || "Unknown";
            if (res.tunneling_anomaly_detected === true) tunnelEl.style.color = '#ef4444';
        }
    } catch (err) {
        if (err?.status === 401) showMessage("Sign in again to view DNS results.");
        else if (err?.status === 403) showMessage("Access denied. Check your permissions.");
        else if (controller.signal.aborted || err?.code === "timeout") showMessage("DNS request timed out. Try again.");
        else showMessage("DNS request failed. Check your connection and server logs.");
    } finally {
        if (button) button.disabled = false;
        clearTimeout(timer);
        input.readOnly = false;
    }
}

// 12. Routing & Path Tracing
async function runRouteTrace() {
    const input = document.getElementById("routeTargetInput");
    const target = input?.value.trim();
    const tbody = document.getElementById("routeHopsTableBody");
    if (!tbody || tbody.getAttribute('aria-busy') === 'true') return;
    const button = document.querySelector('button[onclick="runRouteTrace()"]');
    const showStatus = message => {
        const cell = document.createElement('td');
        cell.colSpan = 7;
        cell.style.padding = '20px';
        cell.setAttribute('role', 'status');
        cell.textContent = message;
        const row = document.createElement('tr');
        row.appendChild(cell);
        tbody.replaceChildren(row);
    };
    if (!target) return showStatus('Enter a target first.');
    const controller = new AbortController();
    // Bound the response body read too. The API client clears its timer at headers.
    const timer = setTimeout(() => controller.abort(), 30000);
    tbody.setAttribute('aria-busy', 'true');
    if (button) button.disabled = true;
    showStatus('Waiting for route diagnostics…');
    try {
        const response = await apiFetch('/api/network/route/analyze', {
            method: 'POST',
            signal: controller.signal,
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ target: target, max_hops: 15, timeout: 2.0 })
        });
        const res = await response.json();
        if (!Array.isArray(res?.hops)) return showStatus('Invalid route response. Check the server logs.');
        if (!res.hops.length) return showStatus('No route hops were returned.');
        tbody.replaceChildren();
        res.hops.forEach(h => {
            const tr = document.createElement("tr");
            const rttStr = h.avg_rtt_ms !== null ? `${escapeHtml(h.avg_rtt_ms)} ms` : `* (${escapeHtml(h.packet_loss_pct)}% loss)`;
            const locStr = h.city ? `${escapeHtml(h.city)}, ${escapeHtml(h.country || '')}` : 'Local / ISP Transit';
            tr.innerHTML = `
                <td><strong>${escapeHtml(h.hop)}</strong></td>
                <td><code>${escapeHtml(h.ip)}</code></td>
                <td>${rttStr}</td>
                <td>${escapeHtml(h.packet_loss_pct)}%</td>
                <td>${escapeHtml(h.asn || 'Transit')}</td>
                <td>${escapeHtml(h.isp || 'Backbone')}</td>
                <td>${locStr}</td>
            `;
            tbody.appendChild(tr);
        });
    } catch (err) {
        if (controller.signal.aborted || err.code === 'timeout') {
            showStatus('Timed out after 30 seconds. No route result received. Check the server before retrying.');
        } else if (err.status === 401) {
            showStatus('Session expired. Sign in again.');
        } else if (err.status === 403) {
            showStatus('Access denied. Check scope and permissions.');
        } else if (err.status === 400 || err.status === 422) {
            showStatus('Invalid route request. Check the target.');
        } else {
            showStatus('Route diagnostics failed. Check your connection and the server logs.');
        }
    } finally {
        clearTimeout(timer);
        tbody.setAttribute('aria-busy', 'false');
        if (button) button.disabled = false;
    }
}

// 13. Internet Speed Benchmark
async function runSpeedBenchmark() {
    const btn = document.getElementById("btnRunSpeedTest");
    if (btn) { btn.disabled = true; btn.textContent = "Benchmarking..."; }

    try {
        const res = await apiFetch('/api/network/speed-test', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ include_upload: true, duration_seconds: 5 })
        }).then(r => r.json());

        if (res.success && res.result) {
            const r = res.result;
            const dlEl = document.getElementById("gaugeDownloadVal");
            if (dlEl) dlEl.textContent = r.download_mbps;

            const ulEl = document.getElementById("gaugeUploadVal");
            if (ulEl) ulEl.textContent = r.upload_mbps;

            const pingEl = document.getElementById("gaugePingVal");
            if (pingEl) pingEl.textContent = r.ping_ms;

            const jitterEl = document.getElementById("gaugeJitterVal");
            if (jitterEl) jitterEl.textContent = r.jitter_ms;

            // Also update top KPI cards
            const cardDl = document.getElementById("cardDownloadSpeed");
            if (cardDl) cardDl.textContent = `${r.download_mbps} Mbps`;
            const cardUl = document.getElementById("cardUploadSpeed");
            if (cardUl) cardUl.textContent = `${r.upload_mbps} Mbps`;
            const cardPing = document.getElementById("cardPingLatency");
            if (cardPing) cardPing.textContent = `${r.ping_ms} ms`;

            // Network health reflects the measurement that just ran.
            const loss = Number(r.packet_loss_pct ?? 0);
            const healthEl = document.getElementById("cardNetworkHealth");
            const healthSub = document.getElementById("cardNetworkHealthSub");
            if (healthEl) {
                healthEl.textContent = loss === 0 ? "OPTIMAL" : (loss < 5 ? "DEGRADED" : "POOR");
                healthEl.style.color = loss === 0 ? "#34d399" : (loss < 5 ? "#f59e0b" : "#ef4444");
            }
            if (healthSub) healthSub.textContent = `${loss}% packet loss · ${r.ping_ms} ms RTT · jitter ${r.jitter_ms} ms (just measured)`;
        }
    } catch (err) {
        alert(`Speed benchmark error: ${err.message}`);
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = "Start Speed Benchmark"; }
    }
}

// 14. Wi-Fi Intelligence
async function loadWifiIntelligence() {
    try {
        const res = await apiFetch('/api/network/wifi').then(r => r.json());
        if (res.success && res.wifi) {
            const w = res.wifi;
            const ssidEl = document.getElementById("wifiSsidDisplay");
            if (ssidEl) ssidEl.textContent = w.ssid || "Connected";

            const bssidEl = document.getElementById("wifiBssidDisplay");
            if (bssidEl) bssidEl.textContent = w.bssid || "N/A";

            const sigEl = document.getElementById("wifiSignalDisplay");
            if (sigEl) sigEl.textContent = `${w.signal_pct}% (${w.rssi_dbm || '-'} dBm)`;

            const chanEl = document.getElementById("wifiChannelDisplay");
            if (chanEl) chanEl.textContent = `${w.channel || 'Auto'} (${w.band || '5 GHz'})`;

            const qualEl = document.getElementById("wifiQualityDisplay");
            if (qualEl) qualEl.textContent = w.quality_assessment;

            const authEl = document.getElementById("wifiAuthDisplay");
            if (authEl) authEl.textContent = w.auth_cipher || "WPA2";
        }
    } catch (err) {
        console.error("[MAP] Wi-Fi error:", err);
    }
}

// 15. Leaflet Global Interactive Map
function initMapLeaflet() {
    const container = document.getElementById("mapLeafletContainer");
    if (!container || mapLeafletInstance) return;

    if (typeof L === 'undefined') {
        container.innerHTML = `<div style="padding:40px; text-align:center; color:#64748b;">Interactive World Map loaded. Connect network target to visualize geolocation.</div>`;
        return;
    }

    try {
        const tools = document.createElement('div');
        tools.className = 'smMapTools';
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn btn-secondary';
        button.textContent = 'Load street tiles';
        const note = document.createElement('span');
        note.setAttribute('role', 'status');
        tools.append(button, note);
        container.after(tools);
        mapLeafletInstance = window.snmkBaseMap(container, button, note);
        setTimeout(() => { if (mapLeafletInstance) mapLeafletInstance.invalidateSize(); }, 250);
    } catch (err) {
        console.error("[MAP] Leaflet initialization error:", err);
    }
}

function updateMapVantagePoint(lat, lon, ip, isp, city) {
    if (!mapLeafletInstance || typeof L === 'undefined') return;
    try {
        mapLeafletInstance.setView([lat, lon], 7);
        const marker = L.circleMarker([lat, lon], {
            radius: 8,
            fillColor: "#38bdf8",
            color: "#0284c7",
            weight: 2,
            opacity: 1,
            fillOpacity: 0.8
        }).addTo(mapLeafletInstance);

        marker.bindPopup(`<b>Monitoring Vantage Point</b><br>IP: ${escapeHtml(ip)}<br>ISP: ${escapeHtml(isp)}<br>City: ${escapeHtml(city)}<br>Coordinates: ${escapeHtml(lat)}, ${escapeHtml(lon)}`).openPopup();
    } catch (e) {}
}

// 16. AI Investigation Assistant
async function askMapAi(queryText) {
    const input = document.getElementById("mapAiQueryInput");
    const q = queryText || (input ? input.value.trim() : "");
    if (!q) return;

    const respArea = document.getElementById("mapAiResponseArea");
    if (respArea) respArea.innerHTML = `<div style="color:#38bdf8;">Querying MAP AI Network Intelligence Agent for: <em>"${escapeHtml(q)}"</em>...</div>`;

    try {
        const res = await apiFetch('/api/network/ai/query', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ query: q })
        }).then(r => r.json());

        if (res.success && res.result) {
            const out = res.result;
            // Escape before applying a deliberately small markdown subset.
            let formatted = escapeHtml(out.response || '')
                .replace(/^### (.*$)/gim, '<h4 style="color:#38bdf8; margin:10px 0 4px 0;">$1</h4>')
                .replace(/^## (.*$)/gim, '<h3 style="color:#818cf8; margin:12px 0 6px 0;">$1</h3>')
                .replace(/\*\*(.*?)\*\*/gim, '<strong>$1</strong>')
                .replace(/\*(.*?)\*/gim, '<em>$1</em>')
                .replace(/`([^`]+)`/gim, '<code style="background:#0f172a; padding:2px 5px; border-radius:4px; color:#38bdf8;">$1</code>')
                .replace(/^\- (.*$)/gim, '<li style="margin-left:18px;">$1</li>');
            const citations = out.evidence_citations
                ? out.evidence_citations.map(c => escapeHtml(c)).join(', ')
                : 'Direct telemetry';

            respArea.innerHTML = `
                <div style="font-size:11px; color:#94a3b8; margin-bottom:8px; border-bottom:1px solid #334155; padding-bottom:4px;">
                    Model: <strong>${escapeHtml(out.model_used)}</strong> (${escapeHtml(out.provider_used)}) | Citations: ${citations}
                </div>
                <div>${formatted}</div>
            `;
        }
    } catch (err) {
        if (respArea) respArea.innerHTML = `<div style="color:#ef4444;">AI Query failed: ${escapeHtml(err.message)}</div>`;
    }
}

// 17. Reports & Export
async function generateCurrentMapReport() {
    console.log("[MAP] Starting generateCurrentMapReport()...");
    const btn = document.getElementById("btnGenerateReport");
    if (btn) btn.textContent = "Compiling Report...";

    try {
        const res = await apiFetch('/api/network/report/generate', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
                assessment_id: mapCurrentAssessmentId,
                target: mapCurrentTarget
            })
        }).then(r => r.json());

        console.log("[MAP] Report response received: success=" + (res ? res.success : false));
        if (res.success && res.report) {
            const r = res.report;
            // Update report preview
            const prevEl = document.getElementById("mapReportPreview");
            if (prevEl) {
                prevEl.textContent = JSON.stringify(r, null, 2);
                console.log("[MAP] Updated #mapReportPreview with length: " + prevEl.textContent.length);
            }

            // Update download links
            const pdfBtn = document.getElementById("btnDlPdf");
            if (pdfBtn) pdfBtn.onclick = () => window.open(`/api/network/report/${r.report_id}/download?format=pdf`, '_blank');
            const htmlBtn = document.getElementById("btnDlHtml");
            if (htmlBtn) htmlBtn.onclick = () => window.open(`/api/network/report/${r.report_id}/download?format=html`, '_blank');
            const mdBtn = document.getElementById("btnDlMd");
            if (mdBtn) mdBtn.onclick = () => window.open(`/api/network/report/${r.report_id}/download?format=md`, '_blank');
            const jsonBtn = document.getElementById("btnDlJson");
            if (jsonBtn) jsonBtn.onclick = () => window.open(`/api/network/report/${r.report_id}/download?format=json`, '_blank');

            alert(`Report Generated Successfully!\nReport ID: ${r.report_id}\nTarget: ${r.target || 'Current Network'}\nFrames: ${r.packet_forensics ? r.packet_forensics.total_packets : 0}`);
        }
    } catch (err) {
        alert(`Report generation error: ${err.message}`);
    } finally {
        if (btn) btn.textContent = "Generate Intelligence Report";
    }
}

// Register global MAP controller
window.initMapView = initMapView;
window.startMapAnalysis = startMapAnalysis;
window.stopMapAnalysis = stopMapAnalysis;
window.clearMapResults = clearMapResults;
window.setQuickTarget = setQuickTarget;
window.switchMapTab = switchMapTab;
window.applyPacketFilter = applyPacketFilter;
window.uploadPcapFile = uploadPcapFile;
window.runDnsLookup = runDnsLookup;
window.runRouteTrace = runRouteTrace;
window.runSpeedBenchmark = runSpeedBenchmark;
window.askMapAi = askMapAi;
window.generateCurrentMapReport = generateCurrentMapReport;


function copyGeoCoordinates() {
    const coords = window._snmkGeoCoords;
    const text = coords ? `${coords.lat.toFixed(4)}, ${coords.lon.toFixed(4)}` : (document.getElementById("geoDecimalCoords")?.textContent || "");
    if (!text || text === "—") return;
    navigator.clipboard?.writeText(text).then(() => {
        const st = document.getElementById("geocodeStatusMsg");
        if (st) st.textContent = `Copied ${text} to clipboard.`;
    }).catch(() => {});
}

function openCurrentCoordsOsm() {
    const coords = window._snmkGeoCoords;
    const lat = coords ? coords.lat : 0;
    const lon = coords ? coords.lon : 0;
    window.open(`https://www.openstreetmap.org/?mlat=${encodeURIComponent(lat)}&mlon=${encodeURIComponent(lon)}#map=12/${encodeURIComponent(lat)}/${encodeURIComponent(lon)}`, '_blank');
}

async function forwardGeocodeAction() {
    const input = document.getElementById("geocodeInput");
    const status = document.getElementById("geocodeStatusMsg");
    const q = input ? input.value.trim() : "";
    if (!q) {
        if (status) status.textContent = "Enter an address or coordinates (lat, lon) first.";
        return;
    }
    if (status) status.textContent = "Querying geocoding service...";
    const latLonMatch = q.match(/^\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*$/);
    try {
        let data;
        if (latLonMatch) {
            const res = await apiFetch('/api/network/geolocation/reverse', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ latitude: parseFloat(latLonMatch[1]), longitude: parseFloat(latLonMatch[2]) })
            });
            data = await res.json();
            if (status) status.textContent = data.display_name || `Reverse geocode resolved (${latLonMatch[1]}, ${latLonMatch[2]}).`;
        } else {
            const res = await apiFetch('/api/network/geolocation/forward', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ query: q })
            });
            data = await res.json();
            if (data.latitude != null && data.longitude != null) {
                const latNum = Number(data.latitude);
                const lonNum = Number(data.longitude);
                window._snmkGeoCoords = { lat: latNum, lon: lonNum };
                const decEl = document.getElementById("geoDecimalCoords");
                if (decEl) decEl.textContent = `${latNum.toFixed(4)}, ${lonNum.toFixed(4)}`;
                if (mapLeafletInstance) updateMapVantagePoint(latNum, lonNum, q, "Geocoded Location", data.display_name || q);
                if (status) status.textContent = `${data.display_name || q} (${latNum.toFixed(4)}, ${lonNum.toFixed(4)})`;
            } else {
                if (status) status.textContent = data.error || "Location could not be resolved.";
            }
        }
    } catch (err) {
        if (status) status.textContent = `Geocoding request failed: ${err.message}`;
    }
}

function requestDeviceGpsAction() {
    const status = document.getElementById("geocodeStatusMsg");
    if (!navigator.geolocation) {
        if (status) status.textContent = "Browser Geolocation API is unavailable.";
        return;
    }
    if (status) status.textContent = "Requesting browser location permission...";
    navigator.geolocation.getCurrentPosition(
        (pos) => {
            const lat = pos.coords.latitude;
            const lon = pos.coords.longitude;
            window._snmkGeoCoords = { lat, lon };
            const decEl = document.getElementById("geoDecimalCoords");
            if (decEl) decEl.textContent = `${lat.toFixed(4)}, ${lon.toFixed(4)}`;
            const accEl = document.getElementById("geoAccuracy");
            if (accEl && pos.coords.accuracy) accEl.textContent = `±${Math.round(pos.coords.accuracy)} m (Browser GPS)`;
            if (mapLeafletInstance) updateMapVantagePoint(lat, lon, "Device GPS", "Local Browser", "Current Position");
            if (status) status.textContent = `Device coordinates acquired: ${lat.toFixed(4)}, ${lon.toFixed(4)}`;
        },
        (err) => {
            if (status) status.textContent = `Location permission declined or unavailable (${err.message}).`;
        },
        { enableHighAccuracy: false, timeout: 8000 }
    );
}
window.copyGeoCoordinates = copyGeoCoordinates;
window.openCurrentCoordsOsm = openCurrentCoordsOsm;
window.forwardGeocodeAction = forwardGeocodeAction;
window.requestDeviceGpsAction = requestDeviceGpsAction;

// =========================================================================
// Metadata Intelligence (EXIF / GPS / removal) - isolated from network data
// =========================================================================
let metadataCurrentId = null;
let metadataCurrentData = null;

// Internal Metadata sections (they do not replace the MAP top-level tabs).
const METADATA_SUBPANES = {
    viewer: 'metadataSubViewer',
    gps: 'metadataSubGps',
    removal: 'metadataSubRemoval',
    forensic: 'metadataSubForensic',
    evidence: 'metadataSubEvidence'
};

function switchMetadataSubtab(name, btn) {
    Object.entries(METADATA_SUBPANES).forEach(([key, id]) => {
        const pane = document.getElementById(id);
        if (!pane) return;
        pane.style.display = key === name ? (pane.dataset.display || 'block') : 'none';
    });
    document.querySelectorAll('.metadata-subtab-btn').forEach(button => {
        const active = button.dataset.metadataSubtab === name;
        button.classList.toggle('btn-primary', active);
        button.classList.toggle('btn-secondary', !active);
        button.setAttribute('aria-selected', active ? 'true' : 'false');
        button.setAttribute('role', 'tab');
    });
}
let imageGpsLayer = null;
let imageGpsMarker = null;

function _metadataStatus(message, isError) {
    const el = document.getElementById('metadataUploadStatus');
    if (!el) return;
    el.style.color = isError ? 'var(--crit, #ef4444)' : 'var(--text-muted)';
    el.textContent = message;
}

function _metadataErrorText(data, res) {
    const detail = data && data.detail;
    if (detail && typeof detail === 'object') return detail.message || detail.error || JSON.stringify(detail);
    return detail || (data && data.message) || `HTTP ${res.status}`;
}

async function _metadataUpload(file) {
    const form = new FormData();
    form.append('file', file);
    _metadataStatus(`Uploading ${file.name}...`);
    try {
        const res = await apiFetch('/api/metadata/upload', { method: 'POST', body: form, timeout: 300000 });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) { _metadataStatus(`Upload failed: ${_metadataErrorText(data, res)}`, true); return; }
        await _metadataLoaded(data);
    } catch (e) { _metadataStatus(`Upload failed: ${e.message}`, true); }
}

function handleMetadataFileSelect(input) {
    const file = input && input.files && input.files[0];
    if (file) _metadataUpload(file);
}

function handleMetadataDrop(event) {
    event.preventDefault();
    const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
    if (file) _metadataUpload(file);
}

async function importMetadataUrl() {
    const input = document.getElementById('metadataUrlInput');
    const url = ((input && input.value) || '').trim();
    if (!url) { _metadataStatus('Enter a public image URL.', true); return; }
    _metadataStatus('Downloading image from URL...');
    try {
        const res = await apiFetch('/api/metadata/import-url', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url }), timeout: 300000
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) { _metadataStatus(`URL import failed: ${_metadataErrorText(data, res)}`, true); return; }
        await _metadataLoaded(data);
    } catch (e) { _metadataStatus(`URL import failed: ${e.message}`, true); }
}

async function _metadataLoaded(data) {
    metadataCurrentId = data.analysis_id;
    const info = data.file_info || {};
    _metadataStatus('Image ready. Analyzing metadata...');
    const preview = document.getElementById('metadataPreviewImg');
    if (preview) {
        preview.src = `/api/metadata/${encodeURIComponent(metadataCurrentId)}/image?t=${Date.now()}`;
        preview.style.display = 'block';
    }
    const infoEl = document.getElementById('metadataFileInfo');
    if (infoEl) {
        infoEl.innerHTML = `<strong>${escapeHtml(info.original_filename || 'image')}</strong><br>` +
            `${escapeHtml(info.format || '?')} · ${escapeHtml(info.width)}x${escapeHtml(info.height)} · ${(Number(info.file_size || 0) / 1024).toFixed(1)} KB · ${escapeHtml(info.mime_type || '')}`;
    }
    const analyzeBtn = document.getElementById('metadataAnalyzeBtn');
    if (analyzeBtn) analyzeBtn.disabled = false;
    const deleteBtn = document.getElementById('metadataDeleteBtn');
    if (deleteBtn) deleteBtn.disabled = false;
    const saveBtn = document.getElementById('metadataSaveBtn');
    if (saveBtn) saveBtn.disabled = false;
    await analyzeMetadata();
}

function _metadataExpired() {
    // Analyses are temporary (TTL) and in-memory: after a server restart or
    // expiry the id is gone. Reset the panel instead of showing a stale result.
    _metadataStatus('This analysis expired (server restart or temporary-file TTL). Please upload the image again.', true);
    metadataCurrentId = null;
    metadataCurrentData = null;
    clearImageGpsOverlay();
    const tbody = document.getElementById('metadataTableBody');
    if (tbody) tbody.innerHTML = '<tr><td colspan="4" style="text-align:center; color:var(--text-muted); padding:18px;">Upload an image to inspect its metadata.</td></tr>';
    const gpsPanel = document.getElementById('metadataGpsPanel');
    if (gpsPanel) gpsPanel.textContent = 'GPS Not Found.';
    ['metadataRemoveBtn', 'metadataDownloadBtn', 'metadataDeleteBtn', 'metadataSaveBtn'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.disabled = true;
    });
    const verification = document.getElementById('metadataVerificationPanel');
    if (verification) verification.style.display = 'none';
    const comparison = document.getElementById('metadataComparisonPanel');
    if (comparison) comparison.style.display = 'none';
}

async function analyzeMetadata() {
    if (!metadataCurrentId) return;
    _metadataStatus('Extracting metadata...');
    try {
        const res = await apiFetch(`/api/metadata/analyze/${encodeURIComponent(metadataCurrentId)}`, { method: 'POST', timeout: 300000 });
        if (res.status === 404) { _metadataExpired(); return; }
        const data = await res.json().catch(() => ({}));
        if (!res.ok) { _metadataStatus(`Analysis failed: ${_metadataErrorText(data, res)}`, true); return; }
        metadataCurrentData = data;
        renderMetadataTable(data.metadata || {});
        renderMetadataGps(data.gps || {});
        const removeBtn = document.getElementById('metadataRemoveBtn');
        if (removeBtn) removeBtn.disabled = false;
        const base = `/api/metadata/${encodeURIComponent(metadataCurrentId)}/export`;
        const jsonLink = document.getElementById('metadataExportJson');
        if (jsonLink) jsonLink.href = `${base}/json`;
        const csvLink = document.getElementById('metadataExportCsv');
        if (csvLink) csvLink.href = `${base}/csv`;
        const htmlLink = document.getElementById('metadataExportHtml');
        if (htmlLink) htmlLink.href = `${base}/html`;
        _metadataStatus('Metadata extracted.');
    } catch (e) { _metadataStatus(`Analysis failed: ${e.message}`, true); }
}

function renderMetadataTable(metadata) {
    const tbody = document.getElementById('metadataTableBody');
    const countEl = document.getElementById('metadataEntryCount');
    const entries = Array.isArray(metadata.entries) ? metadata.entries : [];
    if (countEl) countEl.textContent = entries.length;
    if (!tbody) return;
    if (!entries.length) {
        tbody.innerHTML = '<tr><td colspan="4" style="text-align:center; color:var(--text-muted); padding:18px;">No metadata found in this image.</td></tr>';
        return;
    }
    tbody.innerHTML = entries.map(e => `
        <tr data-metadata-row="1" data-category="${escapeHtml(e.category)}">
            <td style="padding:6px 8px; border-bottom:1px solid var(--border);">${escapeHtml(e.category)}</td>
            <td style="padding:6px 8px; border-bottom:1px solid var(--border); font-family:var(--mono);">${escapeHtml(e.tag)}</td>
            <td style="padding:6px 8px; border-bottom:1px solid var(--border); color:var(--text-muted);">${escapeHtml(e.group)}</td>
            <td onclick="copyMetadataValue(this)" title="Click to copy this value" style="padding:6px 8px; border-bottom:1px solid var(--border); word-break:break-word; cursor:copy;">${escapeHtml(e.formatted_value)}</td>
        </tr>`).join('');
    renderMetadataCategoryFilters(metadata.counts || {});
}

let metadataCategoryFilter = 'ALL';

function renderMetadataCategoryFilters(counts) {
    const container = document.getElementById('metadataCategoryFilters');
    if (!container) return;
    const categories = ['ALL', ...Object.keys(counts || {}).sort()];
    container.innerHTML = categories.map(category => {
        const label = category === 'ALL' ? `All (${Object.values(counts || {}).reduce((a, b) => a + b, 0)})` : `${category} (${counts[category]})`;
        const active = metadataCategoryFilter === category;
        return `<button type="button" class="btn ${active ? 'btn-primary' : 'btn-secondary'}" style="font-size: 11px; padding: 2px 10px;" onclick="filterMetadataByCategory(this.dataset.category)" data-category="${escapeHtml(category)}">${escapeHtml(label)}</button>`;
    }).join('');
}

function filterMetadataByCategory(category) {
    metadataCategoryFilter = category || 'ALL';
    document.querySelectorAll('#metadataTableBody tr[data-metadata-row]').forEach(row => {
        const visible = metadataCategoryFilter === 'ALL' || row.dataset.category === metadataCategoryFilter;
        row.dataset.categoryHidden = visible ? '' : '1';
        row.style.display = visible ? '' : 'none';
    });
    const counts = {};
    document.querySelectorAll('#metadataTableBody tr[data-metadata-row]').forEach(row => {
        counts[row.dataset.category] = (counts[row.dataset.category] || 0) + 1;
    });
    renderMetadataCategoryFilters(counts);
}

let metadataSortState = { key: null, direction: 1 };
const METADATA_SORT_COLUMNS = { category: 0, tag: 1, group: 2, value: 3 };

function sortMetadataTable(key) {
    const tbody = document.getElementById('metadataTableBody');
    const column = METADATA_SORT_COLUMNS[key];
    if (!tbody || column === undefined) return;

    if (metadataSortState.key === key) {
        metadataSortState.direction *= -1;
    } else {
        metadataSortState = { key, direction: 1 };
    }
    const direction = metadataSortState.direction;

    const rows = Array.from(tbody.querySelectorAll('tr[data-metadata-row]'));
    rows.sort((a, b) => {
        const left = (a.children[column]?.textContent || '').trim().toLowerCase();
        const right = (b.children[column]?.textContent || '').trim().toLowerCase();
        const leftNum = Number(left);
        const rightNum = Number(right);
        const bothNumeric = left !== '' && right !== '' && !Number.isNaN(leftNum) && !Number.isNaN(rightNum);
        if (bothNumeric) return (leftNum - rightNum) * direction;
        return left.localeCompare(right) * direction;
    });
    rows.forEach(row => tbody.appendChild(row));

    document.querySelectorAll('#tabPane_metadata th[data-sort-key]').forEach(header => {
        header.setAttribute('aria-sort', header.dataset.sortKey === key
            ? (direction === 1 ? 'ascending' : 'descending')
            : 'none');
    });
}

function copyMetadataValue(cell) {
    const value = (cell.textContent || '').trim();
    if (!value || !navigator.clipboard) return;
    navigator.clipboard.writeText(value)
        .then(() => _metadataStatus(`Copied: ${value.slice(0, 80)}`));
}

function filterMetadataTable() {
    const query = (document.getElementById('metadataSearchInput')?.value || '').toLowerCase();
    document.querySelectorAll('#metadataTableBody tr[data-metadata-row]').forEach(row => {
        row.style.display = row.textContent.toLowerCase().includes(query) ? '' : 'none';
    });
}

function copyAllMetadata() {
    const rows = Array.from(document.querySelectorAll('#metadataTableBody tr[data-metadata-row]'))
        .map(row => Array.from(row.children).map(cell => cell.textContent).join(' | '));
    const text = rows.join('\n');
    if (!text) return;
    if (navigator.clipboard) navigator.clipboard.writeText(text).then(() => _metadataStatus('Metadata copied to clipboard.'));
}

function renderMetadataGps(gps) {
    const panel = document.getElementById('metadataGpsPanel');
    const mapBtn = document.getElementById('metadataGpsMapBtn');
    const copyBtn = document.getElementById('metadataGpsCopyBtn');
    const osmLink = document.getElementById('metadataGpsOsmLink');
    if (!gps || !gps.valid) {
        if (panel) panel.textContent = gps && gps.found
            ? 'GPS data is present but invalid or incomplete.'
            : 'GPS Not Found.';
        if (mapBtn) mapBtn.disabled = true;
        if (copyBtn) copyBtn.disabled = true;
        if (osmLink) { osmLink.removeAttribute('href'); osmLink.style.pointerEvents = 'none'; osmLink.style.opacity = '0.45'; }
        return;
    }
    if (copyBtn) copyBtn.disabled = false;
    if (osmLink) {
        osmLink.href = `https://www.openstreetmap.org/?mlat=${encodeURIComponent(gps.latitude)}&mlon=${encodeURIComponent(gps.longitude)}#map=12/${encodeURIComponent(gps.latitude)}/${encodeURIComponent(gps.longitude)}`;
        osmLink.style.pointerEvents = 'auto';
        osmLink.style.opacity = '1';
    }
    if (panel) {
        panel.innerHTML = `
            <div><strong>Latitude:</strong> ${escapeHtml(gps.latitude)} (${escapeHtml(gps.latitude_dms || '')})</div>
            <div><strong>Longitude:</strong> ${escapeHtml(gps.longitude)} (${escapeHtml(gps.longitude_dms || '')})</div>
            <div><strong>Altitude:</strong> ${escapeHtml(gps.altitude ?? 'Not Available')}</div>
            <div><strong>Capture Timestamp:</strong> ${escapeHtml(gps.timestamp || 'Not Available')}</div>`;
    }
    if (mapBtn) mapBtn.disabled = false;
}

function viewImageGpsOnMap() {
    const gps = metadataCurrentData && metadataCurrentData.gps;
    if (!gps || !gps.valid) {
        _metadataStatus('No valid GPS coordinates to display on the map.', true);
        return;
    }
    // The Leaflet map lives in the Network Overview pane. Adding a marker to a
    // hidden map looked like a dead button, so switch to that pane first.
    switchMapTab('overview');
    if (!mapLeafletInstance) {
        try { initNetworkMap(); } catch (e) { /* map init is best effort */ }
    }
    if (!mapLeafletInstance || typeof L === 'undefined') {
        _metadataStatus('The map could not be initialized. Coordinates are still shown above.', true);
        return;
    }
    setTimeout(() => {
        if (!mapLeafletInstance) return;
        mapLeafletInstance.invalidateSize();
        // Dedicated Image GPS layer: it never touches the vantage-point marker
        // or any network-origin / device-discovery marker.
        if (imageGpsLayer) mapLeafletInstance.removeLayer(imageGpsLayer);
        imageGpsLayer = L.layerGroup().addTo(mapLeafletInstance);
        imageGpsMarker = L.marker([gps.latitude, gps.longitude], { title: 'Image GPS location' })
            .bindPopup(`<b>Image GPS Location</b><br>${escapeHtml(metadataCurrentData.file_info?.original_filename || 'image')}<br>${escapeHtml(gps.latitude)}, ${escapeHtml(gps.longitude)}`)
            .addTo(imageGpsLayer)
            .openPopup();
        mapLeafletInstance.setView([gps.latitude, gps.longitude], 12);
        const clearBtn = document.getElementById('metadataGpsClearBtn');
        if (clearBtn) clearBtn.disabled = false;
        _metadataStatus(`Showing image GPS at ${gps.latitude}, ${gps.longitude} on the Network Overview map.`);
    }, 250);
}

function copyMetadataCoordinates() {
    const gps = metadataCurrentData && metadataCurrentData.gps;
    if (!gps || !gps.valid || !navigator.clipboard) return;
    navigator.clipboard.writeText(`${gps.latitude}, ${gps.longitude}`)
        .then(() => _metadataStatus('GPS coordinates copied to clipboard.'));
}

async function saveMetadataAnalysis() {
    if (!metadataCurrentId) return;
    // GPS is deliberately not persisted unless the operator asks for it.
    try {
        const res = await apiFetch(`/api/metadata/${encodeURIComponent(metadataCurrentId)}/save`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ include_gps: false }), timeout: 120000
        });
        const data = await res.json().catch(() => ({}));
        _metadataStatus(res.ok && data.persisted
            ? 'Analysis saved to the assessment store (GPS excluded).'
            : 'Analysis could not be saved.', !res.ok);
    } catch (e) { _metadataStatus(`Save failed: ${e.message}`, true); }
}

function clearImageGpsOverlay() {
    if (imageGpsLayer && mapLeafletInstance) mapLeafletInstance.removeLayer(imageGpsLayer);
    imageGpsLayer = null;
    imageGpsMarker = null;
    const clearBtn = document.getElementById('metadataGpsClearBtn');
    if (clearBtn) clearBtn.disabled = true;
}

async function removeMetadataFromImage() {
    if (!metadataCurrentId) return;
    const strategy = document.getElementById('metadataRemovalStrategy')?.value || 'all';
    _metadataStatus('Removing metadata and verifying...');
    try {
        const res = await apiFetch(`/api/metadata/${encodeURIComponent(metadataCurrentId)}/remove`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ strategy }), timeout: 300000
        });
        const data = await res.json().catch(() => ({}));
        if (res.status === 404) { _metadataExpired(); return; }
        if (!res.ok) { _metadataStatus(`Removal failed: ${_metadataErrorText(data, res)}`, true); return; }
        renderMetadataVerification(data.verification || {});
        renderMetadataComparison(data.comparison || {});
        const downloadBtn = document.getElementById('metadataDownloadBtn');
        if (downloadBtn) downloadBtn.disabled = false;
        _metadataStatus(`Removal result: ${data.verification?.verification_status || 'unknown'}`);
    } catch (e) { _metadataStatus(`Removal failed: ${e.message}`, true); }
}

function renderMetadataVerification(verification) {
    const panel = document.getElementById('metadataVerificationPanel');
    const body = document.getElementById('metadataVerificationBody');
    if (!panel || !body) return;
    panel.style.display = 'block';
    const ok = verification.verification_status === 'REMOVAL VERIFIED';
    const remaining = (verification.sensitive_remaining || []).map(s => escapeHtml(s.group + ':' + s.tag)).join(', ');
    body.innerHTML = `
        <div style="font-weight:700; color:${ok ? '#10b981' : '#f59e0b'};">${escapeHtml(verification.verification_status || 'UNKNOWN')}</div>
        <div>Original fields: ${escapeHtml(verification.original_count)} · Cleaned fields: ${escapeHtml(verification.cleaned_count)} · Removed: ${escapeHtml(verification.removed_count)}</div>
        <div>Sensitive fields remaining: ${escapeHtml((verification.sensitive_remaining || []).length)} · GPS remaining: ${escapeHtml(verification.gps_remaining)}</div>
        ${remaining ? `<div style="color:#ef4444; margin-top:4px;">Remaining: ${remaining}</div>` : ''}`;
}

function renderMetadataComparison(comparison) {
    const panel = document.getElementById('metadataComparisonPanel');
    const body = document.getElementById('metadataComparisonBody');
    if (!panel || !body) return;
    panel.style.display = 'block';
    const rows = (comparison.rows || []).slice(0, 200).map(r => `
        <tr>
            <td style="padding:4px 6px; border-bottom:1px solid var(--border);">${escapeHtml(r.tag)}</td>
            <td style="padding:4px 6px; border-bottom:1px solid var(--border); color:var(--text-muted);">${escapeHtml(r.original_value ?? '')}</td>
            <td style="padding:4px 6px; border-bottom:1px solid var(--border); color:var(--text-muted);">${escapeHtml(r.cleaned_value ?? '')}</td>
            <td style="padding:4px 6px; border-bottom:1px solid var(--border); color:${r.result === 'Removed' ? '#10b981' : '#38bdf8'};">${escapeHtml(r.result)}</td>
        </tr>`).join('');
    body.innerHTML = `
        <div style="margin-bottom:6px;">Fields: ${escapeHtml(comparison.original_count)} ? ${escapeHtml(comparison.cleaned_count)}</div>
        <table style="width:100%; border-collapse:collapse; font-size:11.5px;">
            <thead><tr><th style="text-align:left; padding:4px 6px;">Field</th><th style="text-align:left; padding:4px 6px;">Original</th><th style="text-align:left; padding:4px 6px;">Cleaned</th><th style="text-align:left; padding:4px 6px;">Result</th></tr></thead>
            <tbody>${rows}</tbody>
        </table>`;
}

function downloadCleanedImage() {
    if (!metadataCurrentId) return;
    window.location = `/api/metadata/${encodeURIComponent(metadataCurrentId)}/download`;
}

async function deleteMetadataAnalysis() {
    if (!metadataCurrentId) return;
    try {
        await apiFetch(`/api/metadata/${encodeURIComponent(metadataCurrentId)}`, { method: 'DELETE' });
    } catch (e) { /* best effort */ }
    metadataCurrentId = null;
    metadataCurrentData = null;
    clearImageGpsOverlay();
    const preview = document.getElementById('metadataPreviewImg');
    if (preview) { preview.style.display = 'none'; preview.removeAttribute('src'); }
    const tbody = document.getElementById('metadataTableBody');
    if (tbody) tbody.innerHTML = '<tr><td colspan="4" style="text-align:center; color:var(--text-muted); padding:18px;">Upload an image to inspect its metadata.</td></tr>';
    const gpsPanel = document.getElementById('metadataGpsPanel');
    if (gpsPanel) gpsPanel.textContent = 'GPS Not Found.';
    ['metadataAnalyzeBtn', 'metadataRemoveBtn', 'metadataDownloadBtn', 'metadataDeleteBtn', 'metadataSaveBtn'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.disabled = true;
    });
    const verification = document.getElementById('metadataVerificationPanel');
    if (verification) verification.style.display = 'none';
    const comparison = document.getElementById('metadataComparisonPanel');
    if (comparison) comparison.style.display = 'none';
    _metadataStatus('Analysis deleted.');
}

// Forensic Recovery (Autopsy): health, cases, recovered files and audit.
async function loadForensicHealth(force = false) {
    const el = document.getElementById('forensicHealthPanel');
    if (!el) return;
    // Probing binaries is not free: run it once per page load unless forced.
    if (!force && el.dataset.loaded === '1') return;
    el.textContent = 'Checking Autopsy and metadata engine...';
    try {
        const res = await apiFetch('/api/forensics/health', { timeout: 120000 });
        const data = await res.json();
        const autopsy = data.autopsy || {};
        const installed = Boolean(autopsy.installed);
        const engine = data.metadata_engine || {};
        el.innerHTML = `
            <div><strong>Autopsy:</strong> <span style="color: ${installed ? '#10b981' : '#f59e0b'};">${installed ? 'Available' : 'Not installed (manual import workflow available)'}</span></div>
            <div><strong>Metadata engine:</strong> ${escapeHtml(engine.engine || 'unavailable')} ${escapeHtml(engine.version || '')}</div>
            <div style="margin-top: 4px; color: var(--text-muted);">${escapeHtml(data.workflow || '')}</div>`;
        el.dataset.loaded = '1';
        loadForensicCases();
    } catch (e) {
        el.textContent = 'Engine check failed: ' + e.message;
    }
}

async function loadForensicCases() {
    const list = document.getElementById('forensicCaseList');
    if (!list) return;
    try {
        const res = await apiFetch('/api/forensics/cases?limit=20');
        if (!res.ok) return;
        const data = await res.json();
        const cases = Array.isArray(data.cases) ? data.cases : [];
        if (!cases.length) {
            list.innerHTML = '<div style="color: var(--text-muted);">No forensic cases yet.</div>';
            return;
        }
        list.innerHTML = cases.map(c => `
            <div style="display: flex; justify-content: space-between; gap: 8px; border-bottom: 1px solid var(--border); padding: 5px 0;">
                <span style="color: var(--text-title);">${escapeHtml(c.case_name)} <span style="color: var(--text-muted);">(${escapeHtml(c.id)})</span></span>
                <span style="color: var(--text-muted);">${escapeHtml(c.ingest_status)}
                    <button class="btn btn-secondary" data-case-id="${escapeHtml(c.id)}" onclick="openForensicCase(this.dataset.caseId)" style="font-size: 10.5px; padding: 1px 8px;">Open</button>
                </span>
            </div>`).join('');
    } catch (e) {
        list.innerHTML = `<span style="color: var(--crit);">${escapeHtml(e.message)}</span>`;
    }
}

async function createForensicCaseFromUi() {
    const name = prompt('Forensic case name:', `Case ${new Date().toISOString().slice(0, 10)}`);
    if (!name) return;
    const examiner = prompt('Examiner name:', 'Security_Operator') || 'Unassigned';
    try {
        const res = await apiFetch('/api/forensics/cases', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ case_name: name, examiner })
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        await loadForensicCases();
        await openForensicCase(data.id);
    } catch (e) {
        alert('Case creation failed: ' + e.message);
    }
}

async function openForensicCase(caseId) {
    const detail = document.getElementById('forensicCaseDetail');
    if (!detail) return;
    detail.innerHTML = 'Loading case...';
    try {
        const [caseRes, filesRes, auditRes] = await Promise.all([
            apiFetch(`/api/forensics/cases/${encodeURIComponent(caseId)}`),
            apiFetch(`/api/forensics/cases/${encodeURIComponent(caseId)}/recovered-files`),
            apiFetch(`/api/forensics/cases/${encodeURIComponent(caseId)}/audit`)
        ]);
        const caseData = caseRes.ok ? await caseRes.json() : {};
        const filesData = filesRes.ok ? await filesRes.json() : {};
        const auditData = auditRes.ok ? await auditRes.json() : {};
        const files = Array.isArray(filesData.files) ? filesData.files : [];
        const entries = Array.isArray(auditData.entries) ? auditData.entries : [];
        detail.innerHTML = `
            <div style="font-size: 12px; color: var(--text-title); font-weight: 700;">${escapeHtml(caseData.case_name || caseId)}</div>
            <div style="font-size: 11.5px; color: var(--text-muted);">Examiner: ${escapeHtml(caseData.examiner || '')} &middot; Ingest: ${escapeHtml(caseData.ingest_status || '')} &middot; Recovered: ${escapeHtml(filesData.total || 0)}</div>
            <div style="margin-top: 6px; max-height: 160px; overflow: auto;">
                ${files.map(f => `<div style="font-size: 11.5px; padding: 3px 0; border-bottom: 1px solid var(--border);">
                    <span style="color: var(--text-title);">${escapeHtml(f.filename)}</span>
                    <span style="color: var(--text-muted);"> &middot; ${escapeHtml(f.recovery_type)} &middot; EXIF ${escapeHtml(f.exif_status)} &middot; GPS ${escapeHtml(f.gps_status)}</span>
                    <button class="btn btn-secondary" data-file-id="${escapeHtml(f.id)}" onclick="analyzeForensicFile(this.dataset.fileId)" style="font-size: 10px; padding: 0 8px; margin-left: 6px;">Analyze</button>
                </div>`).join('') || '<div style="color: var(--text-muted); font-size: 11.5px;">No recovered files imported yet.</div>'}
            </div>
            <div style="margin-top: 6px; font-size: 11px; color: var(--text-muted);">Audit entries: ${escapeHtml(entries.length)}</div>
            <div style="margin-top: 6px; display: flex; gap: 6px;">
                <a href="/api/forensics/cases/${encodeURIComponent(caseId)}/report" target="_blank" rel="noopener" class="btn btn-secondary" style="font-size: 11px; text-decoration: none;">JSON Report</a>
                <a href="/api/forensics/cases/${encodeURIComponent(caseId)}/report?format=html" target="_blank" rel="noopener" class="btn btn-secondary" style="font-size: 11px; text-decoration: none;">HTML Report</a>
            </div>`;
    } catch (e) {
        detail.innerHTML = `<span style="color: var(--crit);">${escapeHtml(e.message)}</span>`;
    }
}

async function analyzeForensicFile(fileId) {
    const detail = document.getElementById('forensicCaseDetail');
    try {
        const res = await apiFetch(`/api/forensics/recovered-files/${encodeURIComponent(fileId)}/analyze`, { method: 'POST', timeout: 120000 });
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        const gps = data.gps || {};
        const entries = (data.metadata && data.metadata.entries) ? data.metadata.entries.length : 0;
        if (detail) {
            detail.innerHTML += `<div style="margin-top: 8px; font-size: 11.5px; color: var(--text-title);">Metadata re-analysis: ${escapeHtml(entries)} entries &middot; GPS ${gps.valid ? 'FOUND (' + escapeHtml(gps.latitude) + ', ' + escapeHtml(gps.longitude) + ')' : 'Not Found'}</div>`;
        }
    } catch (e) {
        alert('Analysis failed: ' + e.message);
    }
}

function loadMetadataEngineHealth() {
    apiFetch('/api/metadata/health').then(r => r.ok ? r.json() : null).then(data => {
        if (!data) return;
        const engine = data.engine || {};
        _metadataStatus(`Metadata engine: ${engine.engine || 'unavailable'} ${engine.version || ''} (${data.status})`);
    }).catch(() => {});
}
