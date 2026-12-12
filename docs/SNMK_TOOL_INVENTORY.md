# SNMK Tool Inventory

**Date:** 2026-12-12 · **Host:** Windows 11 (Python 3.12 venv) · **Branch:** `main`

This inventory records what the repository actually integrates, and the state
observed on this host. It intentionally separates three layers that are easy to
confuse:

1. **In-process adapters** — `core/tool_registry.py` (34 entries): Python
   implementations that run inside SNMK (posture, reports, fuzzing, SAST
   wrappers, etc.).
2. **External binary integrations** — `core/scanner_integrations.py` (16
   entries): wrappers around tools that must be installed on the host.
3. **Install manifest** — `core/tool_dependency_manager.py` (16 entries):
   pinned versions, supported OS/arch, official sources and health checks for
   installable tools.

A tool can appear in one layer and not another. A file on disk is **not**
proof of a working integration.

## 1. State definitions

| State | Meaning |
|---|---|
| **Connected** | A live call succeeded in this environment (with credentials where needed). |
| **Installed** | The binary/package is present and responds to a version probe. |
| **Available** | Code adapter exists; not exercised live here. |
| **Not installed** | No binary detected on this host. |
| **Not integrated** | No adapter or workflow exists in the codebase (mentions in docs/strings do not count). |
| **Not verified** | Present in some form but could not be confirmed working. |

`HEALTHY` is only reported when the version probe produced real output; a
binary that exists but cannot be executed is `UNVERIFIED`. (This rule was
enforced in this pass; see `docs/SNMK_INTEGRATION_STATUS.md`.)

## 2. External binary integrations (`core/scanner_integrations.py`)

Evidence: `ScannerIntegrations.get_tool_inventory()` on this host.

| Tool | Category | State | Version evidence | Notes |
|---|---|---|---|---|
| Nmap | Network discovery | Installed / Healthy | `Nmap version 7.80` | System install detected |
| Nuclei | Web vulnerability | Installed / Healthy | `v3.11.1` | `tools/bin/nuclei.exe` |
| SQLmap | Injection testing | Installed / Healthy | `1.8.11#pip` | Working candidate resolved |
| Semgrep | SAST | Installed / Healthy | `1.186.0` | Working candidate resolved |
| Bandit | SAST | Installed / Healthy | `1.7.10` | |
| Trivy | SCA / container | Installed / Healthy | `0.76.2` | |
| Gitleaks | Secrets | Installed / Healthy | `8.30.1` | |
| REA | Reverse engineering | Installed / Healthy | `7.0.0` | npm global install |
| Microsoft Defender | Endpoint AV | Installed / Healthy | `1.465.39.0` | Windows only |
| SNMK C++ fast scanner | Native acceleration | Installed / Healthy | `v2.3.0 (C++17)` | `tools/bin/snmk_fast_scan.exe` |
| SWA native engines | Built-in suite | Healthy (built-in) | `2.2.0-Enterprise` | Pure Python |
| OWASP ZAP | Web DAST | Not installed | — | Adapter + install guidance present |
| Nikto | Web server | Not installed | — | |
| TShark | Packet analysis | Not installed | — | |
| ClamAV | Antivirus | Not installed | — | |
| Wazuh agent | SIEM / EDR | Not installed | — | |

## 3. Threat-intelligence and platform adapters (`core/integrations/`)

All 23 adapters are **Available (not verified)**: no credentials are configured
on this host, so no live authentication was performed.

| Provider | Category | Code |
|---|---|---|
| VirusTotal | Threat intel | `threat_intel.py` |
| AbuseIPDB | Threat intel | `threat_intel.py` |
| Shodan | Threat intel / recon | `threat_intel.py` |
| Censys | Threat intel / recon | `threat_intel.py` |
| AlienVault OTX | Threat intel | `threat_intel.py` |
| URLhaus | Threat intel | `threat_intel.py` |
| CISA KEV | Vulnerability intel | `threat_intel.py` |
| FIRST EPSS | Vulnerability intel | `threat_intel.py` |
| Wazuh | SIEM / EDR | `security_platforms.py` |
| Splunk | SIEM | `security_platforms.py` |
| Elastic Security | SIEM | `security_platforms.py` |
| Microsoft Sentinel | SIEM | `security_platforms.py` |
| CrowdStrike | EDR | `security_platforms.py` |
| DefectDojo | Vuln management | `security_platforms.py` |
| Tenable | Vuln management | `security_platforms.py` |
| OpenAI / Anthropic / Gemini / OpenRouter / Ollama | AI | `ai_providers.py` |
| AWS / Azure / GCP | Cloud | `cloud_providers.py` |

## 4. Coverage of the tools named in the platform brief

“Code” means an adapter or real workflow exists; it does not mean the binary
is installed or a live call succeeded.

### Reconnaissance / OSINT

| Tool | Code | State | Evidence |
|---|---|---|---|
| Nmap | Yes | Installed / Healthy | `core/scanner_integrations.py` |
| Masscan | No | Not integrated | Only appears in a WAF user-agent blocklist (`core/blue_team_engine.py:192`) |
| Amass | Yes (native engine) | Available | `agents/amass_engine.py`, `core/agent_registry.py` |
| Subfinder | Yes (binary detection) | Not installed | `agents/amass_engine.py:366` probes for the binary |
| Assetfinder | No | Not integrated | — |
| DNSx | No | Not integrated | — |
| HTTPx | No (as a tool) | Not integrated | `httpx` hits are the Python HTTP library |
| WhatWeb | No | Not integrated | — |
| theHarvester | Yes (plugin adapter) | Available | `backend/plugins/adapters/security_tools.py` |
| Shodan | Yes | Available (no creds) | `core/integrations/threat_intel.py` |
| Censys | Yes | Available (no creds) | `core/integrations/threat_intel.py` |

### Vulnerability assessment

| Tool | Code | State | Evidence |
|---|---|---|---|
| Nuclei | Yes | Installed / Healthy | |
| Nikto | Yes | Not installed | |
| OWASP ZAP | Yes | Not installed | |
| Burp Suite | No (mention only) | Not integrated | Appears in text/agent descriptions only |
| SQLmap | Yes | Installed / Healthy | Lab-mode authorization required |
| Nmap vuln scripts | Yes | Available | Nmap installed; script category part of engine |
| OpenVAS / Greenbone | No | Not integrated | — |
| Trivy | Yes | Installed / Healthy | |
| Grype | No | Not integrated | — |
| Semgrep | Yes | Installed / Healthy | |
| Bandit | Yes | Installed / Healthy | |
| Checkov | No | Not integrated | — |

### Network analysis

| Tool | Code | State | Evidence |
|---|---|---|---|
| Wireshark / TShark | Yes | TShark not installed | Adapter present |
| TCPDump | Reference only | Not integrated | Mentioned in PCAP service tests |
| Scapy | Yes (tests/PCAP) | Available | Used by packet tests |
| Zeek | No | Not integrated | — |
| Suricata | Rule generation only | Not an IDS engine | Defensive rule output in `core/blue_team_engine.py` |
| Nmap | Yes | Installed / Healthy | |
| NetFlow / IPFIX | No | Not integrated | Flow aggregation is implemented in-process (`core/network/packet_engine.py`) |

### Digital forensics

| Tool | Code | State | Evidence |
|---|---|---|---|
| Autopsy | Ingest workflow stub | Not verified | `core/digital_forensics.py` |
| Sleuth Kit | No | Not integrated | — |
| Volatility 3 | No | Not integrated | — |
| YARA | No | Not integrated | Mentions only |
| ExifTool | Yes | Binary not verified | `core/digital_forensics.py` EXIF/GPS engine |
| Binwalk | No | Not integrated | — |
| Foremost | No | Not integrated | — |
| PhotoRec | Yes | Binary not verified | Carving workflow in `core/digital_forensics.py` |
| TestDisk | No | Not integrated | — |
| Plaso / log2timeline | No | Not integrated | — |
| Bulk Extractor | No | Not integrated | — |
| Wireshark / TShark | Yes | Not installed | |

The built-in forensic engine (hashing, evidence vault, SHA-256 manifests,
case management) is implemented in Python and covered by
`tests/test_digital_forensics.py` and `tests/test_forensic_cases.py`.

## 5. In-process adapters (`core/tool_registry.py`, 34 entries)

These do not need external binaries: SOC scoring, report generation, subdomain
engine, port probe, technology fingerprinting, OWASP suite, fuzzer, REA
analysis, JS secret miner, WAF/SIEM rule synthesis, log correlation, AI
security tooling, injection probers, identity auditing, plus wrappers for the
external scanners listed above. List them at runtime with
`tool_registry.list_all()`.

## 6. Reproducing this inventory

```powershell
# External binaries and versions
.\venv\Scripts\python.exe -c "from core.scanner_integrations import ScannerIntegrations as S; import json; print(json.dumps(S.get_tool_inventory(), indent=1, default=str))"

# Agent registry (runtime source of truth)
.\venv\Scripts\python.exe -c "from core.agent_registry import agent_registry; print(agent_registry.get_summary())"

# In-process adapters
.\venv\Scripts\python.exe -c "from core.tool_registry import tool_registry; print(len(tool_registry.list_all()))"

# Live status through the API
curl http://127.0.0.1:8000/api/tools/status
```

## 7. Known limitations

- External tool execution against a real target was not re-performed in this
  session; the automated scanner suites pass.
- No threat-intel provider credentials exist here, so no provider is
  “Connected”.
- Forensic binary workflows (ExifTool, PhotoRec, Autopsy) depend on host
  binaries that are not verified.
- Masscan, OpenVAS, Grype, Checkov, Zeek, YARA, Volatility, Sleuth Kit, Plaso
  and Bulk Extractor are not integrated; adding them requires an adapter,
  parser, tests and an honest installation check, not just a mention.
