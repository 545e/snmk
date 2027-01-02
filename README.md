# SNMK — Authorized VAPT Platform

[MAP workspace setup and limitations](docs/MAP_WORKSPACE.md) · Mobile Number and Email use local format checks. Run `python -m scripts.check_map_ui` in a disposable checkout with Playwright Chromium installed to smoke-test the MAP shell.

<p align="center">
  <b>Generation 2 Autonomous Multi-Agent Cybersecurity Auditor & Operations Hub</b><br>
  <i>Cross-platform cybersecurity operating system for Windows, Linux, and macOS. Featuring 94 operational agents across 6 tiers, OWASP Top 10 auditing, encrypted API key management, verifiable PoC generation, AI Lab, continuous EASM drift detection, and post-deployment verification.</i>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-2.4.0--Enterprise-10b981?style=for-the-badge" alt="Version">
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-3b82f6?style=for-the-badge" alt="Platform">
  <img src="https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12-3b82f6?style=for-the-badge&logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Agents-94%20Operational-8b5cf6?style=for-the-badge" alt="Agents">
  <img src="https://img.shields.io/badge/API-v1%20Standardized-0284c7?style=for-the-badge" alt="API v1">
  <img src="https://img.shields.io/badge/Integrations-44%20Providers-6366f1?style=for-the-badge" alt="Integrations">
  <img src="https://img.shields.io/badge/Tests-100%25%20Passing-10b981?style=for-the-badge" alt="Tests">
  <img src="https://img.shields.io/badge/License-MIT-purple?style=for-the-badge" alt="License">
</p>

> **New here?** See [STRUCTURE.md](STRUCTURE.md) for the client / server / database map and startup commands. SNMK is an authorized Vulnerability Assessment and Penetration Testing (VAPT) platform; run assessments only against explicitly approved targets.

### Reliable local startup

**One-click Windows update** — In an existing installation on `main`, finish active work and double-click `Update-SNMK.bat` in the repository root (for example, `E:\SNMK`). The updater requires Git, the installed Python dependencies and the official 545e/snmk origin. It restores missing tracked files, including unstaged deletions. Stage intentional deletions to block repair. It stops for staged changes, modified tracked files or unpublished commits. It leaves unrelated untracked files alone, fast-forwards main, verifies the tracked checkout against the fetched commit, restarts the verified run.py process, waits for /health/ready on its actual loopback port and opens MAP. Keep the new server window open. If startup fails, the updated checkout remains in place. Check the console and use the installation instructions below if dependencies changed.

On Windows, use `.\run.ps1` (or `run.bat`). The launcher prefers `venv`, starts the API on `127.0.0.1:8000` by default, and opens the browser only after `/health/ready` responds. Configure `SWA_HOST` and `SWA_PORT` in `.env` when required. Optional integrations and API keys do not need to be configured for the core dashboard to start.

Safe diagnostics are available at `/health`, `/health/ready`, and `/api/system/status`. Diagnostics report runtime and component state without returning credentials or raw environment values.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Key Features](#2-key-features)
3. [Supported Operating Systems](#3-supported-operating-systems)
4. [Installation and Quick Start](#4-installation-and-quick-start)
5. [Windows Installation](#5-windows-installation)
6. [Linux Installation](#6-linux-installation)
7. [macOS Installation](#7-macos-installation)
8. [Manual Installation](#8-manual-installation)
9. [Docker Installation](#9-docker-installation)
10. [Environment Configuration](#10-environment-configuration)
11. [API Key & Integrations Configuration](#11-api-key--integrations-configuration)
12. [Running the Application](#12-running-the-application)
13. [Application URLs](#13-application-urls)
14. [Usage Guide & Main Navigation](#14-usage-guide--main-navigation)
15. [Security, Scope Governance & Authorization](#15-security-scope-governance--authorization)
16. [Testing and Quality Assurance](#16-testing-and-quality-assurance)
17. [Troubleshooting](#17-troubleshooting)
18. [Documentation Index](#18-documentation-index)
19. [Contribution Guide](#19-contribution-guide)
20. [License Information](#20-license-information)

---

## 1. Project Overview

**SNMK** (Autonomous Cybersecurity Platform) is an autonomous, cross-platform cybersecurity operations platform designed to conduct authorized security assessments, external attack surface management (EASM), vulnerability identification, and remediation verification.

Operating across Windows, Linux, and macOS, SNMK coordinates an autonomous workforce of specialist agents to deliver verifiable, reproducible security insights without destructive payload side effects. The authoritative count is the runtime registry (`core.agent_registry`, exposed at `GET /api/agents/summary`); at the time of this release it reports 94 registered agents across 6 tiers. The legacy `config/85_agents_matrix.json` contains 85 matrix definitions and is not the source of truth for the UI.

- **Unified Single-Page Application (SPA)**: Zero heavy framework dependencies, built with responsive vanilla JavaScript, HTML5, and CSS3.
- **Asynchronous FastAPI Engine**: High-concurrency backend powered by Python 3.10–3.12 with SQLite in WAL mode.
- **Enterprise Decoupling**: Seamless native Python fallbacks for external security binaries (Nmap, Nuclei, Nikto, SQLmap, Amass, REA).

---

## 2. Key Features

- **Autonomous Multi-Agent Workforce (94 Agents)**: 6 operational tiers (Specialist Workforce, Offensive Recon, OWASP Plugins, Core Cybersecurity Engines, Tool Adapters, Network Intelligence). The count is derived from the agent registry at runtime, not hard-coded.
- **Secure Encrypted API Key Management**: Fernet authenticated encryption at rest for external integrations with master keys stored strictly outside the database.
- **Threat Intelligence & SIEM Integrations**: Native adapters for VirusTotal, AbuseIPDB, Shodan, Censys, AlienVault OTX, URLhaus, Wazuh, Splunk, Elastic, Sentinel, CrowdStrike, and DefectDojo.
- **AI Model Management**: Central model registry supporting OpenAI, Anthropic Claude, Google Gemini, OpenRouter, and Local/Ollama models with availability probes and fallback routing.
- **Canonical Posture Scoring**: Single source of truth for severity grading (`CRITICAL -30`, `HIGH -18`, `MEDIUM -8`, `LOW -3`, `INFO -1`).
- **Post-Deployment Verification Checklist**: Built-in 10-section automated acceptance checklist with Markdown and JSON exports.
- **Multi-Format Cyber Reporting**: One-click export to OASIS SARIF 2.1.0, HTML executive briefs, PDF, JSON, CSV, and Markdown.

---

## 3. Supported Operating Systems

| Operating System | Supported Versions | Supported Shells | Python Runtime |
|---|---|---|---|
| **Windows** | Windows 10, Windows 11, Windows Server 2019+ | PowerShell (5.1+, 7+), Command Prompt (CMD) | Python 3.10 – 3.12 (64-bit) |
| **Linux** | Ubuntu 20.04+, Debian 11+, RHEL/CentOS 8+, Alpine | Bash, Zsh, Systemd Service | Python 3.10 – 3.12 |
| **macOS** | macOS Monterey (12)+, Ventura (13)+, Sonoma (14)+ (Apple Silicon & Intel) | Bash, Zsh | Python 3.10 – 3.12 |
| **Docker** | Docker Engine 20.10+, Docker Compose v2+ | Docker CLI | Containerized Linux |

---

## 4. Installation and Quick Start

Clone the primary repository:

```bash
git clone https://github.com/545e/snmk.git
cd snmk
```

Select your operating system below to install and run SNMK with one command.

---

## 5. Windows Installation

SNMK provides fully verified native Windows batch and PowerShell installers that automatically provision a virtual environment (`.venv`), install dependencies, and launch the application.

### 5.1 Quick Install & Run (PowerShell)

Open PowerShell and execute:

```powershell
git clone https://github.com/545e/snmk.git
cd snmk
.\install.ps1
.\run.ps1
```

> **PowerShell Execution Policy Note**: If script execution is blocked on your machine, run `run.ps1` with the bypass flag for the current process without altering global system policies:
> ```powershell
> powershell -ExecutionPolicy Bypass -File .\run.ps1
> ```

### 5.2 Quick Install & Run (Command Prompt / Batch)

Open Command Prompt (`cmd.exe`) and execute:

```cmd
git clone https://github.com/545e/snmk.git
cd snmk
install.bat
run.bat
```

### 5.3 Stopping the Application (Windows)

To gracefully stop the background application processes:

```powershell
.\stop.ps1
```
or
```cmd
stop.bat
```

---

## 6. Linux Installation

SNMK includes verified POSIX shell scripts for Ubuntu, Debian, CentOS, RHEL, and Fedora.

### 6.1 Prerequisites

Ensure Python 3.10–3.12 and venv are installed:

```bash
# Ubuntu / Debian
sudo apt update && sudo apt install -y python3 python3-venv python3-pip git
```

### 6.2 Install & Run

```bash
git clone https://github.com/545e/snmk.git
cd snmk
chmod +x install.sh run.sh stop.sh
./install.sh
./run.sh
```

### 6.3 Stopping the Application (Linux)

```bash
./stop.sh
```

---

## 7. macOS Installation

SNMK natively supports Apple Silicon (M1/M2/M3/M4) and Intel-based Macs.

### 7.1 Prerequisites

Ensure Homebrew and Python 3 are installed:

```bash
brew install python git
```

### 7.2 Install & Run

```bash
git clone https://github.com/545e/snmk.git
cd snmk
chmod +x install_macos.sh run_macos.sh stop_macos.sh
./install_macos.sh
./run_macos.sh
```

### 7.3 Stopping the Application (macOS)

```bash
./stop_macos.sh
```

---

## 8. Manual Installation

If you prefer to configure your Python environment manually:

```bash
git clone https://github.com/545e/snmk.git
cd snmk

# 1. Create a virtual environment
python -m venv .venv

# 2. Activate the virtual environment
# Windows (PowerShell):
.venv\Scripts\Activate.ps1
# Windows (CMD):
.venv\Scripts\activate.bat
# Linux / macOS:
source .venv/bin/activate

# 3. Upgrade pip and install dependencies
pip install --upgrade pip
pip install -r requirements.txt

# 4. Initialize environment file
cp .env.example .env

# 5. Start SNMK
python run.py
```

---

## 9. Docker Installation

For containerized environments, SNMK provides production and development Docker Compose configurations with persistent database volume mappings.

### 9.1 Quick Start with Docker Compose

```bash
git clone https://github.com/545e/snmk.git
cd snmk
docker compose up --build -d
```

### 9.2 Viewing Logs & Stopping

```bash
# View live application logs
docker compose logs -f

# Gracefully stop containers
docker compose down
```

---

## 10. Environment Configuration

SNMK reads configuration from `.env` in the project root. Create `.env` from the provided reference:

```bash
cp .env.example .env
```

| Variable | Default Value | Description |
|---|---|---|
| `HOST` | `127.0.0.1` | Network binding interface (`0.0.0.0` for container/remote access) |
| `PORT` | `8000` | HTTP application port |
| `SWA_HOME` | Current Directory | Root data directory for SQLite database and report storage |
| `SWA_ENCRYPTION_KEY` | Auto-Generated | Base64 master encryption key for securing stored credentials at rest |
| `SWA_API_TOKEN` | Empty | Optional bearer token required for remote `/api/*` access |
| `SWA_ENFORCE_ALLOWLIST` | `0` | Enforce strict target domain allowlist before executing scans |

---

## 11. API Key & Integrations Configuration

External services and AI models can be configured directly through the UI without touching source code:

1. Open **Settings → API Keys & Integrations**.
2. Click **+ Add Integration**.
3. Select your provider (44 registered providers across all categories):
   - **AI Providers**: OpenAI, Anthropic, Google Gemini, GroqCloud, OpenRouter, Local/Ollama (including Ministral/Ollama).
   - **Threat Intelligence**: VirusTotal, AbuseIPDB, Shodan, Censys, AlienVault OTX, URLhaus, HIBP, MetaDefender, Google Safe Browsing, Hybrid Analysis, NVD, CISA KEV, CVE.org, FIRST EPSS.
   - **Network & Code Security**: IPinfo, IP2Location.io, legacy IPInfoDB, RDAP, RIPEstat, OSV, Snyk, Bettercap Lab Sensor.
   - **Web Security & Headers**: **SNMK Local Security Headers Analyzer** (*Free Keyless* — offline manual HTTP header analysis with automatic secret redaction and an **Open Analyzer** shortcut), OWASP ZAP. *(Note: `SecurityHeaders.com` is marked **Discontinued** and new configuration is disabled.)*
   - **SIEM / EDR**: Wazuh, Splunk, Elastic Security, Microsoft Sentinel, CrowdStrike Falcon.
   - **Vulnerability Management & Notifications**: DefectDojo, Tenable, Slack.
   - **Cloud & Service Health**: AWS, Microsoft Azure, Google Cloud Platform, GitHub Status, Cloudflare Status.
4. Pricing tiers and live verification statuses:
   - Tiers: **Free Keyless**, **Free Key**, **Local Free**, **Freemium**, **Paid**, **Legacy**, and **Discontinued**.
   - Statuses: **Not Configured**, **Verified**, **Unavailable**, **Expired**, **Rate Limited**, **Auth Failed**, **Error**, and **Unverified** (saving a credential never marks a provider Verified until a live/local probe succeeds).
   - Credentials are encrypted at rest using Fernet authenticated encryption and masked in the UI (`sk-***-1234`), supporting secure entry, rotation, and deletion without ever exposing secrets in responses or logs.
   - **Local Ollama**: No API key is required. Set your local server URL (e.g., `http://127.0.0.1:11434` or `http://127.0.0.1:11435`), populate installed models from `/api/tags` (or enter an exact model ID such as `ministral-3:3b`), and optionally configure `SNMK_OLLAMA_TIMEOUT_SECONDS` (default `90`, bounded `5–300`s) for CPU inference.
5. Click **Test** to verify reachability/model installation (`SERVER_REACHABLE` / `MODEL_INSTALLED`), and **Test Inference** to verify actual generation (`INFERENCE_VERIFIED`).

### Local AI with Ollama (optional)

Ollama is a local model runtime, not a vulnerability scanner or an autonomous agent by itself. SNMK can use an installed Ollama model to assist with interpreting **existing, authorized assessment evidence**. Useful tasks include explaining findings and their impact, summarizing saved assessments, reviewing sanitized application logs, drafting remediation recommendations, and explaining code. Actual assessment observations come from the assessment tools and stored evidence, not from the language model.

**Connect a local model**

1. Install [Ollama](https://ollama.com/) and have a locally installed model available. For a lightweight example, use `qwen2.5-coder:3b`.
2. Start Ollama and keep its server running. The default local URL is `http://127.0.0.1:11434`. If using a dedicated local server on port 11435, configure SNMK with `http://127.0.0.1:11435` instead.
3. In SNMK, open **Settings → API Keys & Integrations → + Add Integration**, choose **Ollama (Local LLM)**, enter the actual base URL, save and test the connection. A local Ollama server does not require a paid API key.
4. Open **Settings → AI Models Management** and add or select the exact installed model ID, e.g. `qwen2.5-coder:3b`. Use a short prompt in the AI Copilot to verify actual model inference.

A reachable local server or a successful model-list probe does not by itself prove that generation works. On CPU-only systems, keep prompts small. A local model may need more time to load or respond; a timeout or unavailable provider is not a verified result.

**Example AI Copilot prompt**

```text
Summarize the saved assessment findings, explain the risks in simple language,
and recommend defensive remediation. Cite the available evidence, label
uncertainty, and do not invent findings or initiate new assessments.
```

Treat AI-generated suggestions as recommendations, not confirmed vulnerabilities or verified remediation. Preserve authorization boundaries, human approval for actions, and secret redaction. Local inference is optional; the core SNMK dashboard must remain usable when the model is unavailable.

See [AI provider configuration](docs/API_KEY_CONFIGURATION.md) and [Ollama documentation](https://docs.ollama.com/) for more information.

### Credential safety and privacy

- Never commit real API keys, access tokens, private keys, `.env` files, or database backups. Use placeholders in examples and screenshots.
- Use separate, least-privilege credentials for each environment and provider; revoke and rotate credentials immediately if exposed.
- Do not include raw credentials, authorization headers, or sensitive provider responses in application logs, diagnostic exports, or support requests.
- Store encryption master keys separately from encrypted data, restrict access to backups, and preserve the key securely for recovery.
- SQLite journal, WAL and shared-memory files may contain sensitive data. Keep them local; ignore rules do not remove files already tracked in Git or erase repository history.


---

## 12. Running the Application

| Platform | Recommended Launcher | Alternate Command |
|---|---|---|
| **Windows (PowerShell)** | `.\run.ps1` | `python run.py` |
| **Windows (CMD)** | `run.bat` | `python run.py` |
| **Linux (Bash/Zsh)** | `./run.sh` | `python3 run.py` |
| **macOS (Zsh)** | `./run_macos.sh` | `python3 run.py` |
| **CLI Console Mode** | `python swa_cli.py --help` | `swa --help` |

---

## 13. Application URLs

Once started, SNMK exposes the following endpoints:

| Endpoint | URL | Description |
|---|---|---|
| **Web Dashboard** | `http://127.0.0.1:8000/` | Main cybersecurity operations console |
| **System Diagnostics** | `http://127.0.0.1:8000/api/system/status` | Honest component health diagnostics |
| **AI Status Probe** | `http://127.0.0.1:8000/api/ai/status` | Real-time AI reachability and configuration |
| **Health Check** | `http://127.0.0.1:8000/health` | Container orchestrator health probe |
| **Readiness Probe** | `http://127.0.0.1:8000/ready` | K8s / load balancer readiness check |
| **OpenAPI Docs (Swagger)** | `http://127.0.0.1:8000/docs` | Interactive Swagger REST API documentation |
| **OpenAPI JSON** | `http://127.0.0.1:8000/swagger.json` | OpenAPI 3.0 schema definition |
| **Security Disclosure** | `http://127.0.0.1:8000/.well-known/security.txt` | RFC 9116 security contact policy |

---

## 14. Usage Guide & Main Navigation

SNMK integrates 14 primary navigation views:

1. **Dashboard**: Real-time VAPT overview, threat velocity, security posture grade, and recent scans.
2. **Assessments**: Start new scans, configure scan profiles (Passive, Standard, Lab, Aggressive), and monitor active tasks.
3. **Assets**: Live asset inventory with IP mappings, HTTP status, TLS certificates, and parent domains.
4. **Vulnerabilities**: Finding explorer with severity badges, CVE references, verifiable cURL PoCs, and CVSS scores.
5. **Security Tools**: Real-time inventory of detected tools (Nmap, Nuclei, Nikto, SQLmap, Amass, REA) and native engines.
6. **AI Agents**: Central multi-agent workforce registry managing 94 agents across 6 operational tiers with task dispatching. The registry is the single source of truth for the agent count and the tier breakdown.
7. **Investigation**: Attack path knowledge graph correlating assets, exposed ports, and shared vulnerabilities.
8. **Remediation**: Ticket management tracking findings through triage, assignment, approval, and automated retest.
9. **Reports**: Historical report archive and export manager.
10. **AI Lab**: LLM red-teaming, prompt injection resilience evaluation, and model safety testing.
11. **Cyber Export**: Export auditable reports in OASIS SARIF 2.1.0, HTML, PDF, Markdown, JSON, and CSV.
12. **Cyber Test**: Automated synthetic test harness executing non-destructive exploit injection tests.
13. **Cyber Deploy**: Deployment history and 10-section post-deployment acceptance checklist.
14. **Settings**: API Keys & Integrations, AI Models, Scope Governance, and System Health.

---

## 15. Security, Scope Governance & Authorization

- **SSRF Prevention**: All target requests filter RFC1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.1`), and cloud metadata IP (`169.254.169.254`).
- **Human Approval Gates**: Intrusive agent actions require approval from a security lead before execution.
- **Audit Logging**: An immutable, append-only audit trail records all security actions (`core/audit.py`).
- **Target Allowlist**: Enforce authorized pentest scope boundaries using `SWA_ENFORCE_ALLOWLIST=1`.

---

## 16. Testing and Quality Assurance

Execute the complete automated test suite:

```bash
# Run all unit, integration, and security tests
pytest

# Run tests with coverage report
pytest --cov=core --cov=web --cov=agents
```

### Key Test Suites
- `tests/test_api_and_dashboard.py`: Core REST APIs and VAPT navigation dispatches.
- `tests/test_system_status.py`: Honest component health diagnostics and reachability.
- `tests/test_deployment_readiness.py`: Database integrity, WAL mode, and online zero-downtime backup.
- `tests/test_integrations_and_ai_models.py`: API key encryption, secret masking, and model management.
- `tests/test_gen3_navigation_acceptance.py`: View isolation and hash routing.
- `tests/test_expanded_cyber_coverage.py`: Expanded SQLi, XSS, and multi-class injection coverage.
- `tests/test_dsa_signatures.py`: Deterministic pattern gates and signature matching.
- `tests/test_dsa_pass3.py`: DSA regression coverage for caching, ranking, pagination, and bounded queries.

### Data Structures & Algorithms (DSA)

DSA code stays with the subsystem it optimizes. The canonical repository layout and complexity rules are documented in [STRUCTURE.md](STRUCTURE.md).

From the Windows installation path:

```powershell
cd E:\\SNMK
.\\venv\\Scripts\\python.exe -m pytest -q tests/test_dsa_signatures.py tests/test_dsa_pass3.py
.\\venv\\Scripts\\python.exe benchmarks\\dsa_transformation_bench.py
```

The benchmark reports measured results; it does not fabricate performance claims. Do not move `core/`, `web/`, `agents/`, `plugins/`, or `services/` solely to make the directory tree look cleaner.

---

## 17. Troubleshooting

### Port 8000 Already in Use
If port 8000 is occupied, set a different port in `.env` or start with:
```bash
python run.py --port 8080
```

### Database Locked / SQLite Concurrency
SNMK automatically operates SQLite in Write-Ahead Logging (`PRAGMA journal_mode=WAL`) to allow concurrent reads and writes. Verify database health via `http://127.0.0.1:8000/api/system/status`.

### Connection Refused
Ensure the backend process is running:
```powershell
# Windows
Get-Process -Name python*
# Linux / macOS
ps aux | grep run.py
```

---

## 18. Documentation Index

Comprehensive documentation is available in the `docs/` directory:
- [Master API Inventory & Endpoints](docs/API_INVENTORY.md)
- [Repository Structure and DSA Map](STRUCTURE.md)
- [DSA Engineering Report](docs/DSA_ENGINEERING_REPORT.md)
- [DSA Optimization Report](docs/DSA_OPTIMIZATION_REPORT.md)
- [Complete Architecture](docs/SNMK_COMPLETE_ARCHITECTURE.md)
- [Tool Inventory](docs/SNMK_TOOL_INVENTORY.md)
- [Integration Status](docs/SNMK_INTEGRATION_STATUS.md)
- [Implementation Roadmap](docs/SNMK_IMPLEMENTATION_ROADMAP.md)
- [API Architecture & Subsystems](docs/API_ARCHITECTURE.md)
- [API Authentication & RBAC](docs/API_AUTHENTICATION.md)
- [API Security & SSRF Defense](docs/API_SECURITY.md)
- [API Versioning & Evolution](docs/API_VERSIONING.md)
- [External Integrations Hub](docs/API_INTEGRATIONS.md)
- [API Deployment Runbook](docs/API_DEPLOYMENT.md)
- [API Testing & Verification](docs/API_TESTING.md)
- [API Environment Variables](docs/API_ENVIRONMENT_CONFIGURATION.md)
- [API Troubleshooting & Diagnostics](docs/API_TROUBLESHOOTING.md)
- [Deployment Acceptance Sign-Off](docs/DEPLOYMENT_ACCEPTANCE.md)
- [API Changelog](docs/API_CHANGELOG.md)
- [Windows Installation Guide](docs/INSTALLATION_WINDOWS.md)
- [Linux Installation Guide](docs/INSTALLATION_LINUX.md)
- [macOS Installation Guide](docs/INSTALLATION_MACOS.md)
- [Multi-Agent Workforce Guide](docs/AGENT_GUIDE.md)
- [Security & Governance Policy](docs/SECURITY.md)
- [SonarQube Static Analysis](docs/SONARQUBE.md)
- [Enterprise Audit Reports (2026-11-15)](reports/audit/README.md)
- [Platform Engineering Execution Report](reports/audit/SNMK_PLATFORM_ENGINEERING_EXECUTION_REPORT.md)
- [Troubleshooting Manual](docs/TROUBLESHOOTING.md)

---

## 19. Contribution Guide

Contributions are welcome! Please review [CONTRIBUTING.md](docs/CONTRIBUTING.md) before submitting pull requests. Ensure all automated tests pass (`pytest`), CodeQL SAST checks remain green, and the [SonarQube quality gate](docs/SONARQUBE.md) does not report new violations.

---

## 20. License Information

SNMK is released under the [MIT License](LICENSE).

## SNMK V4 review build

The V4 release branch adds the V4 Midnight Blue / Electric Cyan design layer and
the V4 MAP investigation workspace (eight inspectors, bounded file forensics,
hash-only threat intelligence and case evidence with custody).

- Review guide: `docs/V4_IMPLEMENTATION_REVIEW.md`
- Screenshot gallery: `reports/v4-after/index.html`
- Isolated review runs on `http://127.0.0.1:8010` with its own database and
  evidence root; the main installation keeps its own data on port 8000.


## Offline Local Tools (No External API Keys Required)

SNMK works defensively even when external API keys are unavailable. Under **API Keys & Secrets → All Tiers → Local Tools**, you can open built-in offline alternatives:

| Local Tool | Route / Endpoint | Replaces (Reduced Coverage) |
|---|---|---|
| **Security Headers Analyzer** | `#/web_security_headers` · `POST /api/v1/security-headers/manual-analyze` | Discontinued `SecurityHeaders.com` API (manual import, full secret redaction) |
| **File Forensics** | `#/forensics` | Static hashes, metadata, file-type ID (no execution, no cloud AV) |
| **Log Analyzer** | `#/forensics` · `POST /api/v1/local-tools/logs/analyze` | Single-file offline defensive summary (no live SIEM correlation) |
| **Cloud Configuration Review** | `POST /api/v1/local-tools/cloud/review` | Exported AWS/Azure/GCP JSON snapshot review with secret redaction |
| **Threat Intelligence Viewer** | `POST /api/v1/local-tools/threat-intel/organize` | Organizes previously obtained reports by source, date, confidence |
| **IP Information Viewer** | `#/map` | Approximate network metadata only (never claims precise device GPS) |
| **Local AI Assistant (Ollama)** | `#/ai_models` | Local Ollama/Ministral explanations on sanitized evidence |

> **Known limitations:** Offline tools never emulate proprietary cloud feeds, never initiate external scans, and never execute uploaded files. External services such as VirusTotal, Shodan, Censys, AbuseIPDB, AlienVault OTX, cloud CSPMs, and frontier AI models still require their respective official API keys.
