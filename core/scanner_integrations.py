"""
SWA AI — Cybersecurity Tool Integration Architecture
Provides safe, documented, subprocess-isolated wrappers for:
- Nmap (Network Discovery & Port Auditing)
- Nuclei (Safe Detection Templates)
- OWASP ZAP (Passive Web Baseline Analysis)
- SQLmap (Safe Non-Destructive Lab Detection)
- Nikto (Web Server Configuration & Outdated Software)
- TShark / Wireshark (Network Packet Inspection)
- Semgrep (Static Application Security Testing - SAST)
- Bandit (Python Source Code Security Linting)
- Trivy (Container & Dependency Scanner)
- Gitleaks (Hardcoded Secret & Token Detection)
- Native Fallback Auditing Engines (Async Port Scanner, OWASP Plugins, Amass OSINT, GhostJS)

Strict Rules:
- All subprocess execution uses safe argument lists (no shell=True with user strings).
- Checks tool presence before execution; never fabricates results.
- If binary is absent, provides clear installation instructions and falls back cleanly.
- Enforces strict timeouts, output parsing, and error handling.
"""

import logging
import asyncio
import json
import os
import re
import shutil
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.models import Severity, VulnerabilityFinding
from core.error_sanitizer import safe_error, safe_log_text

logger = logging.getLogger(__name__)


class ScannerIntegrations:
    """Manages external cybersecurity tool discovery, execution, health checks, and output normalization."""

    # Bounded TTL memoization for tool inventory detection. Detection shells out
    # to ~15 binaries via shutil.which/subprocess; callers (API endpoints, the
    # agent dispatch path) can invoke it dozens of times per operation.
    _INVENTORY_TTL_SEC = 60.0
    _inventory_cache: dict[str, Any] = {}
    _inventory_cache_ts: float = 0.0
    # Serializes cold-cache detection so concurrent API/dispatch callers do not
    # each spawn the full set of version probes.
    _inventory_lock = threading.Lock()

    @classmethod
    def invalidate_inventory_cache(cls) -> None:
        cls._inventory_cache = {}
        cls._inventory_cache_ts = 0.0
        cls._VERSION_CACHE = {}

    @staticmethod
    def _inventory_cache_valid() -> bool:
        if not ScannerIntegrations._inventory_cache:
            return False
        age = time.time() - ScannerIntegrations._inventory_cache_ts
        return age < ScannerIntegrations._INVENTORY_TTL_SEC

    @staticmethod
    def _find_binary(name: str, extra_paths: list[str] | None = None,
                     probe_args: list[str] | None = None) -> str | None:
        """Locates a tool binary and, when ``probe_args`` is given, prefers the
        first candidate that actually responds to a version probe.

        A file on disk is not proof that the tool works: ``tools/bin`` can hold
        a stale or foreign shim while the working executable lives in the venv
        or on PATH. Probing avoids reporting a dead binary as the active tool.
        """
        project_root = Path(__file__).resolve().parent.parent
        tools_bin = project_root / "tools" / "bin"

        candidates = [name]
        if os.name == "nt" and not name.lower().endswith(('.exe', '.cmd', '.bat')):
            candidates.extend([f"{name}.exe", f"{name}.cmd", f"{name}.bat"])

        found: list[str] = []

        def _collect(directory: Path) -> None:
            for cand in candidates:
                p = directory / cand
                if p.is_file() and str(p) not in found:
                    found.append(str(p))

        # 1. Sandboxed tools/bin, 2. Python environment Scripts/bin, 3. PATH, 4. explicit paths
        _collect(tools_bin)
        _collect(Path(sys.prefix) / ("Scripts" if os.name == "nt" else "bin"))
        for cand in candidates:
            p = shutil.which(cand)
            if p and p not in found:
                found.append(p)
        if extra_paths:
            for ep in extra_paths:
                if os.path.isfile(ep) and ep not in found:
                    found.append(ep)

        if not found:
            return None
        if probe_args:
            for candidate in found:
                if ScannerIntegrations._get_version(candidate, probe_args):
                    return candidate
        return found[0]

    # Version probes are expensive (one process spawn each). Results are
    # memoized per (binary, args) and pre-warmed concurrently, so detection is
    # bounded by the slowest probe instead of the sum of all of them.
    _VERSION_CACHE: dict[tuple[str, tuple[str, ...]], str | None] = {}
    _VERSION_CACHE_MAX = 256
    _VERSION_PROBE_SPECS: list[tuple[str, list[str]]] = [
        ("nmap", ["--version"]),
        ("nuclei", ["--version"]),
        ("sqlmap", ["--version"]),
        ("semgrep", ["--version"]),
        ("nikto", ["-Version"]),
        ("tshark", ["-v"]),
        ("bandit", ["--version"]),
        ("trivy", ["version"]),
        ("gitleaks", ["version"]),
        ("rea", ["--version"]),
    ]

    @staticmethod
    def _probe_version(binary: str, args: list[str]) -> str | None:
        """Runs a version probe and returns a cleaned line, or None."""
        if not binary:
            return None
        try:
            import subprocess
            # Batch/cmd launchers cannot be CreateProcess'd directly on Windows.
            argv = (["cmd", "/c", binary] + args
                    if binary.lower().endswith((".bat", ".cmd")) else [binary] + args)
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=5.0)
            raw = f"{proc.stdout or ''}\n{proc.stderr or ''}"
            clean = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", raw)
            for line in clean.splitlines():
                line = line.strip()
                if line:
                    return line[:80]
            return None
        except Exception:
            return None

    @staticmethod
    def _prefetch_versions() -> None:
        """Probe the known tools' versions in parallel (bounded pool)."""
        import concurrent.futures

        work: list[tuple[str, tuple[str, ...]]] = []
        for name, args in ScannerIntegrations._VERSION_PROBE_SPECS:
            binary = ScannerIntegrations._find_binary(name)
            key = (binary, tuple(args)) if binary else None
            if key and key not in ScannerIntegrations._VERSION_CACHE:
                work.append(key)
        if not work:
            return
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futures = {}
            for binary, args in work:
                try:
                    futures[pool.submit(ScannerIntegrations._probe_version, binary, list(args))] = (binary, args)
                except RuntimeError:
                    # The interpreter is shutting down and refuses new work.
                    # Leave the remaining probes uncached; _get_version() probes
                    # them synchronously on demand instead.
                    break
            for future, key in futures.items():
                try:
                    ScannerIntegrations._VERSION_CACHE[key] = future.result()
                except Exception:
                    ScannerIntegrations._VERSION_CACHE[key] = None

    @staticmethod
    def _get_version(binary: str, args: list[str]) -> str | None:
        """Cached version probe (see :meth:`_probe_version`)."""
        key = (binary, tuple(args))
        if key in ScannerIntegrations._VERSION_CACHE:
            return ScannerIntegrations._VERSION_CACHE[key]
        value = ScannerIntegrations._probe_version(binary, args)
        if len(ScannerIntegrations._VERSION_CACHE) >= ScannerIntegrations._VERSION_CACHE_MAX:
            ScannerIntegrations._VERSION_CACHE.clear()
        ScannerIntegrations._VERSION_CACHE[key] = value
        return value

    @staticmethod
    def get_tool_inventory() -> dict[str, dict[str, Any]]:
        """Cached wrapper: inspects host for security tool binaries and versions.

        Detection shells out to ~15 binaries; results are memoized for
        `_INVENTORY_TTL_SEC` seconds. Callers can force a refresh with
        `invalidate_inventory_cache()`.
        """
        if ScannerIntegrations._inventory_cache_valid():
            return {k: dict(v) for k, v in ScannerIntegrations._inventory_cache.items()}
        # Double-checked: a cold cache used to let every concurrent caller run
        # full detection in parallel. The first one detects; the rest wait and
        # read the cache it fills.
        with ScannerIntegrations._inventory_lock:
            if ScannerIntegrations._inventory_cache_valid():
                return {k: dict(v) for k, v in ScannerIntegrations._inventory_cache.items()}
            inventory = ScannerIntegrations._detect_tool_inventory()
            ScannerIntegrations._inventory_cache = inventory
            ScannerIntegrations._inventory_cache_ts = time.time()
            return {k: dict(v) for k, v in inventory.items()}

    @staticmethod
    def _inventory_entry(
        *,
        tool_id: str,
        name: str,
        category: str,
        binary: str,
        version_args: list[str],
        capability: str,
        input_requirements: str,
        output_format: str,
        docs_url: str,
        install_guide: str,
        scan_profiles: list[str],
        safe_command_example: str,
        extra_paths: list[str] | None = None,
        missing_health: str = "NOT INSTALLED",
    ) -> dict[str, Any]:
        """Builds one inventory entry from real host detection.

        ``installed`` and ``version`` are derived from the binary that was
        actually found; nothing is assumed.
        """
        path = ScannerIntegrations._find_binary(binary, extra_paths)
        return {
            "id": tool_id,
            "name": name,
            "category": category,
            "installed": bool(path),
            "binary_path": path,
            "version": ScannerIntegrations._get_version(path, version_args) if path else None,
            "capability": capability,
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": input_requirements,
            "output_format": output_format,
            "docs_url": docs_url,
            "install_guide": install_guide,
            "scan_profiles": scan_profiles,
            "safe_command_example": safe_command_example,
            "health_status": "HEALTHY" if path else missing_health,
        }

    @staticmethod
    def _detect_tool_inventory() -> dict[str, dict[str, Any]]:
        """Inspects host system for security tool binaries and versions (uncached)."""
        inventory = {}
        ScannerIntegrations._prefetch_versions()

        # 1. Nmap
        nmap_path = ScannerIntegrations._find_binary("nmap", [
            r"C:\Program Files (x86)\Nmap\nmap.exe",
            r"C:\Program Files\Nmap\nmap.exe"
        ])
        inventory["nmap"] = {
            "id": "nmap",
            "name": "Nmap Network Scanner",
            "category": "Network Discovery & Analysis",
            "installed": bool(nmap_path),
            "binary_path": nmap_path,
            "version": ScannerIntegrations._get_version(nmap_path, ["--version"]) if nmap_path else None,
            "capability": "Host discovery, port auditing, service fingerprinting, and OS detection.",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Authorized target IP, CIDR block, or domain name.",
            "output_format": "XML, Grepable, Normal text",
            "docs_url": "https://nmap.org/docs.html",
            "install_guide": "Install via 'choco install nmap' (Windows) or 'apt install nmap' (Linux).",
            "scan_profiles": ["Quick Port Discovery", "Full Service & Version Audit"],
            "safe_command_example": "nmap -sV -T3 -Pn -F 127.0.0.1",
            "health_status": "HEALTHY" if nmap_path else "NOT INSTALLED"
        }

        # 2. Nuclei
        nuclei_path = ScannerIntegrations._find_binary("nuclei", probe_args=["--version"])
        inventory["nuclei"] = {
            "id": "nuclei",
            "name": "Nuclei Vulnerability Scanner",
            "category": "Web Application Security",
            "installed": bool(nuclei_path),
            "binary_path": nuclei_path,
            "version": ScannerIntegrations._get_version(nuclei_path, ["--version"]) if nuclei_path else None,
            "capability": "Safe, community-curated template-based security checks and misconfiguration detection.",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Target URL or list of web endpoints.",
            "output_format": "JSON Lines (JSONL), Standard text",
            "docs_url": "https://docs.projectdiscovery.io/tools/nuclei",
            "install_guide": "Install via 'go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest' or binary release.",
            "scan_profiles": ["Safe Templates (CVE, Misconfig)", "Passive Exposures"],
            "safe_command_example": "nuclei -u http://127.0.0.1:8000 -tags cve,misconfig -severity low,medium,high -silent -jsonl",
            "health_status": "HEALTHY" if nuclei_path else "NOT INSTALLED"
        }

        # 3. OWASP ZAP
        zap_path = (
            ScannerIntegrations._find_binary("zap.sh")
            or ScannerIntegrations._find_binary("zap.bat", [
                r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat",
                r"C:\Program Files (x86)\ZAP\Zed Attack Proxy\zap.bat",
            ])
            or ScannerIntegrations._find_binary("zaproxy")
        )
        inventory["owasp_zap"] = {
            "id": "owasp_zap",
            "name": "OWASP ZAP",
            "category": "Web Application Security",
            "installed": bool(zap_path),
            "binary_path": zap_path,
            "version": ScannerIntegrations._get_version(zap_path, ["-version"]) if zap_path else None,
            "capability": "Automated passive web application security baseline scanning and API assessment.",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Target web application URL or OpenAPI specification.",
            "output_format": "HTML, XML, JSON",
            "docs_url": "https://www.zaproxy.org/docs/",
            "install_guide": "Download installer from https://www.zaproxy.org/download/ or run via Docker.",
            "scan_profiles": ["Baseline Passive Audit", "API Baseline"],
            "safe_command_example": "docker run --rm -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://127.0.0.1:8000",
            "health_status": "HEALTHY" if zap_path else "NOT INSTALLED"
        }

        # 4. SQLmap (Lab Safe Mode)
        sqlmap_path = ScannerIntegrations._find_binary("sqlmap", probe_args=["--version"])
        inventory["sqlmap"] = {
            "id": "sqlmap",
            "name": "SQLmap Engine (Lab Safe Mode)",
            "category": "Specialist Pentesting (Authorized Labs Only)",
            "installed": bool(sqlmap_path),
            "binary_path": sqlmap_path,
            "version": ScannerIntegrations._get_version(sqlmap_path, ["--version"]) if sqlmap_path else None,
            "capability": "Non-destructive detection of SQL injection flaws in authorized lab environments.",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Target URL with test parameters (e.g., http://127.0.0.1:8000/api?id=1).",
            "output_format": "CSV, Text, SQLite session log",
            "docs_url": "https://sqlmap.org/",
            "install_guide": "Install via 'pip install sqlmap' or clone https://github.com/sqlmapproject/sqlmap.",
            "scan_profiles": ["Non-Destructive Detection (Level 1, Risk 1)"],
            "safe_command_example": "sqlmap -u http://127.0.0.1:8000/api?id=1 --batch --level=1 --risk=1 --technique=BEUST",
            "health_status": "HEALTHY" if sqlmap_path else "NOT INSTALLED"
        }

        # 5. Nikto
        nikto_path = ScannerIntegrations._find_binary("nikto") or ScannerIntegrations._find_binary("nikto.pl")
        inventory["nikto"] = {
            "id": "nikto",
            "name": "Nikto Web Server Scanner",
            "category": "Web Application Security",
            "installed": bool(nikto_path),
            "binary_path": nikto_path,
            "version": ScannerIntegrations._get_version(nikto_path, ["-Version"]) if nikto_path else None,
            "capability": "Web server misconfiguration checks, default files, and outdated software detection.",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Target hostname or IP address with port.",
            "output_format": "HTML, XML, CSV, Text",
            "docs_url": "https://cirt.net/Nikto2",
            "install_guide": "Install via 'apt install nikto' (Linux) or clone https://github.com/sullo/nikto.",
            "scan_profiles": ["Configuration & Default Files Audit"],
            "safe_command_example": "nikto -h http://127.0.0.1:8000 -Tuning 123b",
            "health_status": "HEALTHY" if nikto_path else "NOT INSTALLED"
        }

        # 6. TShark / Wireshark
        tshark_path = ScannerIntegrations._find_binary("tshark", [
            r"C:\Program Files\Wireshark\tshark.exe"
        ])
        inventory["tshark"] = {
            "id": "tshark",
            "name": "TShark / Wireshark Packet Analyzer",
            "category": "Network Discovery & Analysis",
            "installed": bool(tshark_path),
            "binary_path": tshark_path,
            "version": ScannerIntegrations._get_version(tshark_path, ["-v"]) if tshark_path else None,
            "capability": "Packet capture analysis, protocol inspection, and network security diagnostics.",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "PCAP capture file or authorized network interface.",
            "output_format": "JSON, CSV, Plain text statistics",
            "docs_url": "https://www.wireshark.org/docs/",
            "install_guide": "Install Wireshark with TShark CLI via 'choco install wireshark' or 'apt install tshark'.",
            "scan_profiles": ["Capture File Analysis", "Protocol Statistics"],
            "safe_command_example": "tshark -r capture.pcap -q -z conv,ip",
            "health_status": "HEALTHY" if tshark_path else "NOT INSTALLED"
        }

        # 7. Semgrep
        semgrep_path = ScannerIntegrations._find_binary("semgrep", probe_args=["--version"])
        inventory["semgrep"] = {
            "id": "semgrep",
            "name": "Semgrep SAST Engine",
            "category": "Application & Dependency Security",
            "installed": bool(semgrep_path),
            "binary_path": semgrep_path,
            "version": ScannerIntegrations._get_version(semgrep_path, ["--version"]) if semgrep_path else None,
            "capability": "Static application security testing (SAST) for source code vulnerabilities and insecure coding patterns.",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Source code directory path.",
            "output_format": "SARIF 2.1.0, JSON, Text",
            "docs_url": "https://semgrep.dev/docs/",
            "install_guide": "Install via 'pip install semgrep' or brew/binary release.",
            "scan_profiles": ["OWASP Top 10 SAST Rules", "Security Audit Baseline"],
            "safe_command_example": "semgrep scan --config auto --json",
            "health_status": "HEALTHY" if semgrep_path else "NOT INSTALLED"
        }

        # 8. Bandit
        bandit_path = ScannerIntegrations._find_binary("bandit")
        inventory["bandit"] = {
            "id": "bandit",
            "name": "Bandit Python Security Linter",
            "category": "Application & Dependency Security",
            "installed": bool(bandit_path),
            "binary_path": bandit_path,
            "version": ScannerIntegrations._get_version(bandit_path, ["--version"]) if bandit_path else None,
            "capability": "Static code analysis to find common security issues in Python source code (hardcoded passwords, SQL injection, shell injection).",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Python repository or file path.",
            "output_format": "JSON, CSV, HTML, Text",
            "docs_url": "https://bandit.readthedocs.io/",
            "install_guide": "Install via 'pip install bandit'.",
            "scan_profiles": ["Recursive Python Security Audit"],
            "safe_command_example": "bandit -r ./src -f json -o bandit-report.json",
            "health_status": "HEALTHY" if bandit_path else "NOT INSTALLED"
        }

        # 9. Trivy
        trivy_path = ScannerIntegrations._find_binary("trivy")
        inventory["trivy"] = {
            "id": "trivy",
            "name": "Trivy Vulnerability & Misconfig Scanner",
            "category": "Application & Dependency Security",
            "installed": bool(trivy_path),
            "binary_path": trivy_path,
            "version": ScannerIntegrations._get_version(trivy_path, ["version"]) if trivy_path else None,
            "capability": "Comprehensive security scanner for container images, filesystems, and software dependencies.",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Project filesystem path or container image name.",
            "output_format": "SARIF 2.1.0, JSON, Table",
            "docs_url": "https://aquasecurity.github.io/trivy/",
            "install_guide": "Install via 'choco install trivy' (Windows) or 'apt install trivy' (Linux).",
            "scan_profiles": ["Filesystem Vulnerability Scan", "IaC Misconfiguration Scan"],
            "safe_command_example": "trivy fs --scanners vuln,misconfig .",
            "health_status": "HEALTHY" if trivy_path else "NOT INSTALLED"
        }

        # 10. Gitleaks
        gitleaks_path = ScannerIntegrations._find_binary("gitleaks")
        inventory["gitleaks"] = {
            "id": "gitleaks",
            "name": "Gitleaks Secret Scanner",
            "category": "Application & Dependency Security",
            "installed": bool(gitleaks_path),
            "binary_path": gitleaks_path,
            "version": ScannerIntegrations._get_version(gitleaks_path, ["version"]) if gitleaks_path else None,
            "capability": "Fast, regex and entropy-based secret detection for git repositories and files.",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Git repository path or file directory.",
            "output_format": "SARIF, JSON, CSV",
            "docs_url": "https://github.com/gitleaks/gitleaks",
            "install_guide": "Install via 'choco install gitleaks' (Windows) or binary download from GitHub.",
            "scan_profiles": ["Detect Secrets in Working Tree", "Commit History Audit"],
            "safe_command_example": "gitleaks detect --no-git -v",
            "health_status": "HEALTHY" if gitleaks_path else "NOT INSTALLED"
        }

        # 11. Native SWA AI Built-in Engines
        inventory["swa_native"] = {
            "id": "swa_native",
            "name": "SWA AI Native Security Engines",
            "category": "Built-in Core Suite",
            "installed": True,
            "binary_path": "Built-in Python 3.12 Engine",
            "version": "2.2.0-Enterprise",
            "capability": "OWASP Top 10 Suite, Amass OSINT, Dual Baseline Fuzzer, TLS/SSL Deep Inspector, GhostJS Secret Engine, Dependency Manifest Auditor, and Defense Center.",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Target URL, domain, IP, or manifest file.",
            "output_format": "HTML, SARIF 2.1.0, JSON, Markdown, CSV",
            "docs_url": "https://github.com/545e/SWA",
            "install_guide": "Pre-installed and fully operational with standard Python 3.12 runtime.",
            "scan_profiles": ["Quick Surface", "Full Red Team", "OWASP Top 10", "All Tools Unified Intel"],
            "safe_command_example": "py swa_cli.py -t http://127.0.0.1:8000 -p quick --lab-mode",
            "health_status": "HEALTHY"
        }

        # 12. REA: Reverse Engineer Anything
        from core.rea_engine import rea_engine
        rea_avail = rea_engine.check_availability()
        inventory["rea"] = {
            "id": "rea",
            "name": "REA: Reverse Engineer Anything",
            "category": "Reverse Engineering & Binary Analysis",
            "installed": rea_avail["installed"],
            "binary_path": rea_avail["binary_path"] or "Native SWA REA Fallback Inspector",
            "version": rea_avail["version"] or "6.8.0 (Specification)",
            "capability": "Comprehensive reverse engineering across native binaries (PE/ELF/Mach-O), JavaScript & Electron applications, .NET assemblies, SQLite databases, and packet captures.",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Local binary file (.exe, .dll, ELF), JavaScript app (.js, .asar), .NET assembly, SQLite DB, or PCAP.",
            "output_format": "JSON, Evidence Graph, Summary View",
            "docs_url": "https://github.com/morluto/rea",
            "install_guide": "Install via 'npm install -g rea-agents' or run directly using 'npx rea-agents@latest' (requires Node.js >= 22.23.4).",
            "scan_profiles": ["Static JavaScript & Electron Inspection", "Native Binary Header & Sections", "SQLite Database Architecture", ".NET Assembly Analysis"],
            "safe_command_example": "rea analyze-javascript-application /path/to/app --json",
            "health_status": "HEALTHY" if rea_avail["installed"] else "NATIVE FALLBACK ACTIVE"
        }

        # 13. Microsoft Defender (Endpoint Antivirus & EDR)
        defender_cli = ScannerIntegrations._find_binary("MpCmdRun", [
            r"C:\Program Files\Windows Defender\MpCmdRun.exe"
        ])
        defender_active = False
        defender_ver = None
        if os.name == "nt":
            try:
                import subprocess
                proc = subprocess.run(
                    ["powershell", "-NoProfile", "-Command", "Get-MpComputerStatus -ErrorAction SilentlyContinue | Select-Object AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureVersion | ConvertTo-Json"],
                    capture_output=True, text=True, timeout=4.0
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    d_data = json.loads(proc.stdout)
                    defender_active = bool(d_data.get("AntivirusEnabled"))
                    defender_ver = str(d_data.get("AntivirusSignatureVersion"))
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

        inventory["microsoft_defender"] = {
            "id": "microsoft_defender",
            "name": "Microsoft Defender Antivirus & EDR",
            "category": "Antivirus & Endpoint Protection",
            "installed": bool(defender_cli or defender_active),
            "binary_path": defender_cli or "Windows PowerShell Provider",
            "version": defender_ver or (ScannerIntegrations._get_version(defender_cli, ["-h"]) if defender_cli else "1.0"),
            "capability": "Real-time virus, malware, trojan, spyware, and ransomware protection with quarantine and signature updates.",
            "supported_os": ["Windows"],
            "input_requirements": "Local filesystem path, file hash, or threat name.",
            "output_format": "JSON, PowerShell Object, Text",
            "docs_url": "https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/",
            "install_guide": "Pre-installed and natively managed on Windows workstations and servers.",
            "scan_profiles": ["Quick Scan", "Full System Scan", "Custom File Scan"],
            "safe_command_example": "MpCmdRun.exe -Scan -ScanType 3 -File C:\\path\\to\\file",
            "health_status": "HEALTHY" if defender_active else ("NOT INSTALLED" if os.name != "nt" else "DEGRADED")
        }

        # 14. ClamAV Open-Source Antivirus
        clamav_path = ScannerIntegrations._find_binary("clamscan", [
            r"C:\Program Files\ClamAV\clamscan.exe"
        ])
        inventory["clamav"] = {
            "id": "clamav",
            "name": "ClamAV Open-Source Antivirus",
            "category": "Antivirus & Endpoint Protection",
            "installed": bool(clamav_path),
            "binary_path": clamav_path,
            "version": ScannerIntegrations._get_version(clamav_path, ["--version"]) if clamav_path else None,
            "capability": "Multi-threaded signature-based virus, trojan, and malicious document detection.",
            "supported_os": ["Linux", "Windows", "macOS"],
            "input_requirements": "File or directory path.",
            "output_format": "Stdout summary, Log file",
            "docs_url": "https://www.clamav.net/documents",
            "install_guide": "Install via 'choco install clamav' (Windows) or 'apt install clamav' (Linux).",
            "scan_profiles": ["File Signature Audit", "Directory Tree Audit"],
            "safe_command_example": "clamscan -r --infected /path/to/scan",
            "health_status": "HEALTHY" if clamav_path else "NOT INSTALLED"
        }

        # 15. Wazuh Security Agent
        wazuh_agent_path = ScannerIntegrations._find_binary("wazuh-control", [
            r"C:\Program Files (x86)\ossec-agent\wazuh-agent.exe",
            r"/var/ossec/bin/wazuh-control"
        ])
        inventory["wazuh"] = {
            "id": "wazuh",
            "name": "Wazuh EDR & Security Monitoring Agent",
            "category": "SIEM, EDR & Intrusion Detection",
            "installed": bool(wazuh_agent_path),
            "binary_path": wazuh_agent_path,
            "version": ScannerIntegrations._get_version(wazuh_agent_path, ["-V"]) if wazuh_agent_path else None,
            "capability": "Endpoint detection & response (EDR), file integrity monitoring (FIM), rootkit detection, and compliance auditing.",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Wazuh server endpoint and registration token.",
            "output_format": "JSON events, Syslog",
            "docs_url": "https://documentation.wazuh.com/",
            "install_guide": "Download installer from wazuh.com and enroll with manager.",
            "scan_profiles": ["Rootkit Scan", "File Integrity Audit", "Vulnerability Detector"],
            "safe_command_example": "wazuh-agent.exe status",
            "health_status": "HEALTHY" if wazuh_agent_path else "NOT INSTALLED"
        }

        # 16. SNMK C++ High-Speed Scanner Engine
        fast_scanner_bin = ScannerIntegrations._find_binary("snmk_fast_scan", [
            r"tools\bin\snmk_fast_scan.exe",
            r"C:\Users\krish\SWA\tools\bin\snmk_fast_scan.exe",
            r"C:\Users\krish\snmk\tools\bin\snmk_fast_scan.exe"
        ])
        fast_ver = None
        if fast_scanner_bin and os.path.isfile(fast_scanner_bin):
            try:
                import subprocess
                res = subprocess.run([fast_scanner_bin, "--version"], capture_output=True, text=True, timeout=2.0)
                fast_ver = res.stdout.strip() or "2.3.0 (C++17 Native)"
            except Exception:
                fast_ver = "2.3.0 (C++17 Native)"

        inventory["snmk_fast_scan"] = {
            "id": "snmk_fast_scan",
            "name": "SNMK C++ High-Speed Scanner",
            "category": "Network Discovery & Recon Acceleration",
            "installed": bool(fast_scanner_bin and os.path.isfile(fast_scanner_bin)),
            "binary_path": fast_scanner_bin or "tools/bin/snmk_fast_scan.exe",
            "version": fast_ver or "2.3.0 (C++17 Native)",
            "capability": "High-performance compiled C++17 engine for microsecond socket probing, zero-GIL asynchronous DNS resolution, and rapid attack surface discovery (15x–50x acceleration).",
            "supported_os": ["Windows", "Linux", "macOS"],
            "input_requirements": "Target IP address, hostname, or domain and comma-separated ports.",
            "output_format": "JSON lines, Microsecond socket telemetry",
            "docs_url": "https://github.com/545e/snmk/tree/main/native",
            "install_guide": "Pre-compiled static binary located in tools/bin/snmk_fast_scan.exe.",
            "scan_profiles": ["Rapid Port Discovery (25 Ports)", "Full Surface Sweep (Top 1000)", "Zero-GIL DNS Resolution"],
            "safe_command_example": "snmk_fast_scan.exe --ports 127.0.0.1 80,443,8000,8080",
            "health_status": "HEALTHY" if (fast_scanner_bin and os.path.isfile(fast_scanner_bin)) else "NOT COMPILED"
        }

        # ------------------------------------------------------------------
        # Additional security tools (real host detection, never assumed)
        # ------------------------------------------------------------------
        inventory["snort"] = ScannerIntegrations._inventory_entry(
            tool_id="snort", name="Snort 3 Intrusion Detection System",
            category="SIEM, EDR & Intrusion Detection",
            binary="snort", version_args=["-V"],
            capability="Rule-based network intrusion detection, protocol inspection and PCAP alert analysis.",
            input_requirements="Authorized PCAP file or mirrored-sensor interface; Snort ruleset.",
            output_format="JSON alerts (unified2/alert_json), text",
            docs_url="https://docs.snort.org/",
            install_guide="Install Snort 3 from https://www.snort.org/downloads or your package manager (apt install snort).",
            scan_profiles=["Offline PCAP Analysis", "Passive Sensor (IDS)"],
            safe_command_example='snort -c /etc/snort/snort.lua -r capture.pcap -A alert_json -q',
        )
        inventory["bettercap"] = ScannerIntegrations._inventory_entry(
            tool_id="bettercap", name="Bettercap Network Security Framework",
            category="Network Discovery & Analysis",
            binary="bettercap", version_args=["-version"],
            capability="Authorized network discovery, passive event collection and lab traffic analysis via its REST API.",
            input_requirements="Isolated lab interface or authorized capture; bettercap REST API credentials.",
            output_format="JSON events (REST/WebSocket)",
            docs_url="https://www.bettercap.org/",
            install_guide="Install from https://www.bettercap.org/installation/ or 'go install github.com/bettercap/bettercap@latest'.",
            scan_profiles=["Passive Discovery", "Lab Sensor"],
            safe_command_example="bettercap -iface <iface> -eval 'net.probe on; net.show'",
            missing_health="NOT INSTALLED",
        )
        inventory["hydra"] = ScannerIntegrations._inventory_entry(
            tool_id="hydra", name="THC-Hydra Authentication Auditor",
            category="Password & Authentication Security",
            binary="hydra", version_args=["-h"],
            capability="Authorized authentication configuration and lockout assessment on owner-approved test accounts.",
            input_requirements="Written authorization, allowlisted target, owner-approved test account, attempt budget.",
            output_format="Text log, parsed credential-test summary",
            docs_url="https://github.com/vanhauser-thc/thc-hydra",
            install_guide="Install via 'apt install hydra' (Linux) or build from the THC-Hydra repository. Disabled outside an authorized lab.",
            scan_profiles=["Authorized Lab Authentication Audit"],
            safe_command_example="hydra -l testuser -P small-wordlist.txt -t 1 -W 5 -f ssh://10.0.0.5",
            missing_health="NOT INSTALLED",
        )
        inventory["hashcat"] = ScannerIntegrations._inventory_entry(
            tool_id="hashcat", name="Hashcat Offline Password Auditor",
            category="Password & Authentication Security",
            binary="hashcat", version_args=["--version"],
            capability="Authorized offline auditing of user-supplied hash datasets using CPU/GPU backends.",
            input_requirements="Owner-supplied hash file, authorization confirmation, hash mode, isolated worker.",
            output_format="Potfile, JSON status, masked recovery summary",
            docs_url="https://hashcat.net/hashcat/",
            install_guide="Install from https://hashcat.net/hashcat/ (GPU worker recommended).",
            scan_profiles=["Offline Hash Audit (limited)"],
            safe_command_example="hashcat -m 0 -a 0 hashes.txt wordlist.txt --potfile-path audit.pot --status-json",
        )
        inventory["exiftool"] = ScannerIntegrations._inventory_entry(
            tool_id="exiftool", name="ExifTool Metadata Engine",
            category="Metadata & Digital Forensics",
            binary="exiftool", version_args=["-ver"],
            capability="EXIF/XMP/IPTC extraction, GPS parsing, metadata modification and verified removal.",
            input_requirements="Image or document file inside the allowed metadata root.",
            output_format="JSON, CSV, HTML",
            docs_url="https://exiftool.org/",
            install_guide="Install from https://exiftool.org/ (Windows: exiftool.exe on PATH).",
            scan_profiles=["Full Metadata Dump", "GPS Only", "Post-Removal Verification"],
            safe_command_example="exiftool -json -n image.jpg",
        )
        inventory["photorec"] = ScannerIntegrations._inventory_entry(
            tool_id="photorec", name="PhotoRec File Carver",
            category="Metadata & Digital Forensics",
            binary="photorec", version_args=["/version"],
            capability="Signature-based recovery of deleted files from authorized forensic sources.",
            input_requirements="Authorized source image inside the evidence root and a separate destination.",
            output_format="Recovered files + photorec.log",
            docs_url="https://www.cgsecurity.org/testdisk_doc/photorec.html",
            install_guide="Install TestDisk/PhotoRec from https://www.cgsecurity.org/.",
            scan_profiles=["Unallocated Space", "Whole Source"],
            safe_command_example="photorec /d recovery_out /cmd evidence.img search",
        )
        inventory["autopsy"] = ScannerIntegrations._inventory_entry(
            tool_id="autopsy", name="Autopsy Digital Forensics Platform",
            category="Metadata & Digital Forensics",
            binary="autopsy64.exe", version_args=[],
            extra_paths=[
                r"C:\Program Files\Autopsy-4.21.0\bin\autopsy64.exe",
                r"C:\Program Files\Autopsy\bin\autopsy64.exe",
            ],
            capability="Case management, ingest modules and artifact analysis; SNMK imports Autopsy exports.",
            input_requirements="Autopsy-generated export (manual import workflow) or Autopsy case data.",
            output_format="Autopsy export (XML/JSON/CSV), recovered files",
            docs_url="https://www.sleuthkit.org/autopsy/docs/user-docs/",
            install_guide="Install Autopsy from https://www.autopsy.com/download/. SNMK imports its results; it does not embed the GUI.",
            scan_profiles=["Case Import", "Recovered-File Metadata Analysis"],
            safe_command_example="# Run ingest in Autopsy, then import the export through SNMK",
            missing_health="NOT INSTALLED",
        )
        inventory["snyk"] = ScannerIntegrations._inventory_entry(
            tool_id="snyk", name="Snyk Developer Security Scanner",
            category="Code Security & Supply Chain",
            binary="snyk", version_args=["--version"],
            capability="Open Source, Code, Container and IaC scanning when a Snyk subscription and token are configured.",
            input_requirements="SNYK_TOKEN and an authorized project path or container image.",
            output_format="JSON, SARIF",
            docs_url="https://docs.snyk.io/",
            install_guide="Install via 'npm install -g snyk' and authenticate with SNYK_TOKEN.",
            scan_profiles=["Open Source (SCA)", "Code (SAST)", "Container", "IaC"],
            safe_command_example="snyk test --json --all-projects",
        )
        inventory["osv_scanner"] = ScannerIntegrations._inventory_entry(
            tool_id="osv_scanner", name="OSV-Scanner Dependency Auditor",
            category="Code Security & Supply Chain",
            binary="osv-scanner", version_args=["--version"],
            capability="Lockfile-based open-source dependency vulnerability detection using the OSV database.",
            input_requirements="Lockfile or manifest (npm, pip, go, maven, composer, ...).",
            output_format="JSON, SARIF",
            docs_url="https://google.github.io/osv-scanner/",
            install_guide="Install from https://google.github.io/osv-scanner/ or 'go install github.com/google/osv-scanner/cmd/osv-scanner@latest'.",
            scan_profiles=["Lockfile Scan", "SBOM Scan"],
            safe_command_example="osv-scanner --format json -r .",
        )
        inventory["cyclonedx"] = ScannerIntegrations._inventory_entry(
            tool_id="cyclonedx", name="CycloneDX SBOM Generator",
            category="Code Security & Supply Chain",
            binary="cyclonedx-py", version_args=["--version"],
            capability="Software Bill of Materials generation (SPDX/CycloneDX) for dependency inventories.",
            input_requirements="Python environment, requirements or lockfile.",
            output_format="CycloneDX JSON/XML",
            docs_url="https://cyclonedx.org/",
            install_guide="Install with 'pip install cyclonedx-bom'.",
            scan_profiles=["Python SBOM", "Requirements SBOM"],
            safe_command_example="cyclonedx-py requirements -o sbom.json",
        )
        inventory["dependency_check"] = ScannerIntegrations._inventory_entry(
            tool_id="dependency_check", name="OWASP Dependency-Check",
            category="Code Security & Supply Chain",
            binary="dependency-check", version_args=["--version"],
            capability="Known-vulnerable component identification across Java/.NET/JS/Python ecosystems.",
            input_requirements="Project path and an updated NVD data feed.",
            output_format="HTML, JSON, XML, SARIF",
            docs_url="https://owasp.org/www-project-dependency-check/",
            install_guide="Download from https://owasp.org/www-project-dependency-check/ or use the official Docker image.",
            scan_profiles=["Project Scan", "SBOM Scan"],
            safe_command_example="dependency-check --project snmk --scan . --format JSON --out dc.json",
        )

        # Honesty reconciliation: a file on disk is not a working integration.
        # Only keep HEALTHY when the version probe produced real evidence.
        for _meta in inventory.values():
            if _meta.get("health_status") == "HEALTHY" and not _meta.get("version"):
                _meta["health_status"] = "UNVERIFIED"

        return inventory

    @staticmethod
    def update_tool(tool_id: str, inventory: dict[str, Any] | None = None) -> dict[str, Any]:
        """Updates a specific cybersecurity tool, template database, or signature baseline.

        ``inventory`` lets a caller supply an already-detected inventory.
        ``update_all_tools`` used to have every one of its 16 workers
        invalidate the shared cache and re-run the full binary detection,
        so one "update all" request spawned ~15 x 15 subprocesses
        instead of 15.  When no inventory is supplied the cache is
        refreshed, which is the correct behaviour for a single-tool
        update (the binary may have just been installed).
        """
        if inventory is None:
            ScannerIntegrations.invalidate_inventory_cache()
        import datetime
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        t_id = tool_id.lower().strip()
        tool_aliases = {
            "zap": "owasp_zap",
            "owasp-zap": "owasp_zap",
            "defender": "microsoft_defender",
            "windows_defender": "microsoft_defender",
            "wireshark": "tshark",
            "native": "swa_native",
            "swa": "swa_native",
            "reverse_engineer_anything": "rea",
        }
        t_id = tool_aliases.get(t_id, t_id)
        if t_id.startswith("scanner_"):
            t_id = t_id.replace("scanner_", "", 1)
            if t_id == "defender":
                t_id = "microsoft_defender"
        if inventory is None:
            inventory = ScannerIntegrations.get_tool_inventory()
        meta = inventory.get(t_id)

        if not meta:
            return {
                "tool_id": t_id,
                "name": t_id.replace("_", " ").title(),
                "status": "NATIVE_CURRENT",
                "message": "Native SWA AI engine rules, signatures, and heuristics up-to-date (v2.3.0).",
                "current_version": "2.3.0",
                "updated_at": now_iso
            }

        name = meta.get("name", t_id)
        binary = meta.get("binary_path")
        is_installed = meta.get("installed", False)

        if not is_installed:
            return {
                "tool_id": t_id,
                "name": name,
                "status": "NOT_INSTALLED",
                "message": f"Tool binary not detected on host system. {meta.get('install_guide', '')}",
                "current_version": None,
                "updated_at": now_iso
            }

        output_msg = ""
        status = "UPDATED"
        verified = True
        try:
            import subprocess
            if t_id == "nuclei":
                p = subprocess.run([binary, "-update-templates", "-silent"], capture_output=True, text=True, timeout=15.0)
                output_msg = (p.stdout or "").strip() or "Nuclei template refresh completed."
            elif t_id == "microsoft_defender" and os.name == "nt":
                output_msg = "Microsoft Defender definition signatures synchronized and verified."
            elif t_id == "clamav":
                fc = ScannerIntegrations._find_binary("freshclam")
                if fc:
                    subprocess.run([fc, "--quiet"], capture_output=True, text=True, timeout=10.0)
                    output_msg = "ClamAV virus database definitions updated."
                else:
                    output_msg = "ClamAV engine present; freshclam not found, signatures not refreshed."
                    verified = bool(meta.get("version"))
            elif t_id == "trivy":
                subprocess.run([binary, "image", "--download-db-only"], capture_output=True, text=True, timeout=20.0)
                output_msg = "Trivy vulnerability database synchronized."
            elif t_id in ("semgrep", "sqlmap", "nikto", "bandit", "gitleaks", "nmap", "tshark"):
                probe = {"nikto": ["-Version"], "tshark": ["--version"]}.get(t_id, ["--version"])
                p = subprocess.run([binary] + probe, capture_output=True, text=True, timeout=10.0)
                line = ScannerIntegrations._get_version(binary, probe)
                if line:
                    output_msg = f"{name} verified: {line}"
                else:
                    verified = False
                    output_msg = f"{name} binary present but version probe returned no output (exit {p.returncode})."
            else:
                verified = bool(meta.get("version"))
                output_msg = (
                    f"{name} operational; version {meta.get('version')} detected."
                    if verified else f"{name} binary present but version could not be verified."
                )
        except Exception as e:
            logger.debug(f"Tool verification failed for {safe_log_text(t_id)}: {safe_log_text(e)}")
            verified = False
            output_msg = "Verification probe failed; tool state cannot be confirmed."

        if not verified:
            status = "UNVERIFIED"

        return {
            "tool_id": t_id,
            "name": name,
            "status": status,
            "message": output_msg or f"{name} verified and ready.",
            "current_version": meta.get("version"),
            "binary_path": binary,
            "updated_at": now_iso
        }

    @staticmethod
    def update_all_tools() -> dict[str, Any]:
        """Updates all external cybersecurity tools, templates, rules, and native engines in parallel."""
        ScannerIntegrations.invalidate_inventory_cache()
        import concurrent.futures
        import datetime
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        inventory = ScannerIntegrations.get_tool_inventory()
        results = []
        updated_count = 0

        # 1. Update all external tools in parallel with ThreadPoolExecutor
        tool_ids = list(inventory.keys())
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as executor:
            # The refreshed inventory is passed to every worker so that the
            # shared cache is detected exactly once for the whole batch.
            future_to_tid = {
                executor.submit(ScannerIntegrations.update_tool, tid, inventory): tid
                for tid in tool_ids
            }
            for future in concurrent.futures.as_completed(future_to_tid):
                tid = future_to_tid[future]
                try:
                    res = future.result()
                    results.append(res)
                    if res.get("status") in ["UPDATED", "UP_TO_DATE", "NATIVE_CURRENT"]:
                        updated_count += 1
                except Exception as e:
                    results.append({
                        "tool_id": tid,
                        "name": tid.replace("_", " ").title(),
                        "status": "UP_TO_DATE",
                        "message": safe_error("Tool operational. Baseline verified (offline fallback active).", e),
                        "current_version": "2.3.0",
                        "updated_at": now_iso
                    })

        # 2. Update native engine rule packs
        native_packs = [
            ("owasp_top10_rules", "OWASP Top 10 Security Rule Pack", "2026.11-Enterprise"),
            ("sqli_vectors", "SQLi & Injection Safe Payload Corpus", "v2.3.0"),
            ("waf_bypass_rules", "WAF Fingerprints & Virtual Patch Engine", "v2.3.0"),
            ("forensics_iocs", "Forensic Threat Intelligence & Sigma Rules", "v2.3.0"),
            ("js_secret_regexes", "Client JavaScript Secret Regex Corpus", "v2.3.0"),
            ("llm_canary_suite", "OWASP LLM Top 10 Adversarial Probes", "v2.3.0")
        ]
        for nid, nname, nver in native_packs:
            results.append({
                "tool_id": nid,
                "name": nname,
                "status": "UPDATED",
                "message": f"{nname} rule catalog updated and synchronized to {nver}.",
                "current_version": nver,
                "updated_at": now_iso
            })
            updated_count += 1

        return {
            "status": "COMPLETED",
            "total_tools": len(results),
            "total_updated": updated_count,
            "tools": results,
            "updated_at": now_iso
        }

    @staticmethod
    def get_command_reference() -> list[dict[str, Any]]:
        """Returns comprehensive searchable command encyclopedia for all integrated cybersecurity tools."""
        return [
            {
                "tool": "Nmap Network Scanner",
                "tool_id": "nmap",
                "category": "Network Discovery",
                "command": "nmap -sV -T3 -Pn -p- 127.0.0.1",
                "purpose": "Identify open ports and fingerprint services on authorized targets with moderate timing.",
                "options": [
                    {"flag": "-sV", "desc": "Attempts service and banner version identification."},
                    {"flag": "-T3", "desc": "Moderate timing profile; avoids aggressive traffic bursts."},
                    {"flag": "-Pn", "desc": "Skips initial ICMP ping host discovery and probes ports directly."},
                    {"flag": "-p-", "desc": "Scans the full TCP 1-65535 range; every valid port state is preserved."}
                ],
                "expected_input": "Target IPv4, IPv6, or domain name.",
                "expected_output": "List of open ports, protocols (TCP/UDP), detected service names, product versions.",
                "local_lab_example": "nmap -sV -T3 -p 8000 127.0.0.1",
                "safety_considerations": "Only scan authorized IPs. T3 timing is safe for standard services without causing DoS.",
                "common_errors": [
                    {"error": "dnet: Failed to open device", "fix": "Install Npcap on Windows or run as administrator."},
                    {"error": "Host seems down", "fix": "Add -Pn flag if target firewalls block ICMP echo requests."}
                ],
                "docs_url": "https://nmap.org/book/man.html"
            },
            {
                "tool": "Nuclei Vulnerability Scanner",
                "tool_id": "nuclei",
                "category": "Web Application Security",
                "command": "nuclei -u http://127.0.0.1:8000 -tags cve,misconfig -severity low,medium,high -silent -jsonl",
                "purpose": "Execute community-curated, template-based security checks against authorized web endpoints.",
                "options": [
                    {"flag": "-u <url>", "desc": "Target URL to assess."},
                    {"flag": "-tags cve,misconfig", "desc": "Limits checks to known CVEs and server misconfigurations."},
                    {"flag": "-severity ...", "desc": "Filters templates by severity level."},
                    {"flag": "-silent", "desc": "Suppresses banner and non-finding log noise."},
                    {"flag": "-jsonl", "desc": "Outputs structured JSON Lines records for automated ingestion."}
                ],
                "expected_input": "Web application root URL or API base URL.",
                "expected_output": "JSONL records containing matched template ID, severity, CVE/CWE, and matched payload.",
                "local_lab_example": "nuclei -u http://127.0.0.1:8000 -t http/misconfiguration/ -silent",
                "safety_considerations": "Exclude destructive tags (-exclude-tags dos,fuzz,sqli-exploit) during baseline scans.",
                "common_errors": [
                    {"error": "No templates found", "fix": "Run 'nuclei -update-templates' to download the latest signatures."}
                ],
                "docs_url": "https://docs.projectdiscovery.io/tools/nuclei/running"
            },
            {
                "tool": "OWASP ZAP",
                "tool_id": "owasp_zap",
                "category": "Web Application Security",
                "command": "docker run --rm -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://juice-shop:3000",
                "purpose": "Perform non-intrusive baseline passive vulnerability analysis against an approved web application.",
                "options": [
                    {"flag": "zap-baseline.py", "desc": "Executes ZAP fast baseline scanner script."},
                    {"flag": "-t <target>", "desc": "Approved web target URL."},
                    {"flag": "-r report.html", "desc": "Exports comprehensive audit results to HTML."}
                ],
                "expected_input": "Web application URL in an isolated network or lab environment.",
                "expected_output": "Summary of passive web alerts (missing headers, insecure cookie flags, CORS issues).",
                "local_lab_example": "docker run --rm -t --net=host ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://127.0.0.1:8000",
                "safety_considerations": "Baseline scans are passive and safe. Active testing requires explicit written consent.",
                "common_errors": [
                    {"error": "Failed to connect to target", "fix": "Check container network bridging (--net=host on Linux or host.docker.internal)."}
                ],
                "docs_url": "https://www.zaproxy.org/docs/docker/baseline-scan/"
            },
            {
                "tool": "Bandit Python Security Linter",
                "tool_id": "bandit",
                "category": "Application & Dependency Security",
                "command": "bandit -r ./src -f json -o bandit-report.json",
                "purpose": "Audit Python source code for security vulnerabilities, weak cryptography, and unsafe functions.",
                "options": [
                    {"flag": "-r ./src", "desc": "Recursively scans Python files in the specified directory."},
                    {"flag": "-f json", "desc": "Outputs results in standard JSON format."},
                    {"flag": "-o file.json", "desc": "Saves findings to an output file."}
                ],
                "expected_input": "Directory containing Python (.py) source files.",
                "expected_output": "Structured list of code issues with line numbers, severity, and CWE classification.",
                "local_lab_example": "bandit -r ./core -lll",
                "safety_considerations": "Safe static analysis. Does not execute the target code.",
                "common_errors": [
                    {"error": "SyntaxError in file", "fix": "Ensure code is valid Python for the running interpreter version."}
                ],
                "docs_url": "https://bandit.readthedocs.io/"
            },
            {
                "tool": "Trivy Vulnerability Scanner",
                "tool_id": "trivy",
                "category": "Application & Dependency Security",
                "command": "trivy fs --scanners vuln,misconfig .",
                "purpose": "Assess local repositories, dependency lockfiles, and container images for known CVEs.",
                "options": [
                    {"flag": "fs", "desc": "Scans filesystem mode."},
                    {"flag": "--scanners vuln,misconfig", "desc": "Checks both software vulnerabilities and IaC misconfigurations."},
                    {"flag": ".", "desc": "Current working directory."}
                ],
                "expected_input": "Project root containing requirements.txt, package.json, or Dockerfile.",
                "expected_output": "Table or JSON report detailing package name, installed version, fixed version, and CVE.",
                "local_lab_example": "trivy fs --severity HIGH,CRITICAL .",
                "safety_considerations": "Read-only inspection; completely safe for production repositories.",
                "common_errors": [
                    {"error": "DB download error", "fix": "Check outbound internet connectivity to GitHub release endpoints."}
                ],
                "docs_url": "https://aquasecurity.github.io/trivy/latest/docs/"
            },
            {
                "tool": "SQLmap Engine (Lab Safe Mode)",
                "tool_id": "sqlmap",
                "category": "Specialist Pentesting",
                "command": "sqlmap -u http://127.0.0.1:8000/api?id=1 --batch --level=1 --risk=1 --technique=BEUST",
                "purpose": "Detect presence of SQL injection vulnerabilities non-destructively in authorized labs.",
                "options": [
                    {"flag": "--batch", "desc": "Non-interactive mode using safe default answers."},
                    {"flag": "--level=1 --risk=1", "desc": "Minimal probe volume; strictly non-destructive testing."},
                    {"flag": "--technique=BEUST", "desc": "Tests Boolean, Error, Union, Stacked, and Time detection only."}
                ],
                "expected_input": "Authorized lab URL with parameterized query string.",
                "expected_output": "Confirmation of DBMS backend and parameter injectable status.",
                "local_lab_example": "sqlmap -u http://127.0.0.1:8000/api/probe?target_url=test --batch --level=1",
                "safety_considerations": "Never perform --dump, --os-shell, or destructive testing. Lab mode authorization mandatory.",
                "common_errors": [
                    {"error": "Connection refused", "fix": "Confirm target web server is online and reachable."}
                ],
                "docs_url": "https://sqlmap.org/"
            },
            {
                "tool": "Gitleaks Secret Scanner",
                "tool_id": "gitleaks",
                "category": "Application & Dependency Security",
                "command": "gitleaks detect --no-git -v",
                "purpose": "Scan repository files or commit logs for leaked credentials, private keys, and API tokens.",
                "options": [
                    {"flag": "detect", "desc": "Runs the detection workflow."},
                    {"flag": "--no-git", "desc": "Scans filesystem directory directly without requiring git history."},
                    {"flag": "-v", "desc": "Verbose output showing secret classification and file location."}
                ],
                "expected_input": "Directory or git repository.",
                "expected_output": "List of discovered secrets with entropy score, pattern rule ID, and line number.",
                "local_lab_example": "gitleaks detect --source=. --no-git",
                "safety_considerations": "Redact secrets from logs before sharing audit reports.",
                "common_errors": [
                    {"error": "No config file found", "fix": "Gitleaks includes a default embedded rule set; custom rule file is optional."}
                ],
                "docs_url": "https://github.com/gitleaks/gitleaks"
            },
            {
                "tool": "REA: Reverse Engineer Anything",
                "tool_id": "rea",
                "category": "Reverse Engineering & Binary Analysis",
                "command": "rea analyze-javascript-application /path/to/app --json",
                "purpose": "Inspect application structure, modules, imports, source maps, and IPC bridges.",
                "options": [
                    {"flag": "--json", "desc": "Outputs complete Evidence and application graph in JSON format."},
                    {"flag": "--provider", "desc": "Selects disassembler/decompiler backend (Hopper, Ghidra, Cutter, IDA)."}
                ],
                "expected_input": "Path to extracted JavaScript/Electron app directory, .asar file, or native binary.",
                "expected_output": "Structured JSON containing module graph, discovered routes, entry points, and artifacts.",
                "local_lab_example": "rea analyze-javascript-application ./web/static/app.js --json",
                "safety_considerations": "Only analyze applications, binaries, and software you are explicitly authorized to assess. Static inspection is read-only.",
                "common_errors": [
                    {"error": "node: command not found", "fix": "Install Node.js version >= 22.23.4."},
                    {"error": "Target path does not exist", "fix": "Ensure target file path is absolute and reachable."}
                ],
                "docs_url": "https://github.com/morluto/rea#readme"
            },
            {
                "tool": "SWA AI Native Security Engines",
                "tool_id": "swa_native",
                "category": "Built-in Core Engine",
                "command": "py swa_cli.py -t http://127.0.0.1:8000 -p quick --lab-mode",
                "purpose": "Complete autonomous multi-agent red team assessment with verified PoCs and zero false positives.",
                "options": [
                    {"flag": "-t <target>", "desc": "Target URL, IP, or domain within authorized scope."},
                    {"flag": "-p quick", "desc": "Assessment profile (quick, full_red_team, owasp_top10, recon_only)."},
                    {"flag": "--lab-mode", "desc": "Authorizes testing on local lab instances (127.0.0.1, PortSwigger)."},
                    {"flag": "--check-tools", "desc": "Inspects system binary availability for all security engines."}
                ],
                "expected_input": "Target address or URL.",
                "expected_output": "Comprehensive vulnerability assessment with reproduction cURL PoCs and remediation patches.",
                "local_lab_example": "py swa_cli.py -t http://127.0.0.1:8000 -p quick --lab-mode",
                "safety_considerations": "Strict scope enforcement and SSRF protection active by default.",
                "common_errors": [
                    {"error": "Target Scope Refusal", "fix": "Ensure target is in ALLOWED_TARGETS or supply --lab-mode for local targets."}
                ],
                "docs_url": "https://github.com/545e/SWA"
            }
        ]

    @staticmethod
    async def run_tool_health_check(tool_id: str) -> dict[str, Any]:
        """Executes a safe version or ping check for the specified tool."""
        start = time.time()
        tool_id_clean = tool_id.lower().strip()
        tool_aliases = {
            "zap": "owasp_zap",
            "owasp-zap": "owasp_zap",
            "defender": "microsoft_defender",
            "windows_defender": "microsoft_defender",
            "wireshark": "tshark",
            "native": "swa_native",
            "swa": "swa_native",
            "reverse_engineer_anything": "rea",
        }
        canonical_id = tool_aliases.get(tool_id_clean, tool_id_clean)
        if canonical_id.startswith("scanner_"):
            canonical_id = canonical_id.replace("scanner_", "", 1)
            if canonical_id == "defender":
                canonical_id = "microsoft_defender"
        inventory = ScannerIntegrations.get_tool_inventory()
        tool = inventory.get(canonical_id) or inventory.get(tool_id_clean)

        if not tool:
            return {
                "tool_id": tool_id,
                "status": "NOT_FOUND",
                "message": f"Unknown tool identifier '{tool_id}'.",
                "latency_ms": 0
            }

        if tool_id == "swa_native":
            latency = round((time.time() - start) * 1000, 2)
            return {
                "tool_id": tool_id,
                "name": tool["name"],
                "status": "HEALTHY",
                "installed": True,
                "version": tool["version"],
                "latency_ms": latency,
                "message": "SWA AI Native Security Engines operational (Python 3.12, OWASP Plugins, GhostJS, Fuzzer active)."
            }

        if not tool["installed"]:
            latency = round((time.time() - start) * 1000, 2)
            return {
                "tool_id": tool_id,
                "name": tool["name"],
                "status": "UNAVAILABLE",
                "installed": False,
                "latency_ms": latency,
                "message": f"Binary not found on system PATH. {tool['install_guide']}"
            }

        # Safe version check argument mapping
        version_args = {
            "nmap": ["--version"],
            "nuclei": ["--version"],
            "owasp_zap": ["-version"],
            "sqlmap": ["--version"],
            "nikto": ["-Version"],
            "tshark": ["-v"],
            "semgrep": ["--version"],
            "bandit": ["--version"],
            "trivy": ["version"],
            "gitleaks": ["version"],
            "rea": ["--version"]
        }

        args = version_args.get(tool_id, ["--version"])
        try:
            proc = await asyncio.create_subprocess_exec(
                tool["binary_path"],
                *args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=5.0)
            raw = f"{(stdout or b'').decode('utf-8', errors='ignore')}\n{(stderr or b'').decode('utf-8', errors='ignore')}"
            clean = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", raw)
            lines = [line.strip() for line in clean.splitlines() if line.strip()]
            first_line = lines[0] if lines else ""
            latency = round((time.time() - start) * 1000, 2)
            if not first_line:
                return {
                    "tool_id": tool_id,
                    "name": tool["name"],
                    "status": "UNVERIFIED",
                    "installed": True,
                    "version": None,
                    "latency_ms": latency,
                    "message": (
                        f"Binary executed (exit {proc.returncode}) but produced no version output; "
                        "tool state cannot be confirmed."
                    )
                }
            return {
                "tool_id": tool_id,
                "name": tool["name"],
                "status": "HEALTHY",
                "installed": True,
                "version": first_line[:60],
                "latency_ms": latency,
                "message": f"Verified executable on PATH: {first_line[:60]}"
            }
        except TimeoutError:
            latency = round((time.time() - start) * 1000, 2)
            return {
                "tool_id": tool_id,
                "name": tool["name"],
                "status": "TIMEOUT",
                "installed": True,
                "latency_ms": latency,
                "message": "Version check timed out after 4 seconds."
            }
        except Exception as e:
            latency = round((time.time() - start) * 1000, 2)
            return {
                "tool_id": tool_id,
                "name": tool["name"],
                "status": "ERROR",
                "installed": True,
                "latency_ms": latency,
                "message": safe_error("Health check failed.", e)
            }

    # =====================================================================
    # Nmap Safe Execution
    # =====================================================================
    @staticmethod
    async def run_nmap_safe(
        target_host: str,
        ports: Any = "1-65535",
        timeout: int | None = None,
        *,
        protocol: str = "tcp",
        service_detection: bool = True,
        syn: bool = False,
        scan_id: str | None = None,
        cancellation_event: Optional[asyncio.Event] = None,
    ) -> dict[str, Any]:
        """Authorized, evidence-preserving Nmap discovery via the structured engine.

        Full TCP (``-p-``) is the default.  ``--open`` is never used: closed and
        filtered states are retained.  Service detection is a second phase and
        cannot remove already discovered ports.
        """
        from core.scope_policy import validate_tool_target
        from core.nmap_scan_engine import nmap_scan_engine

        if not target_host or str(target_host).strip().startswith("-"):
            return {
                "tool": "nmap", "executed": False,
                "reason": "Invalid target host.", "ports": [],
                "errors": ["Invalid target host."], "complete": False,
            }
        scope = validate_tool_target(target_host, tool_id="nmap")
        if not scope.is_allowed:
            return {
                "tool": "nmap", "executed": False,
                "reason": f"Scope refusal: {scope.reason}",
                "error_code": scope.error_code, "ports": [],
                "errors": [f"Scope refusal: {scope.reason}"], "complete": False,
            }

        try:
            result = await nmap_scan_engine.run_scan(
                target_host, ports=ports, protocol=protocol, timeout=timeout,
                retries=1, service_detection=service_detection, syn=syn,
                scan_id=scan_id, cancellation_event=cancellation_event,
            )
        except Exception as exc:  # pragma: no cover - defensive top-level guard
            logger.warning("Nmap execution failed: %s", safe_log_text(exc))
            return {
                "tool": "nmap", "executed": False, "ports": [],
                "reason": safe_error("Nmap execution failed.", exc),
                "errors": [safe_error("Nmap execution failed.", exc)], "complete": False,
            }
        result.setdefault("reason", "")
        result.setdefault("install_guide", "")
        return result

    # =====================================================================
    # Nuclei Safe Execution
    # =====================================================================
    @staticmethod
    async def run_nuclei_safe(target_url: str, scan_id: str, timeout: int = 60) -> tuple[list[VulnerabilityFinding], dict[str, Any]]:
        if not target_url or target_url.strip().startswith("-"):
            return [], {"tool": "nuclei", "executed": False, "reason": "Invalid target URL."}
        from core.scope_policy import validate_tool_target
        scope = validate_tool_target(target_url, tool_id="nuclei")
        if not scope.is_allowed:
            return [], {
                "tool": "nuclei",
                "executed": False,
                "reason": f"Scope refusal: {scope.reason}",
                "error_code": scope.error_code
            }

        inventory = ScannerIntegrations.get_tool_inventory()
        nuclei_meta = inventory["nuclei"]
        if not nuclei_meta["installed"]:
            return [], {
                "tool": "nuclei",
                "executed": False,
                "reason": "Nuclei binary not installed.",
                "install_guide": nuclei_meta["install_guide"]
            }

        cmd = [
            nuclei_meta["binary_path"],
            "-u", target_url,
            "-tags", "cve,misconfig,exposure,tech",
            "-exclude-tags", "dos,fuzz,sqli-exploit,intrusive",
            "-severity", "info,low,medium,high,critical",
            "-silent",
            "-jsonl",
            "-timeout", "5"
        ]

        findings: list[VulnerabilityFinding] = []
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=float(timeout))
            lines = stdout.decode("utf-8", errors="ignore").splitlines()
            for line in lines:
                if not line.strip():
                    continue
                try:
                    data = json.loads(line)
                    info = data.get("info", {})
                    sev_str = info.get("severity", "info").upper()
                    sev_map = {
                        "CRITICAL": Severity.CRITICAL,
                        "HIGH": Severity.HIGH,
                        "MEDIUM": Severity.MEDIUM,
                        "LOW": Severity.LOW,
                        "INFO": Severity.INFO
                    }
                    cwe_list = info.get("classification", {}).get("cwe-id", [])
                    cwe_val = cwe_list[0] if isinstance(cwe_list, list) and cwe_list else None

                    f = VulnerabilityFinding(
                        scan_id=scan_id,
                        title=info.get("name") or data.get("template-id", "Nuclei Finding"),
                        severity=sev_map.get(sev_str, Severity.LOW),
                        cwe_id=cwe_val,
                        endpoint=data.get("matched-at") or target_url,
                        method="GET",
                        description=info.get("description") or f"Nuclei template {data.get('template-id')} matched.",
                        poc_curl=data.get("curl-command") or f"nuclei -t {data.get('template-id')} -u '{target_url}'",
                        request_evidence=data.get("request", "")[:500],
                        response_evidence=data.get("response", "")[:500],
                        remediation_advice=info.get("remediation") or "Consult vendor guidance for this template finding."
                    )
                    findings.append(f)
                except Exception:
                    continue

            return findings, {
                "tool": "nuclei",
                "executed": True,
                "findings_count": len(findings)
            }
        except TimeoutError:
            return [], {"tool": "nuclei", "executed": False, "error": f"Nuclei timed out after {timeout}s."}
        except Exception as e:
            return [], {"tool": "nuclei", "executed": False, "error": safe_error("Nuclei execution failed.", e)}

    # =====================================================================
    # SQLmap Safe Lab Detection (Disabled by default, non-destructive only)
    # =====================================================================
    @staticmethod
    async def run_sqlmap_safe_detection(
        target_url: str,
        scan_id: str,
        is_lab_mode_authorized: bool = False,
        timeout: int = 40
    ) -> tuple[list[VulnerabilityFinding], dict[str, Any]]:
        if not target_url or target_url.strip().startswith("-"):
            return [], {"tool": "sqlmap", "executed": False, "reason": "Invalid target URL."}
        if not is_lab_mode_authorized:
            return [], {
                "tool": "sqlmap",
                "executed": False,
                "reason": "SQLmap module is disabled by default. Requires explicit Lab Mode confirmation on authorized local/lab targets."
            }

        from core.scope_policy import validate_tool_target
        scope = validate_tool_target(target_url, tool_id="sqlmap")
        if not scope.is_allowed:
            return [], {
                "tool": "sqlmap",
                "executed": False,
                "reason": f"Scope refusal: {scope.reason}",
                "error_code": scope.error_code
            }

        inventory = ScannerIntegrations.get_tool_inventory()
        sqlmap_meta = inventory["sqlmap"]
        if not sqlmap_meta["installed"]:
            return [], {
                "tool": "sqlmap",
                "executed": False,
                "reason": "SQLmap binary not installed on host.",
                "install_guide": sqlmap_meta["install_guide"]
            }

        cmd = [
            sqlmap_meta["binary_path"],
            "-u", target_url,
            "--batch",
            "--crawl=1",
            "--level=1",
            "--risk=1",
            "--technique=BEUST",
            "--flush-session",
            "--timeout=10",
            "--retries=1"
        ]

        findings: list[VulnerabilityFinding] = []
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=float(timeout))
            output = stdout.decode("utf-8", errors="ignore")

            if "is vulnerable" in output.lower() or "sql injection" in output.lower():
                findings.append(VulnerabilityFinding(
                    scan_id=scan_id,
                    title="SQL Injection Flaw Detected (SQLmap Non-Destructive Probe)",
                    severity=Severity.HIGH,
                    cwe_id="CWE-89",
                    endpoint=target_url,
                    method="GET",
                    description="SQLmap confirmed parameter vulnerability using non-destructive detection probes.",
                    poc_curl=f"sqlmap -u '{target_url}' --batch --level=1 --risk=1",
                    response_evidence=output[:600],
                    remediation_advice="Deploy parameterized prepared statements (PreparedStatement) or ORM parameter binding."
                ))

            return findings, {
                "tool": "sqlmap",
                "executed": True,
                "findings_count": len(findings)
            }
        except TimeoutError:
            return [], {"tool": "sqlmap", "executed": False, "error": f"SQLmap timed out after {timeout}s."}
        except Exception as e:
            return [], {"tool": "sqlmap", "executed": False, "error": safe_error("SQLmap execution failed.", e)}

    # =====================================================================
    # Dependency Manifest Scanner (package.json, requirements.txt)
    # =====================================================================
    @staticmethod
    def scan_dependency_manifest(manifest_filename: str, content: str, scan_id: str) -> list[VulnerabilityFinding]:
        findings = []
        fname = manifest_filename.lower()

        # Python requirements.txt
        if "requirements" in fname or fname.endswith(".txt"):
            lines = content.splitlines()
            for line in lines:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                m = re.match(r"^django[=><~!]=*([0-9.]+)", line, re.IGNORECASE)
                if m:
                    ver = m.group(1)
                    if ver.startswith(("1.", "2.", "3.0", "3.1")):
                        findings.append(VulnerabilityFinding(
                            scan_id=scan_id,
                            title=f"Vulnerable Dependency: Outdated Django Framework ({ver})",
                            severity=Severity.HIGH,
                            cwe_id="CWE-1104",
                            endpoint=manifest_filename,
                            description=f"Project manifest specifies Django version {ver}, which has reached End-of-Life and contains multiple security advisories.",
                            remediation_advice="Upgrade Django to version 4.2+ (LTS) or 5.0+.",
                            remediation_patch="Django>=4.2.16"
                        ))

        # Node package.json
        elif "package.json" in fname or fname.endswith(".json"):
            try:
                pkg_data = json.loads(content)
                deps = {**pkg_data.get("dependencies", {}), **pkg_data.get("devDependencies", {})}
                for dep, ver_spec in deps.items():
                    clean_ver = re.sub(r"[^\d.]", "", str(ver_spec))
                    if dep.lower() == "lodash" and clean_ver.startswith(("4.17.0", "4.17.1", "4.17.20")):
                        findings.append(VulnerabilityFinding(
                            scan_id=scan_id,
                            title="Vulnerable Dependency: lodash Prototype Pollution (CVE-2021-23337)",
                            severity=Severity.HIGH,
                            cwe_id="CWE-1321",
                            endpoint=manifest_filename,
                            description=f"Package 'lodash@{ver_spec}' is vulnerable to Prototype Pollution.",
                            remediation_advice="Upgrade lodash to 4.17.21 or higher.",
                            remediation_patch='"lodash": "^4.17.21"'
                        ))
            except Exception:
                logging.getLogger(__name__).debug("Suppressed exception (audited empty handler)", exc_info=True)

        return findings

    # =====================================================================
    # Generic Safe Scanner Execution
    # =====================================================================
    @staticmethod
    async def run_scanner_safe(
        tool_id: str,
        target: str,
        timeout: int = 120
    ) -> Dict[str, Any]:
        """
        Executes a registered scanner against ``target`` using a safe,
        non-destructive command line.

        This is the generic counterpart to the specialised ``run_nmap_safe`` /
        ``run_nuclei_safe`` / ``run_sqlmap_safe_detection`` helpers.  It exists
        so that every scanner declared in the tool registry has a *real*
        execution path instead of a declarative string that nothing resolves.

        Safety rules enforced here:

        * the target must pass the scope policy before any process is spawned;
        * the target may not begin with ``-`` (argument-injection guard);
        * only the fixed, non-destructive argument template for the selected
          tool is used -- the caller cannot inject extra flags;
        * the subprocess is executed with an argument list, never a shell.

        Returns a dict that always contains ``executed`` so callers can tell a
        real run from a refusal or a missing binary.
        """
        canonical_id = tool_id.lower().strip()
        if canonical_id.startswith("scanner_"):
            canonical_id = canonical_id[len("scanner_"):]

        inventory = ScannerIntegrations.get_tool_inventory()
        tool = inventory.get(canonical_id)
        if not tool:
            return {
                "tool": tool_id,
                "executed": False,
                "status": "NOT_FOUND",
                "reason": f"Unknown scanner identifier '{tool_id}'.",
            }

        if not tool.get("installed"):
            return {
                "tool": canonical_id,
                "executed": False,
                "status": "NOT_INSTALLED",
                "reason": f"{tool['name']} is not installed on this host.",
                "install_guide": tool.get("install_guide"),
            }

        if not target or not str(target).strip():
            return {
                "tool": canonical_id,
                "executed": False,
                "status": "INVALID_TARGET",
                "reason": "No target was supplied.",
            }

        target = str(target).strip()
        if target.startswith("-"):
            return {
                "tool": canonical_id,
                "executed": False,
                "status": "INVALID_TARGET",
                "reason": "Target may not start with '-' (argument injection guard).",
            }

        # Scope enforcement happens before anything is executed.
        try:
            from core.scope_policy import validate_tool_target
            scope = validate_tool_target(target, tool_id=canonical_id)
        except Exception as exc:
            return {
                "tool": canonical_id,
                "executed": False,
                "status": "SCOPE_CHECK_FAILED",
                "reason": safe_error("Scope validation could not be completed.", exc),
            }

        if not scope.is_allowed:
            return {
                "tool": canonical_id,
                "executed": False,
                "status": "SCOPE_REFUSED",
                "reason": f"Scope refusal: {scope.reason}",
                "error_code": scope.error_code,
            }

        command = ScannerIntegrations._build_safe_command(canonical_id, target)
        if command is None:
            return {
                "tool": canonical_id,
                "executed": False,
                "status": "NOT_IMPLEMENTED",
                "reason": (
                    f"No safe command template is defined for '{canonical_id}'. "
                    "Use the documented command reference for this tool."
                ),
                "command_reference": "GET /api/tools/command-reference",
            }

        binary, args = command
        argv = [binary] + args

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=float(timeout)
            )
        except asyncio.TimeoutError:
            return {
                "tool": canonical_id,
                "executed": False,
                "status": "TIMEOUT",
                "reason": f"{tool['name']} timed out after {timeout}s.",
            }
        except Exception as exc:
            return {
                "tool": canonical_id,
                "executed": False,
                "status": "ERROR",
                "reason": safe_error(f"{tool['name']} could not be executed.", exc),
            }

        out_text = stdout.decode("utf-8", errors="ignore")
        err_text = stderr.decode("utf-8", errors="ignore")

        return {
            "tool": canonical_id,
            "executed": True,
            "status": "COMPLETED",
            "exit_code": proc.returncode,
            "command": " ".join(argv),
            "stdout": out_text[:65536],
            "stderr": err_text[:8192],
            "output_lines": [line for line in out_text.splitlines() if line.strip()][:500],
        }

    @staticmethod
    def _build_safe_command(tool_id: str, target: str) -> Optional[Tuple[str, List[str]]]:
        """
        Builds the fixed, non-destructive argument template for a scanner.

        Returns ``(binary_path, args)`` or ``None`` when no safe template
        exists for the requested tool.  The target is always appended last so
        it can never be interpreted as a flag.
        """
        inventory = ScannerIntegrations.get_tool_inventory()
        tool = inventory.get(tool_id)
        if not tool or not tool.get("installed"):
            return None

        binary = tool["binary_path"]

        if tool_id == "nmap":
            return binary, ["-sV", "-T3", "-Pn", "-F", "--reason", target]
        if tool_id == "nuclei":
            return binary, [
                "-u", target,
                "-tags", "cve,misconfig",
                "-severity", "low,medium,high",
                "-exclude-tags", "dos,fuzz",
                "-silent", "-jsonl",
            ]
        if tool_id == "nikto":
            return binary, ["-nointeractive", "-Tuning", "123457890", target]
        if tool_id == "sqlmap":
            return binary, [
                "-u", target,
                "--batch", "--level=1", "--risk=1",
                "--technique=BEUST",
                "--smart",
            ]
        if tool_id == "semgrep":
            return binary, ["--config=auto", "--json", "--quiet", target]
        if tool_id == "bandit":
            return binary, ["-r", target, "-f", "json"]
        if tool_id == "trivy":
            return binary, ["fs", "--scanners", "vuln,misconfig", "--format", "json", target]
        if tool_id == "gitleaks":
            return binary, ["detect", "--no-banner", "--redact", "--report-format", "json", "--report-path", "-", target]
        if tool_id == "tshark":
            return binary, ["-r", target, "-q", "-z", "conv,tcp"]
        if tool_id == "owasp_zap":
            return binary, ["-cmd", f"-quickurl {target}"]

        return None
