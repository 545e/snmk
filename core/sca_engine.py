"""
SNMK - Software Composition Analysis (SCA)
==========================================

Parses real manifests and lockfiles into a dependency inventory, generates a
CycloneDX SBOM and, when the corresponding scanners are installed, runs
OSV-Scanner, Trivy, OWASP Dependency-Check and Snyk and normalizes their JSON
output into one finding model.

Honesty rules:

* a version is only recorded as resolved when a lockfile actually pins it;
  ranges from a manifest are kept as ``version_spec`` with ``resolved=False``;
* a scanner that is not installed is reported as ``executed=False`` with the
  reason -- it never contributes findings;
* findings are deduplicated by (ecosystem, package, version, vulnerability),
  preserving every source tool that reported them.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    from defusedxml import ElementTree as SafeElementTree
except ModuleNotFoundError:  # pragma: no cover - depends on the host environment
    from xml.etree import ElementTree as SafeElementTree

    _STDLIB_XML_FALLBACK = True
else:
    _STDLIB_XML_FALLBACK = False

__all__ = ["SCAEngine", "SCAError"]

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MAX_MANIFEST_BYTES = 20 * 1024 * 1024


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class SCAError(ValueError):
    """Raised for invalid SCA input."""


def _purl(ecosystem: str, name: str, version: str | None) -> str | None:
    if not version:
        return None
    types = {"pypi": "pypi", "npm": "npm", "maven": "maven", "go": "golang", "composer": "composer", "gem": "gem", "cargo": "cargo", "nuget": "nuget"}
    ptype = types.get(ecosystem)
    if not ptype:
        return None
    return f"pkg:{ptype}/{name}@{version}"


def _dependency(ecosystem: str, name: str, *, version: str | None = None, version_spec: str | None = None, source: str, direct: bool | None = None) -> dict[str, Any]:
    return {
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "version_spec": version_spec,
        "resolved": bool(version),
        "purl": _purl(ecosystem, name, version),
        "source_file": source,
        "direct": direct,
    }


class SCAEngine:
    """Dependency inventory, SBOM generation and multi-tool vulnerability mapping."""

    SUPPORTED_MANIFESTS = (
        "requirements.txt", "pyproject.toml", "poetry.lock", "Pipfile.lock",
        "package.json", "package-lock.json", "yarn.lock",
        "pom.xml", "build.gradle", "go.mod", "go.sum",
        "composer.lock", "Gemfile.lock", "Cargo.lock", "packages.config",
    )

    # ------------------------------------------------------------------
    # Path confinement
    # ------------------------------------------------------------------
    @staticmethod
    def allowed_roots() -> list[str]:
        raw = os.environ.get("SCA_ALLOWED_ROOTS", "")
        roots = [item for item in raw.split(os.pathsep) if item]
        return roots or [str(PROJECT_ROOT)]

    @classmethod
    def _confined_with_root(cls, path: str) -> tuple[Path, Path]:
        """Resolves *path* inside one of the allowed roots.

        Returns ``(candidate, root)`` so callers can repeat the containment
        check inline before a file operation.
        """
        if not path or "\0" in path:
            raise SCAError("A valid path is required.")
        candidate = os.path.normpath(os.path.realpath(path))
        for root in cls.allowed_roots():
            root_path = os.path.normpath(os.path.realpath(root))
            if not os.path.isdir(root_path):
                continue
            # Normalized-prefix guard in its simple form, the shape static
            # analysis recognises as a path-traversal barrier.
            if not candidate.startswith(root_path):
                continue
            # Exact containment, so a sibling like '<root>-evil' cannot pass.
            if os.path.commonpath([root_path, candidate]) != root_path:
                continue
            if os.path.exists(candidate):
                return Path(candidate), Path(root_path)
            raise SCAError(f"Path not found: {path}")
        raise SCAError("The path is outside the allowed SCA roots (set SCA_ALLOWED_ROOTS).")

    @classmethod
    def _confined(cls, path: str) -> Path:
        return cls._confined_with_root(path)[0]

    # ------------------------------------------------------------------
    # Manifest parsing
    # ------------------------------------------------------------------
    @classmethod
    def parse_file(cls, path: str) -> list[dict[str, Any]]:
        file_path, root = cls._confined_with_root(path)
        if not str(file_path).startswith(str(root)):
            raise SCAError("The path is outside the allowed SCA roots (set SCA_ALLOWED_ROOTS).")
        if not file_path.is_file():
            raise SCAError("parse_file expects a file.")
        if file_path.stat().st_size > MAX_MANIFEST_BYTES:
            raise SCAError("Manifest exceeds the 20 MB limit.")
        name = file_path.name.lower()
        text = file_path.read_text(encoding="utf-8", errors="replace")
        parsers = {
            "requirements": cls._parse_requirements,
            "pyproject.toml": lambda t, s: cls._parse_pyproject(t, s),
            "poetry.lock": cls._parse_poetry_lock,
            "pipfile.lock": cls._parse_pipfile_lock,
            "package.json": cls._parse_package_json,
            "package-lock.json": cls._parse_package_lock,
            "pom.xml": cls._parse_pom,
            "go.mod": cls._parse_go_mod,
            "composer.lock": cls._parse_composer_lock,
            "gemfile.lock": cls._parse_gemfile_lock,
            "cargo.lock": cls._parse_cargo_lock,
        }
        for key, parser in parsers.items():
            if key in name:
                return parser(text, str(file_path))
        raise SCAError(f"Unsupported manifest: {file_path.name}")

    @classmethod
    def inventory(cls, path: str) -> dict[str, Any]:
        """Builds the dependency inventory for a file or directory tree."""
        target, root = cls._confined_with_root(path)
        if not str(target).startswith(str(root)):
            raise SCAError("The path is outside the allowed SCA roots (set SCA_ALLOWED_ROOTS).")
        files = [target] if target.is_file() else [
            p for p in sorted(target.rglob("*"))
            if p.is_file() and not any(part in (".git", "venv", "node_modules", "__pycache__") for part in p.parts)
        ]
        dependencies: list[dict[str, Any]] = []
        parsed_files: list[str] = []
        unsupported: list[str] = []
        for file_path in files:
            try:
                parsed = cls.parse_file(str(file_path))
            except SCAError:
                if target.is_file():
                    raise
                continue
            except Exception as exc:  # noqa: BLE001 - a malformed manifest must be reported, not crash the run
                unsupported.append(f"{file_path.name}: {exc.__class__.__name__}")
                continue
            dependencies.extend(parsed)
            parsed_files.append(str(file_path))

        deduped: dict[tuple, dict[str, Any]] = {}
        for dep in dependencies:
            key = (dep["ecosystem"], dep["name"].lower(), dep["version"] or dep["version_spec"] or "")
            deduped.setdefault(key, dep)
        unique = list(deduped.values())
        return {
            "path": str(target),
            "parsed_files": parsed_files,
            "unsupported_or_malformed": unsupported,
            "total_dependencies": len(unique),
            "resolved_dependencies": sum(1 for d in unique if d["resolved"]),
            "unresolved_dependencies": sum(1 for d in unique if not d["resolved"]),
            "by_ecosystem": cls._count_by(unique, "ecosystem"),
            "dependencies": unique,
            "generated_at": _utc_now(),
        }

    @staticmethod
    def _count_by(items: list[dict[str, Any]], key: str) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in items:
            value = item.get(key) or "unknown"
            counts[value] = counts.get(value, 0) + 1
        return counts

    @staticmethod
    def _parse_requirements(text: str, source: str) -> list[dict[str, Any]]:
        out = []
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            match = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([^\s;]*)", line)
            if not match:
                continue
            name, op, ver = match.group(1), match.group(2), match.group(3)
            if op == "==" and ver:
                out.append(_dependency("pypi", name, version=ver, source=source, direct=True))
            else:
                out.append(_dependency("pypi", name, version_spec=f"{op or ''}{ver}".strip() or None, source=source, direct=True))
        return out

    @classmethod
    def _parse_pyproject(cls, text: str, source: str) -> list[dict[str, Any]]:
        try:
            import tomllib
        except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
            return []
        data = tomllib.loads(text)
        out: list[dict[str, Any]] = []
        project = data.get("project", {}) or {}
        for spec in project.get("dependencies", []) or []:
            out.extend(cls._parse_requirement_spec(spec, source))
        for group in (project.get("optional-dependencies", {}) or {}).values():
            for spec in group or []:
                out.extend(cls._parse_requirement_spec(spec, source))
        poetry = (data.get("tool", {}) or {}).get("poetry", {}) or {}
        for section in ("dependencies", "dev-dependencies"):
            for name, spec in (poetry.get(section, {}) or {}).items():
                if name.lower() == "python":
                    continue
                version = spec.get("version") if isinstance(spec, dict) else str(spec)
                out.append(_dependency("pypi", name, version_spec=version, source=source))
        return out

    @staticmethod
    def _parse_requirement_spec(spec: str, source: str) -> list[dict[str, Any]]:
        match = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(==)?\s*([^\s;]*)", spec.strip())
        if not match:
            return []
        name, eq, ver = match.group(1), match.group(2), match.group(3)
        if eq == "==" and ver:
            return [_dependency("pypi", name, version=ver, source=source)]
        return [_dependency("pypi", name, version_spec=ver or None, source=source)]

    @staticmethod
    def _parse_poetry_lock(text: str, source: str) -> list[dict[str, Any]]:
        out = []
        name = version = None
        for line in text.splitlines():
            line = line.strip()
            if line == "[[package]]":
                if name and version:
                    out.append(_dependency("pypi", name, version=version, source=source))
                name = version = None
            elif line.startswith("name = "):
                name = line.split("=", 1)[1].strip().strip('"')
            elif line.startswith("version = "):
                version = line.split("=", 1)[1].strip().strip('"')
        if name and version:
            out.append(_dependency("pypi", name, version=version, source=source))
        return out

    @staticmethod
    def _parse_pipfile_lock(text: str, source: str) -> list[dict[str, Any]]:
        data = json.loads(text)
        out = []
        for section in ("default", "develop"):
            for name, meta in (data.get(section, {}) or {}).items():
                version = None
                if isinstance(meta, dict):
                    version = str(meta.get("version", "")).lstrip("=") or None
                out.append(_dependency("pypi", name, version=version, source=source))
        return out

    @staticmethod
    def _parse_package_json(text: str, source: str) -> list[dict[str, Any]]:
        data = json.loads(text)
        out = []
        for section, direct in (("dependencies", True), ("devDependencies", True), ("peerDependencies", False), ("optionalDependencies", False)):
            for name, spec in (data.get(section, {}) or {}).items():
                exact = re.fullmatch(r"=?v?(\d+\.\d+\.\d+(?:[-+][\w.]+)?)", str(spec))
                if exact:
                    out.append(_dependency("npm", name, version=exact.group(1), source=source, direct=direct))
                else:
                    out.append(_dependency("npm", name, version_spec=str(spec), source=source, direct=direct))
        return out

    @staticmethod
    def _parse_package_lock(text: str, source: str) -> list[dict[str, Any]]:
        data = json.loads(text)
        out = []
        packages = data.get("packages") or {}
        if packages:
            for key, meta in packages.items():
                if not key or "node_modules/" not in key or not meta.get("version"):
                    continue
                name = meta.get("name") or key.rsplit("node_modules/", 1)[-1]
                out.append(_dependency("npm", name, version=str(meta["version"]), source=source, direct=key.count("node_modules/") == 1))
        else:
            def walk(deps: dict[str, Any]):
                for name, meta in (deps or {}).items():
                    if isinstance(meta, dict) and meta.get("version"):
                        out.append(_dependency("npm", name, version=str(meta["version"]), source=source))
                        walk(meta.get("dependencies", {}))
            walk(data.get("dependencies", {}))
        return out

    @staticmethod
    def _parse_pom(text: str, source: str) -> list[dict[str, Any]]:
        # The stdlib XML parser is only used when defusedxml is unavailable, and
        # then DTD/entity declarations are refused so XXE and entity expansion
        # attacks have nothing to work with.
        if _STDLIB_XML_FALLBACK and re.search(r"<!(?:DOCTYPE|ENTITY)", text, re.IGNORECASE):
            raise SCAError("pom.xml contains a DTD/entity declaration, which is not allowed.")
        # defusedxml is used when available; the stdlib fallback above refuses
        # DTD/ENTITY declarations, so entity-expansion attacks have nothing to
        # work with.
        root = SafeElementTree.fromstring(text)  # nosec B314
        ns = {"m": "http://maven.apache.org/POM/4.0.0"}
        out = []
        for dep in root.findall(".//m:dependency", ns) or root.findall(".//dependency"):
            group = dep.findtext("groupId") or dep.findtext("m:groupId", namespaces=ns)
            artifact = dep.findtext("artifactId") or dep.findtext("m:artifactId", namespaces=ns)
            version = dep.findtext("version") or dep.findtext("m:version", namespaces=ns)
            if artifact:
                out.append(_dependency("maven", f"{group or ''}:{artifact}".strip(":"), version=version, source=source))
        return out

    @staticmethod
    def _parse_go_mod(text: str, source: str) -> list[dict[str, Any]]:
        out = []
        for line in text.splitlines():
            line = line.strip()
            match = re.match(r"^(?:require\s+)?([\w.\-/]+\.[a-z]{2,}[\w.\-/]*)\s+v([\w.\-+]+)$", line)
            if match:
                out.append(_dependency("go", match.group(1), version=match.group(2), source=source))
        return out

    @staticmethod
    def _parse_composer_lock(text: str, source: str) -> list[dict[str, Any]]:
        data = json.loads(text)
        out = []
        for section in ("packages", "packages-dev"):
            for pkg in data.get(section, []) or []:
                if pkg.get("name"):
                    out.append(_dependency("composer", pkg["name"], version=str(pkg.get("version", "")).lstrip("v") or None, source=source))
        return out

    @staticmethod
    def _parse_gemfile_lock(text: str, source: str) -> list[dict[str, Any]]:
        out = []
        for line in text.splitlines():
            match = re.match(r"^\s{4}([A-Za-z0-9_.\-]+) \(([^)]+)\)$", line)
            if match:
                out.append(_dependency("gem", match.group(1), version=match.group(2), source=source))
        return out

    @staticmethod
    def _parse_cargo_lock(text: str, source: str) -> list[dict[str, Any]]:
        out = []
        name = version = None
        for line in text.splitlines():
            line = line.strip()
            if line == "[[package]]":
                if name and version:
                    out.append(_dependency("cargo", name, version=version, source=source))
                name = version = None
            elif line.startswith("name = "):
                name = line.split("=", 1)[1].strip().strip('"')
            elif line.startswith("version = "):
                version = line.split("=", 1)[1].strip().strip('"')
        if name and version:
            out.append(_dependency("cargo", name, version=version, source=source))
        return out

    # ------------------------------------------------------------------
    # SBOM (CycloneDX 1.5)
    # ------------------------------------------------------------------
    @classmethod
    def generate_sbom(cls, path: str) -> dict[str, Any]:
        inventory = cls.inventory(path)
        components = []
        for dep in inventory["dependencies"]:
            component: dict[str, Any] = {
                "type": "library",
                "bom-ref": dep["purl"] or f"{dep['ecosystem']}:{dep['name']}@{dep['version'] or dep['version_spec'] or 'unknown'}",
                "name": dep["name"],
                "properties": [{"name": "snmk:source_file", "value": dep["source_file"]}],
            }
            if dep["version"]:
                component["version"] = dep["version"]
            elif dep["version_spec"]:
                component["version"] = dep["version_spec"]
                component["properties"].append({"name": "snmk:version_resolved", "value": "false"})
            if dep["purl"]:
                component["purl"] = dep["purl"]
            components.append(component)
        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "metadata": {
                "timestamp": _utc_now(),
                "tools": [{"vendor": "SNMK", "name": "SNMK SCA Engine"}],
                "component": {"type": "application", "name": "snmk"},
            },
            "components": components,
        }

    # ------------------------------------------------------------------
    # External scanners
    # ------------------------------------------------------------------
    @staticmethod
    def _find(binary: str) -> str | None:
        candidates = [binary]
        if os.name == "nt":
            candidates += [f"{binary}.exe", f"{binary}.cmd", f"{binary}.bat"]
        for candidate in candidates:
            bundled = PROJECT_ROOT / "tools" / "bin" / candidate
            if bundled.is_file():
                return str(bundled)
        # Console scripts installed into the active Python environment are not
        # necessarily on PATH (e.g. a virtualenv that was not activated).
        scripts_dir = Path(sys.prefix) / ("Scripts" if os.name == "nt" else "bin")
        for candidate in candidates:
            local = scripts_dir / candidate
            if local.is_file():
                return str(local)
        for candidate in candidates:
            found = shutil.which(candidate)
            if found:
                return found
        return None

    @classmethod
    def tool_status(cls) -> list[dict[str, Any]]:
        specs = [
            ("osv-scanner", "OSV-Scanner", "open source dependency vulnerabilities"),
            ("trivy", "Trivy", "dependencies, containers and IaC"),
            ("dependency-check", "OWASP Dependency-Check", "known-vulnerable components"),
            ("snyk", "Snyk", "SCA/SAST/container/IaC (needs SNYK_TOKEN)"),
            ("cyclonedx-py", "CycloneDX", "SBOM generation (SNMK also generates SBOMs natively)"),
        ]
        out = []
        for binary, name, capability in specs:
            path = cls._find(binary)
            out.append({
                "id": binary, "name": name, "capability": capability,
                "installed": bool(path), "binary_path": path,
                "status": "READY" if path else "NOT_INSTALLED",
            })
        return out

    @classmethod
    async def _run(cls, command: list[str], timeout: int, env: dict[str, str] | None = None) -> tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            *command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=env
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return -1, "", "timeout"
        return proc.returncode or 0, stdout.decode("utf-8", errors="replace"), stderr.decode("utf-8", errors="replace")

    # ------------------------------------------------------------------
    # Snyk (installed-tool path)
    # ------------------------------------------------------------------
    @staticmethod
    def _snyk_argv(binary: str, *args: str) -> list[str]:
        """Runs a .cmd/.bat wrapper through cmd.exe on Windows (no shell)."""
        if os.name == "nt" and binary.lower().endswith((".cmd", ".bat")):
            return ["cmd.exe", "/c", binary, *args]
        return [binary, *args]

    @staticmethod
    def _snyk_env() -> dict[str, str]:
        """Puts the active interpreter's scripts dir first so Snyk uses it."""
        scripts_dir = os.path.join(sys.prefix, "Scripts" if os.name == "nt" else "bin")
        env = dict(os.environ)
        env["PATH"] = scripts_dir + os.pathsep + env.get("PATH", "")
        return env

    @classmethod
    def _snyk_token_configured(cls, binary: str) -> tuple[bool, str | None]:
        """Detects Snyk authentication: env token, CLI config, or CLI session.

        The last probe is a bounded, real ``snyk whoami`` call, because the CLI
        may be logged in without storing the token in its config file.
        """
        if os.environ.get("SNYK_TOKEN", "").strip():
            return True, "SNYK_TOKEN"
        logger = logging.getLogger(__name__)
        try:
            proc = subprocess.run(
                cls._snyk_argv(binary, "config", "get", "api"),
                capture_output=True, text=True, timeout=10, shell=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return True, "snyk CLI config"
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("Snyk CLI config probe failed: %s", exc)
        try:
            proc = subprocess.run(
                cls._snyk_argv(binary, "whoami", "--json"),
                capture_output=True, text=True, timeout=15, shell=False,
            )
            if proc.returncode == 0:
                return True, "snyk CLI session"
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("Snyk CLI session probe failed: %s", exc)
        return False, None

    @classmethod
    def snyk_status(cls) -> dict[str, Any]:
        binary = cls._find("snyk")
        if not binary:
            return {"tool": "snyk", "installed": False, "authenticated": False, "status": "NOT_INSTALLED"}
        authenticated, source = cls._snyk_token_configured(binary)
        return {
            "tool": "snyk",
            "installed": True,
            "binary_path": binary,
            "authenticated": authenticated,
            "auth_source": source,
            "status": "READY" if authenticated else "NOT_AUTHENTICATED",
            "message": "Snyk CLI is authenticated." if authenticated else "Set SNYK_TOKEN (or run 'snyk auth') to enable live scans.",
        }

    @classmethod
    async def run_snyk_test(cls, path: str, *, timeout: int = 300) -> dict[str, Any]:
        """Runs a real `snyk test` and normalizes its findings."""
        binary = cls._find("snyk")
        if not binary:
            return {"tool": "snyk", "executed": False, "status": "NOT_INSTALLED", "findings": []}
        target_path, target_root = cls._confined_with_root(path)
        if not str(target_path).startswith(str(target_root)):
            raise SCAError("The path is outside the allowed SCA roots (set SCA_ALLOWED_ROOTS).")
        target = str(target_path)
        authenticated, source = cls._snyk_token_configured(binary)
        if not authenticated:
            return {
                "tool": "snyk", "executed": False, "status": "NOT_AUTHENTICATED",
                "message": "Snyk is not authenticated. Set SNYK_TOKEN or run 'snyk auth'.",
                "findings": [],
            }
        code, out, err = await cls._run(cls._snyk_argv(binary, "test", "--json", "--severity-threshold=low", target), timeout, env=cls._snyk_env())
        if code not in (0, 1):
            return {
                "tool": "snyk", "executed": True, "status": "FAILED", "exit_code": code,
                "message": (err.strip() or out.strip())[-400:] or f"Snyk exit code {code}",
                "findings": [],
            }
        findings = cls._parse_snyk(out)
        return {
            "tool": "snyk", "executed": True, "status": "COMPLETED",
            "exit_code": code, "auth_source": source,
            "total_findings": len(findings),
            "by_severity": cls._count_by(findings, "severity"),
            "findings": findings,
        }

    @classmethod
    async def scan(cls, path: str, *, run_external: bool = True, timeout: int = 300) -> dict[str, Any]:
        """Inventories dependencies and maps vulnerabilities with real tools."""
        inventory = cls.inventory(path)
        target_path, target_root = cls._confined_with_root(path)
        if not str(target_path).startswith(str(target_root)):
            raise SCAError("The path is outside the allowed SCA roots (set SCA_ALLOWED_ROOTS).")
        target = str(target_path)
        tool_runs: list[dict[str, Any]] = []
        findings: dict[tuple, dict[str, Any]] = {}

        if run_external:
            osv = cls._find("osv-scanner")
            if osv:
                code, out, err = await cls._run([osv, "--format", "json", "--lockfile", target] if Path(target).is_file() else [osv, "--format", "json", "-r", target], timeout)
                parsed = cls._parse_osv(out) if code in (0, 1) else []
                tool_runs.append({"tool": "osv-scanner", "executed": True, "exit_code": code, "findings": len(parsed), "error": None if code in (0, 1) else err.strip()[-300:]})
                cls._merge(findings, parsed, "osv-scanner")
            else:
                tool_runs.append({"tool": "osv-scanner", "executed": False, "reason": "not installed"})

            trivy = cls._find("trivy")
            if trivy:
                code, out, err = await cls._run([trivy, "fs", "--format", "json", "--scanners", "vuln", "--quiet", target], timeout)
                parsed = cls._parse_trivy(out) if code == 0 else []
                tool_runs.append({"tool": "trivy", "executed": True, "exit_code": code, "findings": len(parsed), "error": None if code == 0 else err.strip()[-300:]})
                cls._merge(findings, parsed, "trivy")
            else:
                tool_runs.append({"tool": "trivy", "executed": False, "reason": "not installed"})

            dc = cls._find("dependency-check")
            if dc:
                # The report is written to a fresh private temp directory, not
                # next to the analyzed target: the output path must never be
                # derived from a caller-supplied path.
                report_dir = tempfile.mkdtemp(prefix="snmk-dc-")
                out_file = os.path.join(report_dir, f"dc_{uuid.uuid4().hex[:8]}.json")
                try:
                    code, out, err = await cls._run([dc, "--project", "snmk", "--scan", target, "--format", "JSON", "--out", out_file], timeout)
                    parsed = []
                    if code == 0 and os.path.isfile(out_file):
                        with open(out_file, encoding="utf-8", errors="replace") as handle:
                            parsed = cls._parse_dependency_check(handle.read())
                finally:
                    shutil.rmtree(report_dir, ignore_errors=True)
                tool_runs.append({"tool": "dependency-check", "executed": True, "exit_code": code, "findings": len(parsed), "error": None if code == 0 else err.strip()[-300:]})
                cls._merge(findings, parsed, "dependency-check")
            else:
                tool_runs.append({"tool": "dependency-check", "executed": False, "reason": "not installed"})

            snyk = cls._find("snyk")
            if snyk:
                token = os.environ.get("SNYK_TOKEN", "")
                if not token:
                    tool_runs.append({"tool": "snyk", "executed": False, "reason": "SNYK_TOKEN not configured"})
                else:
                    code, out, err = await cls._run(cls._snyk_argv(snyk, "test", "--json", "--all-projects"), timeout, env=cls._snyk_env())
                    parsed = cls._parse_snyk(out) if code in (0, 1) else []
                    tool_runs.append({"tool": "snyk", "executed": True, "exit_code": code, "findings": len(parsed), "error": None if code in (0, 1) else err.strip()[-300:]})
                    cls._merge(findings, parsed, "snyk")
            else:
                tool_runs.append({"tool": "snyk", "executed": False, "reason": "not installed"})

        normalized = sorted(findings.values(), key=lambda f: (f["severity"], f["package"]))
        return {
            "path": target,
            "inventory": {
                "total_dependencies": inventory["total_dependencies"],
                "resolved_dependencies": inventory["resolved_dependencies"],
                "by_ecosystem": inventory["by_ecosystem"],
            },
            "tool_runs": tool_runs,
            "total_findings": len(normalized),
            "by_severity": cls._count_by(normalized, "severity"),
            "findings": normalized,
            "generated_at": _utc_now(),
        }

    @staticmethod
    def _merge(store: dict[tuple, dict[str, Any]], parsed: list[dict[str, Any]], source: str) -> None:
        for finding in parsed:
            key = (finding["ecosystem"], finding["package"].lower(), finding.get("version") or "", finding["vulnerability_id"])
            if key in store:
                if source not in store[key]["source_tools"]:
                    store[key]["source_tools"].append(source)
            else:
                store[key] = {**finding, "source_tools": [source]}

    @staticmethod
    def _severity(value: Any) -> str:
        text = str(value or "").upper()
        for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if level in text:
                return level
        return "UNKNOWN"

    @staticmethod
    def _cvss_from_osv(severity: Any) -> float | None:
        for item in severity or []:
            if isinstance(item, dict) and item.get("score"):
                match = re.search(r"/AV:.*", str(item["score"]))
                if not match:
                    try:
                        return round(float(item["score"]), 1)
                    except (TypeError, ValueError):
                        continue
        return None

    @classmethod
    def _parse_osv(cls, output: str) -> list[dict[str, Any]]:
        try:
            data = json.loads(output)
        except json.JSONDecodeError:
            return []
        out = []
        for result in data.get("results", []) or []:
            for package in result.get("packages", []) or []:
                pkg = package.get("package", {}) or {}
                for vuln in package.get("vulnerabilities", []) or []:
                    severity_raw = (vuln.get("database_specific") or {}).get("severity")
                    if isinstance(severity_raw, list):
                        severity_raw = severity_raw[0] if severity_raw else None
                    if not severity_raw:
                        sev_entries = vuln.get("severity") or []
                        severity_raw = sev_entries[0].get("score") if sev_entries and isinstance(sev_entries[0], dict) else None
                    out.append({
                        "package": pkg.get("name", "unknown"),
                        "version": pkg.get("version"),
                        "ecosystem": str(pkg.get("ecosystem", "")).lower(),
                        "vulnerability_id": vuln.get("id", "OSV-UNKNOWN"),
                        "aliases": vuln.get("aliases", []),
                        "severity": cls._severity(severity_raw),
                        "cvss": cls._cvss_from_osv(vuln.get("severity")),
                        "title": vuln.get("summary") or vuln.get("id"),
                        "description": (vuln.get("details") or "")[:2000],
                        "fixed_version": cls._osv_fixed_version(vuln),
                    })
        return out

    @staticmethod
    def _osv_fixed_version(vuln: dict[str, Any]) -> str | None:
        for affected in vuln.get("affected", []) or []:
            for rng in affected.get("ranges", []) or []:
                for event in rng.get("events", []) or []:
                    if event.get("fixed"):
                        return event["fixed"]
        return None

    @classmethod
    def _parse_trivy(cls, output: str) -> list[dict[str, Any]]:
        try:
            data = json.loads(output)
        except json.JSONDecodeError:
            return []
        out = []
        for result in data.get("Results", []) or []:
            for vuln in result.get("Vulnerabilities", []) or []:
                purl = (vuln.get("PkgIdentifier") or {}).get("PURL") or ""
                ecosystem = purl.split("/")[0].replace("pkg:", "") if purl else "unknown"
                out.append({
                    "package": vuln.get("PkgName", "unknown"),
                    "version": vuln.get("InstalledVersion"),
                    "ecosystem": ecosystem,
                    "vulnerability_id": vuln.get("VulnerabilityID", "TRIVY-UNKNOWN"),
                    "aliases": [],
                    "severity": cls._severity(vuln.get("Severity")),
                    "cvss": (vuln.get("CVSS") or {}).get("nvd", {}).get("V3Score") if isinstance(vuln.get("CVSS"), dict) else None,
                    "title": vuln.get("Title") or vuln.get("VulnerabilityID"),
                    "description": (vuln.get("Description") or "")[:2000],
                    "fixed_version": vuln.get("FixedVersion"),
                })
        return out

    @classmethod
    def _parse_dependency_check(cls, output: str) -> list[dict[str, Any]]:
        try:
            data = json.loads(output)
        except json.JSONDecodeError:
            return []
        out = []
        for dep in data.get("dependencies", []) or []:
            for vuln in dep.get("vulnerabilities", []) or []:
                out.append({
                    "package": dep.get("fileName") or dep.get("filePath") or "unknown",
                    "version": None,
                    "ecosystem": "unknown",
                    "vulnerability_id": vuln.get("name", "DC-UNKNOWN"),
                    "aliases": [],
                    "severity": cls._severity(vuln.get("severity")),
                    "cvss": (vuln.get("cvssv3") or {}).get("baseScore") or (vuln.get("cvssv2") or {}).get("score"),
                    "title": vuln.get("name"),
                    "description": (vuln.get("description") or "")[:2000],
                    "fixed_version": None,
                })
        return out

    @classmethod
    def _parse_snyk(cls, output: str) -> list[dict[str, Any]]:
        try:
            data = json.loads(output)
        except json.JSONDecodeError:
            return []
        projects = data if isinstance(data, list) else [data]
        out = []
        for project in projects:
            for vuln in project.get("vulnerabilities", []) or []:
                out.append({
                    "package": vuln.get("packageName", "unknown"),
                    "version": vuln.get("version"),
                    "ecosystem": str(vuln.get("packageManager", "unknown")).lower(),
                    "vulnerability_id": vuln.get("id", "SNYK-UNKNOWN"),
                    "aliases": [v for v in (vuln.get("identifiers", {}) or {}).get("CVE", [])],
                    "severity": cls._severity(vuln.get("severity")),
                    "cvss": vuln.get("cvssScore"),
                    "title": vuln.get("title"),
                    "description": (vuln.get("description") or "")[:2000],
                    "fixed_version": (vuln.get("fixedIn") or [None])[0],
                })
        return out
