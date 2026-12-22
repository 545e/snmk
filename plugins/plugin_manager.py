"""
SNMK Unified Security & Platform Plugin Manager
Manages plugin discovery, validation, installation, registration, configuration,
lifecycle state, permissions, dependency checks, isolated execution, events,
health monitoring, logging, updates, and safe uninstallation.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import shutil
import threading
import time
import uuid
import os
from pathlib import Path
from typing import Any

import httpx

from core import tls_policy
from core.audit import audit as audit_log
from core.error_sanitizer import safe_error, safe_log_text
from core.models import DiscoveredEndpoint, VulnerabilityFinding
from core.time_utils import elapsed_seconds, utc_iso
from core.version import __version__ as SNMK_VERSION
from plugins.base_plugin import BaseSecurityPlugin
from plugins.events import plugin_event_bus
from plugins.sandbox_runner import run_sandboxed_plugin
from plugins.sdk import (
    BasePlugin,
    PluginCategory,
    PluginContext,
    PluginExecutionResult,
    PluginHealthStatus,
    PluginManifest,
    invoke_plugin_execute,
    parse_semver,
    validate_config_against_schema,
)
from plugins.security import (
    DependencyResolver,
    PluginPermissionManager,
    PluginSecurityError,
    PluginValidationError,
    load_manifest_file,
    redact_plugin_log,
    validate_manifest_and_package,
)
from plugins.store import plugin_store

logger = logging.getLogger("snmk.plugins.manager")

PACKAGES_DIR = Path(__file__).resolve().parent / "packages"


class _LegacyOwaspPluginBridge(BasePlugin):
    """Adapts BaseSecurityPlugin subclasses seamlessly into the BasePlugin contract."""

    def __init__(self, manifest: PluginManifest, legacy: BaseSecurityPlugin):
        super().__init__(manifest)
        self.legacy = legacy

    def health_check(self) -> PluginHealthStatus:
        return PluginHealthStatus(
            plugin_id=self.plugin_id,
            healthy=True,
            status="HEALTHY" if self.legacy.enabled else "DISABLED",
            message=f"{self.legacy.name} ({self.legacy.owasp_category}) ready",
            details={"owasp_category": self.legacy.owasp_category, "cwe_id": self.legacy.cwe_id},
        )

    async def execute(self, request: dict[str, Any], context: PluginContext | None = None) -> PluginExecutionResult:
        t0 = time.monotonic()
        started_at = utc_iso()
        target = str(request.get("target") or "127.0.0.1:8000").strip()
        target_clean = target if target.startswith(("http://", "https://")) else f"https://{target}"
        endpoint = DiscoveredEndpoint(url=target_clean, method="GET")
        limits = httpx.Limits(max_keepalive_connections=10, max_connections=20)
        async with httpx.AsyncClient(timeout=8.0, **tls_policy.client_kwargs(follow_redirects=True, limits=limits)) as client:
            findings = await asyncio.wait_for(
                self.legacy.run(str(request.get("scan_id") or "adhoc_plugin_scan"), client, [endpoint], {}),
                timeout=float(context.timeout_seconds if context else 20.0),
            )
        findings_list = findings or []
        from core.database import db
        for finding in findings_list:
            try:
                db.save_finding(finding)
            except Exception as exc:
                logger.debug("Finding persistence skipped: %s", safe_log_text(exc))
        serialized = [f.model_dump() if hasattr(f, "model_dump") else f for f in findings_list]
        return PluginExecutionResult(
            plugin_id=self.plugin_id,
            status="COMPLETED",
            success=True,
            executed=True,
            summary=f"{self.legacy.name} completed with {len(serialized)} finding(s)",
            data={"target": target, "findings_count": len(serialized), "passed": len(serialized) == 0},
            findings=serialized,
            duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
            started_at=started_at,
        )


def _load_builtin_instance(manifest: PluginManifest) -> BasePlugin:
    mod_name, _, class_name = manifest.entry_point.partition(":")
    # Manifests can be updated through the API, so the entry point is not
    # trusted input: a builtin plugin may only import from the plugins
    # package, and the class name must be a plain identifier.
    if not mod_name.startswith("plugins.") or ".." in mod_name:
        raise PluginSecurityError(
            f"Builtin entry_point module is outside the plugins package: {mod_name!r}"
        )
    if not class_name.isidentifier():
        raise PluginSecurityError(f"Invalid entry_point class name: {class_name!r}")
    mod = importlib.import_module(mod_name)
    cls = getattr(mod, class_name)
    return cls(manifest)


class SecurityPluginManager:
    """Manages both OWASP auditing plugins and full extensible platform plugins."""

    def __init__(self, packages_dir: Path | None = None):
        self.packages_dir = packages_dir or PACKAGES_DIR
        self.plugins: dict[str, BaseSecurityPlugin] = {}
        self._manifests: dict[str, PluginManifest] = {}
        self._instances: dict[str, BasePlugin] = {}
        self._package_dirs: dict[str, Path] = {}
        self._checksums: dict[str, str] = {}
        self._register_default_plugins()
        self.discover_plugins()

    def _register_default_plugins(self) -> None:
        from plugins.owasp_plugins import (
            PluginA01_BrokenAccessControl,
            PluginA02_CryptographicFailures,
            PluginA03_Injection,
            PluginA04_InsecureDesign,
            PluginA05_SecurityMisconfiguration,
            PluginA06_VulnerableComponents,
            PluginA07_AuthFailures,
            PluginA08_IntegrityFailures,
            PluginA09_LoggingMonitoring,
            PluginA10_SSRF,
        )

        default_classes = [
            PluginA01_BrokenAccessControl,
            PluginA02_CryptographicFailures,
            PluginA03_Injection,
            PluginA04_InsecureDesign,
            PluginA05_SecurityMisconfiguration,
            PluginA06_VulnerableComponents,
            PluginA07_AuthFailures,
            PluginA08_IntegrityFailures,
            PluginA09_LoggingMonitoring,
            PluginA10_SSRF,
        ]
        for cls in default_classes:
            instance = cls()
            self.plugins[instance.plugin_id] = instance

    def discover_plugins(self, packages_dir: Path | None = None) -> list[dict[str, Any]]:
        """Discover, validate, and register builtin OWASP plugins + filesystem plugin packages."""
        plugin_store.ensure_tables()
        scan_root = packages_dir or self.packages_dir
        discovered: list[dict[str, Any]] = []

        # 1. Sync the 10 legacy OWASP security plugins
        for owasp_inst in self.plugins.values():
            pid = owasp_inst.plugin_id
            manifest = PluginManifest(
                plugin_id=pid,
                name=pid,
                display_name=owasp_inst.name,
                version="2.4.0",
                description=owasp_inst.description,
                category=PluginCategory.OWASP,
                entry_point="plugins.owasp_plugins:" + type(owasp_inst).__name__,
                minimum_snmk_version="2.0.0",
                permissions=["scan.execute", "results.read", "network.connect"],
                dependencies=["httpx>=0.25.0"],
                enabled_by_default=True,
                isolation_mode="inprocess",
                trust_level="builtin",
                requires_approval=False,
            )
            self._manifests[pid] = manifest
            self._instances[pid] = _LegacyOwaspPluginBridge(manifest, owasp_inst)
            row = plugin_store.upsert_plugin(
                manifest,
                source="builtin",
                state="enabled" if owasp_inst.enabled else "disabled",
                installed=True,
                enabled=owasp_inst.enabled,
                compatible=True,
                approved=True,
                health_status="HEALTHY" if owasp_inst.enabled else "DISABLED",
                preserve_existing_toggle=True,
            )
            owasp_inst.enabled = bool(row.get("enabled", owasp_inst.enabled))
            discovered.append(row)

        # 2. Discover directory manifests under plugins/packages/*/plugin.(json|yaml)
        if scan_root.exists():
            for pkg_dir in sorted(scan_root.iterdir()):
                if not pkg_dir.is_dir():
                    continue
                manifest_file = next(
                    (pkg_dir / fname for fname in ("plugin.json", "plugin.yaml", "plugin.yml") if (pkg_dir / fname).is_file()),
                    None,
                )
                if not manifest_file:
                    continue
                try:
                    raw = load_manifest_file(manifest_file)
                    inferred_source = str(raw.get("trust_level") or "builtin")
                    manifest, digest = validate_manifest_and_package(raw, package_dir=pkg_dir, source=inferred_source)
                    pid = manifest.resolved_id
                    if pid in self.plugins:
                        raise PluginValidationError(f"Duplicate registration blocked for protected plugin '{pid}'")
                    self._manifests[pid] = manifest
                    self._package_dirs[pid] = pkg_dir
                    self._checksums[pid] = digest

                    inst: BasePlugin | None = None
                    if manifest.trust_level == "builtin" and ":" in manifest.entry_point:
                        inst = _load_builtin_instance(manifest)
                        self._instances[pid] = inst
                        # Health is probed on demand through check_health()
                        # (`GET /api/plugins/{id}/health`). Running it here
                        # executed external-binary version probes during
                        # import and added ~33 s to every process start.
                        health_status = "UNKNOWN"
                        inst.initialize(
                            PluginContext(
                                plugin_id=pid,
                                manifest=manifest,
                                config=plugin_store.get_runtime_config(pid),
                                granted_permissions=plugin_store.get_granted_permissions(pid) or frozenset(manifest.permissions),
                                workdir=pkg_dir,
                                timeout_seconds=manifest.timeout_seconds,
                            )
                        )
                    else:
                        health_status = "UNAVAILABLE" if not manifest.requires_approval else "UNKNOWN"

                    is_builtin = manifest.trust_level == "builtin"
                    default_state = "enabled" if (is_builtin and manifest.enabled_by_default) else ("installed" if is_builtin else "registered")
                    row = plugin_store.upsert_plugin(
                        manifest,
                        source=manifest.trust_level,
                        state=default_state,
                        installed=is_builtin,
                        enabled=bool(is_builtin and manifest.enabled_by_default),
                        compatible=True,
                        approved=is_builtin,
                        checksum=digest,
                        health_status=health_status,
                        preserve_existing_toggle=True,
                    )
                    discovered.append(row)
                except Exception as exc:
                    logger.warning("Failed discovering plugin directory %s: %s", pkg_dir.name, safe_log_text(exc))

        # 3. Sync dependency checks for all discovered manifests
        installed_ids = {r["plugin_id"] for r in plugin_store.list_plugin_rows() if r.get("installed")}
        for pid, manifest in self._manifests.items():
            deps = DependencyResolver.check_dependencies(manifest, self._manifests, installed_ids=installed_ids)
            plugin_store.sync_dependencies(pid, deps)

        return discovered

    # ------------------------------------------------------------------
    # Legacy OWASP API Contract (Preserved 100%)
    # ------------------------------------------------------------------
    def list_plugins(self) -> list[dict[str, Any]]:
        """Legacy endpoint contract: return the 10 OWASP Top 10 security plugins."""
        return [p.to_dict() for p in self.plugins.values()]

    def get_plugin(self, plugin_id: str) -> BaseSecurityPlugin | None:
        return self.plugins.get(plugin_id)

    def toggle_plugin(self, plugin_id: str, enabled: bool | None = None) -> bool:
        p = self.plugins.get(plugin_id)
        if p:
            p.enabled = (not p.enabled) if enabled is None else bool(enabled)
            plugin_store.set_lifecycle_state(
                plugin_id,
                enabled=p.enabled,
                state="enabled" if p.enabled else "disabled",
                health_status="HEALTHY" if p.enabled else "DISABLED",
            )
            plugin_store.record_history(
                plugin_id,
                "enable" if p.enabled else "disable",
                to_version="2.4.0",
                detail=f"OWASP plugin toggled enabled={p.enabled}",
            )
            return p.enabled

        row = plugin_store.get_plugin_row(plugin_id)
        if not row:
            return False
        next_enabled = (not bool(row["enabled"])) if enabled is None else bool(enabled)
        if next_enabled and not row.get("installed"):
            return False
        plugin_store.set_lifecycle_state(
            plugin_id,
            enabled=next_enabled,
            state="enabled" if next_enabled else "disabled",
        )
        return next_enabled

    def get_owasp_matrix(self) -> list[dict[str, Any]]:
        return [
            {
                "owasp_code": p.owasp_category.split("-")[0].strip(),
                "category_name": p.owasp_category,
                "plugin_name": p.name,
                "plugin_id": p.plugin_id,
                "cwe": p.cwe_id,
                "default_severity": p.default_severity.value,
                "status": "Active" if p.enabled else "Disabled",
            }
            for p in self.plugins.values()
        ]

    async def execute_all(
        self,
        scan_id: str,
        endpoints: list[DiscoveredEndpoint],
        recon_data: Any,
        log_callback=None,
        active_plugins: list[str] | None = None,
    ) -> list[VulnerabilityFinding]:
        """Run all enabled OWASP security plugins concurrently."""
        findings: list[VulnerabilityFinding] = []
        enabled_plugins = [
            p for p in self.plugins.values()
            if p.enabled and (active_plugins is None or p.plugin_id in active_plugins)
        ]

        if log_callback:
            await log_callback(f"Dispatching {len(enabled_plugins)} OWASP security plugins across {len(endpoints)} target endpoints...", "INFO")

        limits = httpx.Limits(max_keepalive_connections=40, max_connections=80)
        client_timeout = httpx.Timeout(connect=2.5, read=4.5, write=2.5, pool=2.5)
        async with httpx.AsyncClient(timeout=client_timeout, **tls_policy.client_kwargs(follow_redirects=True, limits=limits)) as client:
            async def run_single_plugin_task(plugin: BaseSecurityPlugin):
                try:
                    res = await asyncio.wait_for(
                        plugin.run(scan_id, client, endpoints, recon_data, log_callback),
                        timeout=12.0,
                    )
                    return res or []
                except Exception as e:
                    if log_callback:
                        await log_callback(f"Plugin {plugin.name} error: {e!s}", "WARN")
                    return []

            results = await asyncio.gather(*(run_single_plugin_task(p) for p in enabled_plugins), return_exceptions=True)
            for r in results:
                if isinstance(r, list):
                    findings.extend(r)
        return findings

    async def run_single_plugin(self, plugin_id: str, target: str, scan_id: str | None = None) -> dict[str, Any]:
        """Executes a single specified OWASP plugin against target URL cleanly."""
        plugin = self.get_plugin(plugin_id)
        if not plugin:
            return {"status": "ERROR", "error": f"Plugin '{plugin_id}' not found", "findings": []}

        res = await self.execute_plugin(plugin_id, request={"target": target, "scan_id": scan_id or "adhoc_plugin_scan"}, trigger_type="owasp_single")
        return {
            "status": "COMPLETED" if res.success else "ERROR",
            "plugin_id": plugin_id,
            "plugin_name": plugin.name,
            "owasp_category": plugin.owasp_category,
            "target": target,
            "findings_count": len(res.findings),
            "findings": res.findings,
            "passed": len(res.findings) == 0,
            **({"error": res.error} if res.error else {}),
        }

    async def run_all_enabled_plugins(self, target: str, scan_id: str | None = None) -> dict[str, Any]:
        """Runs all enabled OWASP Top 10 plugins against target URL."""
        target_clean = target if target.startswith(("http://", "https://")) else f"https://{target}"
        endpoint = DiscoveredEndpoint(url=target_clean, method="GET")
        findings = await self.execute_all(scan_id=scan_id or "owasp_audit", endpoints=[endpoint], recon_data={})

        from core.database import db
        for f in findings:
            try:
                db.save_finding(f)
            except Exception:
                logger.debug("Suppressed finding persistence error", exc_info=True)

        return {
            "status": "COMPLETED",
            "target": target,
            "total_plugins": len(self.plugins),
            "enabled_plugins": sum(1 for p in self.plugins.values() if p.enabled),
            "findings_count": len(findings),
            "findings": [f.model_dump() if hasattr(f, "model_dump") else f for f in findings],
        }

    # ------------------------------------------------------------------
    # Full Platform Plugin Lifecycle Management (Phase AA)
    # ------------------------------------------------------------------
    def _serialize_plugin_record(self, row: dict[str, Any], include_details: bool = False) -> dict[str, Any]:
        pid = row["plugin_id"]
        manifest_raw = json.loads(row.get("manifest_json") or "{}")
        schema = manifest_raw.get("configuration_schema") or {}
        deps = plugin_store.get_plugin_dependencies(pid)
        perms = plugin_store.get_plugin_permissions(pid)
        config_sanitized = plugin_store.get_sanitized_config(pid, schema=schema)

        legacy = self.plugins.get(pid)
        payload: dict[str, Any] = {
            "id": pid,
            "plugin_id": pid,
            "name": row["name"],
            "display_name": row["display_name"],
            "version": row["version"],
            "description": manifest_raw.get("description", ""),
            "category": row["category"],
            "source": row["source"],
            "state": row["state"],
            "installed": bool(row["installed"]),
            "enabled": bool(row["enabled"]),
            "compatible": bool(row["compatible"]),
            "approved": bool(row["approved"]),
            "trust_level": row["trust_level"],
            "isolation_mode": row["isolation_mode"],
            "checksum_sha256": row.get("checksum_sha256") or "",
            "minimum_snmk_version": manifest_raw.get("minimum_snmk_version", "2.0.0"),
            "installed_at": row.get("installed_at"),
            "updated_at": row.get("updated_at"),
            "last_executed_at": row.get("last_executed_at"),
            "last_status": row.get("last_status"),
            "last_duration_ms": row.get("last_duration_ms"),
            "last_error": row.get("last_error"),
            "health_status": row.get("health_status") or "UNKNOWN",
            "permissions": PluginPermissionManager.describe_permissions(manifest_raw.get("permissions") or []),
            "permission_grants": perms,
            "dependencies": deps,
            "configuration_schema": schema,
            "configuration": config_sanitized,
            # Legacy compatibility metadata
            "owasp_category": legacy.owasp_category if legacy else row["category"].upper(),
            "cwe_id": legacy.cwe_id if legacy else manifest_raw.get("category", "PLUGIN").upper(),
            "default_severity": legacy.default_severity.value if legacy else "INFO",
        }
        if include_details:
            payload["versions"] = plugin_store.get_versions(pid)
            payload["executions"] = plugin_store.get_execution_history(pid, limit=25)
            payload["logs"] = plugin_store.get_execution_logs(pid, limit=50)
            payload["installation_history"] = plugin_store.get_install_history(pid, limit=25)
            payload["manifest"] = manifest_raw
        return payload

    def list_managed_plugins(
        self,
        *,
        category: str | None = None,
        state: str | None = None,
        search: str | None = None,
    ) -> list[dict[str, Any]]:
        rows = plugin_store.list_plugin_rows()
        out: list[dict[str, Any]] = []
        q = (search or "").strip().lower()
        cat_filter = (category or "").strip().lower()
        state_filter = (state or "").strip().lower()

        for row in rows:
            if cat_filter and row["category"].lower() != cat_filter:
                continue
            if state_filter and row["state"].lower() != state_filter:
                continue
            rec = self._serialize_plugin_record(row, include_details=False)
            if q and not any(
                q in str(rec.get(field, "")).lower()
                for field in ("plugin_id", "name", "display_name", "description", "category")
            ):
                continue
            out.append(rec)
        return out

    def get_managed_plugin(self, plugin_id: str, include_details: bool = True) -> dict[str, Any] | None:
        row = plugin_store.get_plugin_row(plugin_id)
        if not row:
            return None
        return self._serialize_plugin_record(row, include_details=include_details)

    def get_overview(self) -> dict[str, Any]:
        rows = plugin_store.list_plugin_rows()
        by_category: dict[str, int] = {}
        for row in rows:
            cat = row["category"]
            by_category[cat] = by_category.get(cat, 0) + 1
        return {
            "snmk_version": SNMK_VERSION,
            "total": len(rows),
            "installed": sum(1 for r in rows if r["installed"]),
            "enabled": sum(1 for r in rows if r["enabled"] and r["installed"]),
            "disabled": sum(1 for r in rows if r["installed"] and not r["enabled"]),
            "failed": sum(1 for r in rows if r["state"] == "failed" or r["last_status"] == "FAILED"),
            "running": sum(1 for r in rows if r["state"] == "running"),
            "categories": by_category,
            "recent_events": plugin_event_bus.list_recent(limit=20),
        }

    def validate_package(
        self,
        raw_manifest: dict[str, Any],
        *,
        package_dir: Path | None = None,
        source: str = "third_party",
        check_duplicate: bool = False,
    ) -> dict[str, Any]:
        manifest, digest = validate_manifest_and_package(raw_manifest, package_dir=package_dir, source=source)
        pid = manifest.resolved_id
        if check_duplicate and plugin_store.get_plugin_row(pid) is not None:
            raise PluginValidationError(f"Plugin '{pid}' is already registered")
        installed_ids = {r["plugin_id"] for r in plugin_store.list_plugin_rows() if r.get("installed")}
        deps = DependencyResolver.check_dependencies(manifest, {**self._manifests, pid: manifest}, installed_ids=installed_ids)
        return {
            "valid": True,
            "plugin_id": pid,
            "version": manifest.version,
            "category": manifest.category.value,
            "trust_level": manifest.trust_level,
            "isolation_mode": manifest.isolation_mode,
            "requires_approval": manifest.requires_approval,
            "checksum_sha256": digest,
            "dependencies": deps,
            "permissions": PluginPermissionManager.describe_permissions(manifest.permissions),
        }

    async def register_package(
        self,
        raw_manifest: dict[str, Any],
        *,
        script_code: str | None = None,
        actor: str = "admin",
        approved: bool = False,
        install: bool = True,
    ) -> dict[str, Any]:
        """Validate and register a custom third-party plugin package safely on disk + DB."""
        pre_manifest, _ = validate_manifest_and_package(raw_manifest, package_dir=None, source="third_party")
        pid = pre_manifest.resolved_id
        if not approved:
            raise PluginSecurityError("Explicit approval ('approved=true') is required before installing third-party plugins")

        existing = plugin_store.get_plugin_row(pid)
        if existing is not None and existing.get("state") != "uninstalled":
            raise PluginValidationError(f"Duplicate plugin registration denied for '{pid}'")

        packages_root = os.path.normpath(os.path.realpath(str(self.packages_dir)))
        pkg_dir_str = os.path.normpath(os.path.realpath(str(self.packages_dir / pid)))
        if not pkg_dir_str.startswith(packages_root + os.sep):
            raise PluginSecurityError("Invalid package destination directory")
        pkg_dir = Path(pkg_dir_str)

        # Validate relative entry point before writing any file
        ep_rel = pre_manifest.entry_point
        pkg_dir.mkdir(parents=True, exist_ok=True)
        try:
            from plugins.security import resolve_safe_entry_point
            entry_path = resolve_safe_entry_point(pkg_dir, ep_rel)
            if script_code is not None:
                entry_path.parent.mkdir(parents=True, exist_ok=True)
                entry_path.write_text(script_code, encoding="utf-8")

            manifest, digest = validate_manifest_and_package(raw_manifest, package_dir=pkg_dir, source="third_party")
            (pkg_dir / "plugin.json").write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
        except Exception:
            shutil.rmtree(pkg_dir, ignore_errors=True)
            raise

        self._manifests[pid] = manifest
        self._package_dirs[pid] = pkg_dir
        self._checksums[pid] = digest

        installed_ids = {r["plugin_id"] for r in plugin_store.list_plugin_rows() if r.get("installed")}
        deps = DependencyResolver.check_dependencies(manifest, self._manifests, installed_ids=installed_ids)
        plugin_store.upsert_plugin(
            manifest,
            source="third_party",
            state="enabled" if (install and manifest.enabled_by_default) else ("installed" if install else "registered"),
            installed=install,
            enabled=bool(install and manifest.enabled_by_default),
            compatible=True,
            approved=approved,
            checksum=digest,
            health_status="HEALTHY" if install else "UNKNOWN",
            preserve_existing_toggle=False,
        )
        plugin_store.set_permissions(pid, manifest.permissions, granted=approved, actor=actor)
        plugin_store.sync_dependencies(pid, deps)
        plugin_store.record_history(
            pid,
            "install" if install else "register",
            to_version=manifest.version,
            actor=actor,
            detail=f"Third-party plugin registered in subprocess isolation (sha256={digest[:12]})",
        )
        await plugin_event_bus.emit(
            "plugin.installed" if install else "plugin.validated",
            {"plugin_id": pid, "version": manifest.version, "summary": f"Registered {pid} v{manifest.version}"},
            actor=actor,
        )
        return self.get_managed_plugin(pid, include_details=True) or {}

    async def install_plugin(self, plugin_id: str, *, actor: str = "admin", approved: bool = False) -> dict[str, Any]:
        row = plugin_store.get_plugin_row(plugin_id)
        if not row:
            raise KeyError(f"Plugin '{plugin_id}' not found")
        manifest = self._manifests.get(plugin_id) or PluginManifest(**json.loads(row["manifest_json"]))
        if manifest.trust_level == "third_party" and not (approved or row.get("approved")):
            raise PluginSecurityError(f"Plugin '{plugin_id}' requires explicit approval before installation")

        deps = DependencyResolver.check_dependencies(
            manifest,
            self._manifests,
            installed_ids={r["plugin_id"] for r in plugin_store.list_plugin_rows() if r.get("installed")},
        )
        plugin_store.sync_dependencies(plugin_id, deps)
        missing_py = [d for d in deps if d["dep_type"] in ("python", "plugin") and not d["satisfied"]]
        if missing_py:
            raise PluginValidationError(f"Unsatisfied dependencies for '{plugin_id}': {[d['dependency_name'] for d in missing_py]}")

        should_enable = bool(manifest.enabled_by_default)
        plugin_store.set_permissions(plugin_id, manifest.permissions, granted=True, actor=actor)
        plugin_store.set_lifecycle_state(
            plugin_id,
            installed=True,
            enabled=should_enable,
            approved=True,
            state="enabled" if should_enable else "installed",
        )
        if plugin_id in self.plugins:
            self.plugins[plugin_id].enabled = should_enable
        plugin_store.record_history(plugin_id, "install", to_version=manifest.version, actor=actor, detail="Installed & verified")
        await plugin_event_bus.emit(
            "plugin.installed",
            {"plugin_id": plugin_id, "version": manifest.version, "summary": f"Installed {plugin_id} v{manifest.version}"},
            actor=actor,
        )
        return self.get_managed_plugin(plugin_id, include_details=True) or {}

    async def enable_plugin(self, plugin_id: str, *, actor: str = "admin", approved: bool = False) -> dict[str, Any]:
        row = plugin_store.get_plugin_row(plugin_id)
        if not row:
            raise KeyError(f"Plugin '{plugin_id}' not found")
        if not row.get("installed"):
            raise PluginValidationError(f"Plugin '{plugin_id}' must be installed before enabling")
        if row.get("trust_level") == "third_party" and not (row.get("approved") or approved):
            raise PluginSecurityError(f"Third-party plugin '{plugin_id}' lacks execution approval")

        manifest = self._manifests.get(plugin_id) or PluginManifest(**json.loads(row["manifest_json"]))
        if plugin_id in self.plugins:
            self.plugins[plugin_id].enabled = True
        if approved:
            plugin_store.set_permissions(plugin_id, manifest.permissions, granted=True, actor=actor)
        hc = self.check_health(plugin_id)
        plugin_store.set_lifecycle_state(plugin_id, enabled=True, approved=True, state="enabled", health_status=hc.status)
        plugin_store.record_history(plugin_id, "enable", to_version=manifest.version, actor=actor, detail="Plugin enabled")
        await plugin_event_bus.emit("plugin.enabled", {"plugin_id": plugin_id, "summary": f"Enabled {plugin_id}"}, actor=actor)
        return self.get_managed_plugin(plugin_id, include_details=True) or {}

    async def disable_plugin(self, plugin_id: str, *, actor: str = "admin") -> dict[str, Any]:
        row = plugin_store.get_plugin_row(plugin_id)
        if not row:
            raise KeyError(f"Plugin '{plugin_id}' not found")
        if plugin_id in self.plugins:
            self.plugins[plugin_id].enabled = False
        inst = self._instances.get(plugin_id)
        if inst:
            inst.shutdown()
        plugin_store.set_lifecycle_state(plugin_id, enabled=False, state="disabled", health_status="DISABLED")
        plugin_store.record_history(plugin_id, "disable", to_version=row["version"], actor=actor, detail="Plugin disabled")
        await plugin_event_bus.emit("plugin.disabled", {"plugin_id": plugin_id, "summary": f"Disabled {plugin_id}"}, actor=actor)
        return self.get_managed_plugin(plugin_id, include_details=True) or {}

    async def configure_plugin(self, plugin_id: str, config: dict[str, Any], *, actor: str = "admin") -> dict[str, Any]:
        row = plugin_store.get_plugin_row(plugin_id)
        if not row:
            raise KeyError(f"Plugin '{plugin_id}' not found")
        manifest = self._manifests.get(plugin_id) or PluginManifest(**json.loads(row["manifest_json"]))
        inst = self._instances.get(plugin_id)
        ok, errors = inst.validate_config(config) if inst else validate_config_against_schema(config, manifest.configuration_schema)
        if not ok:
            raise PluginValidationError("; ".join(errors))

        sanitized = plugin_store.save_configuration(plugin_id, config, manifest.configuration_schema, actor=actor)
        if inst:
            inst.initialize(
                PluginContext(
                    plugin_id=plugin_id,
                    manifest=manifest,
                    config=plugin_store.get_runtime_config(plugin_id),
                    granted_permissions=plugin_store.get_granted_permissions(plugin_id),
                    workdir=self._package_dirs.get(plugin_id),
                    timeout_seconds=manifest.timeout_seconds,
                    actor=actor,
                )
            )
        plugin_store.record_history(plugin_id, "configure", to_version=manifest.version, actor=actor, detail="Updated encrypted/public config")
        await plugin_event_bus.emit("plugin.configured", {"plugin_id": plugin_id, "summary": f"Configured {plugin_id}"}, actor=actor)
        return {"plugin_id": plugin_id, "configuration": sanitized}

    def check_health(self, plugin_id: str) -> PluginHealthStatus:
        row = plugin_store.get_plugin_row(plugin_id)
        if not row:
            return PluginHealthStatus(plugin_id=plugin_id, healthy=False, status="UNAVAILABLE", message="Plugin not found")
        if not row.get("installed"):
            return PluginHealthStatus(plugin_id=plugin_id, healthy=False, status="UNAVAILABLE", message="Plugin is uninstalled")
        if not row.get("enabled"):
            return PluginHealthStatus(plugin_id=plugin_id, healthy=False, status="DISABLED", message="Plugin is currently disabled")

        inst = self._instances.get(plugin_id)
        if inst:
            hc = inst.health_check()
        else:
            pkg_dir = self._package_dirs.get(plugin_id)
            manifest = self._manifests.get(plugin_id)
            exists = bool(pkg_dir and manifest and (pkg_dir / manifest.entry_point).is_file())
            hc = PluginHealthStatus(
                plugin_id=plugin_id,
                healthy=exists,
                status="HEALTHY" if exists else "UNAVAILABLE",
                message="Isolated third-party entry point present" if exists else "Third-party entry point missing",
            )
        plugin_store.set_lifecycle_state(plugin_id, health_status=hc.status)
        return hc

    async def execute_plugin(
        self,
        plugin_id: str,
        *,
        request: dict[str, Any] | None = None,
        actor: str = "system",
        trigger_type: str = "manual",
    ) -> PluginExecutionResult:
        row = plugin_store.get_plugin_row(plugin_id)
        if not row:
            raise KeyError(f"Plugin '{plugin_id}' not found")
        if not row.get("installed"):
            raise PluginValidationError(f"Plugin '{plugin_id}' is not installed")
        if not row.get("enabled"):
            raise PluginValidationError(f"Plugin '{plugin_id}' is disabled")

        manifest = self._manifests.get(plugin_id) or PluginManifest(**json.loads(row["manifest_json"]))
        if manifest.trust_level == "third_party" and not row.get("approved"):
            raise PluginSecurityError(f"Plugin '{plugin_id}' requires explicit approval before execution")

        granted_perms = plugin_store.get_granted_permissions(plugin_id)
        PluginPermissionManager.assert_permissions(plugin_id, manifest.permissions, granted_perms, actor=actor)

        deps = plugin_store.get_plugin_dependencies(plugin_id)
        unsat_py = [d for d in deps if d["dep_type"] in ("python", "plugin") and not d["satisfied"]]
        if unsat_py:
            raise PluginValidationError(f"Missing required dependencies for '{plugin_id}': {[d['dependency_name'] for d in unsat_py]}")

        execution_id = f"pexec_{uuid.uuid4().hex[:12]}"
        req_payload = dict(request or {})
        target = str(req_payload.get("target") or req_payload.get("domain") or req_payload.get("endpoint_url") or "").strip() or None
        plugin_store.record_execution_start(execution_id, plugin_id, trigger_type=trigger_type, actor=actor, target=target)
        plugin_store.append_log(execution_id, plugin_id, "INFO", f"Started {plugin_id} v{manifest.version} (isolation={manifest.isolation_mode})")
        await plugin_event_bus.emit("plugin.started", {"plugin_id": plugin_id, "execution_id": execution_id, "target": target, "summary": f"Started {plugin_id}"}, actor=actor)

        t0 = time.monotonic()
        runtime_cfg = plugin_store.get_runtime_config(plugin_id)
        ctx = PluginContext(
            plugin_id=plugin_id,
            manifest=manifest,
            config=runtime_cfg,
            granted_permissions=granted_perms,
            workdir=self._package_dirs.get(plugin_id),
            timeout_seconds=manifest.timeout_seconds,
            execution_id=execution_id,
            actor=actor,
            _log_sink=lambda lvl, msg: plugin_store.append_log(execution_id, plugin_id, lvl, msg),
        )

        try:
            if manifest.isolation_mode == "subprocess" or manifest.trust_level == "third_party":
                packages_root = os.path.normpath(os.path.realpath(str(self.packages_dir)))
                pkg_dir_str = os.path.normpath(os.path.realpath(str(
                    self._package_dirs.get(plugin_id) or (self.packages_dir / plugin_id)
                )))
                if not pkg_dir_str.startswith(packages_root + os.sep):
                    raise PluginSecurityError("Invalid plugin package directory")
                result = await run_sandboxed_plugin(
                    manifest,
                    Path(pkg_dir_str),
                    request=req_payload,
                    config=runtime_cfg,
                    granted_permissions=granted_perms,
                    execution_id=execution_id,
                )
            else:
                inst = self._instances.get(plugin_id)
                if not inst:
                    inst = _load_builtin_instance(manifest)
                    self._instances[plugin_id] = inst
                inst.initialize(ctx)
                result = await asyncio.wait_for(
                    invoke_plugin_execute(inst, req_payload, ctx),
                    timeout=float(manifest.timeout_seconds),
                )
                result.execution_id = execution_id
                result.duration_ms = round(elapsed_seconds(t0) * 1000.0, 2)
                result.completed_at = utc_iso()
        except asyncio.TimeoutError:
            result = PluginExecutionResult(
                execution_id=execution_id,
                plugin_id=plugin_id,
                status="FAILED",
                success=False,
                executed=True,
                summary=f"Timed out after {manifest.timeout_seconds}s",
                error=f"Plugin execution timed out after {manifest.timeout_seconds}s",
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                completed_at=utc_iso(),
            )
        except Exception as exc:
            err = safe_error("Plugin execution failed.", exc)
            result = PluginExecutionResult(
                execution_id=execution_id,
                plugin_id=plugin_id,
                status="FAILED",
                success=False,
                executed=True,
                summary=err,
                error=err,
                duration_ms=round(elapsed_seconds(t0) * 1000.0, 2),
                completed_at=utc_iso(),
            )

        if result.error:
            result.error = redact_plugin_log(result.error)
        plugin_store.append_log(
            execution_id,
            plugin_id,
            "ERROR" if result.status == "FAILED" else "INFO",
            f"Finished status={result.status} ({result.duration_ms}ms): {result.error or result.summary}",
        )
        plugin_store.record_execution_finish(result, restore_state="enabled")
        audit_log.record(
            action="plugin.executed",
            resource=plugin_id,
            status=result.status,
            detail=result.summary or (result.error or ""),
            actor=actor,
        )
        evt_name = "plugin.completed" if result.status != "FAILED" else "plugin.failed"
        await plugin_event_bus.emit(
            evt_name,
            {"plugin_id": plugin_id, "execution_id": execution_id, "status": result.status, "summary": result.summary or result.error or ""},
            actor=actor,
        )
        if result.findings:
            await plugin_event_bus.emit(
                "vulnerability.detected",
                {"plugin_id": plugin_id, "count": len(result.findings), "summary": f"{len(result.findings)} finding(s) from {plugin_id}"},
                actor=actor,
            )
        return result

    async def update_plugin(self, plugin_id: str, new_manifest_data: dict[str, Any], *, actor: str = "admin") -> dict[str, Any]:
        row = plugin_store.get_plugin_row(plugin_id)
        if not row:
            raise KeyError(f"Plugin '{plugin_id}' not found")
        old_version = row["version"]
        source = row["trust_level"]
        pkg_dir = self._package_dirs.get(plugin_id)
        merged = {**json.loads(row["manifest_json"]), **new_manifest_data, "plugin_id": plugin_id, "name": row["name"]}
        manifest, digest = validate_manifest_and_package(merged, package_dir=pkg_dir, source=source)

        if parse_semver(manifest.version) < parse_semver(old_version):
            raise PluginValidationError(f"Downgrade blocked: new version {manifest.version} < current {old_version}")

        plugin_store.set_lifecycle_state(plugin_id, state="updating")
        self._manifests[plugin_id] = manifest
        if pkg_dir and (pkg_dir / "plugin.json").exists():
            (pkg_dir / "plugin.json").write_text(manifest.model_dump_json(indent=2), encoding="utf-8")

        restored_state = "enabled" if row["enabled"] else ("installed" if row["installed"] else "registered")
        plugin_store.upsert_plugin(
            manifest,
            source=row["source"],
            state=restored_state,
            installed=bool(row["installed"]),
            enabled=bool(row["enabled"]),
            compatible=True,
            approved=bool(row["approved"]),
            checksum=digest or row.get("checksum_sha256") or "",
            preserve_existing_toggle=True,
        )
        plugin_store.set_lifecycle_state(plugin_id, state=restored_state)
        plugin_store.record_history(plugin_id, "update", from_version=old_version, to_version=manifest.version, actor=actor, detail="Updated plugin package")
        await plugin_event_bus.emit(
            "plugin.updated",
            {"plugin_id": plugin_id, "from_version": old_version, "to_version": manifest.version, "summary": f"Updated {plugin_id} {old_version}->{manifest.version}"},
            actor=actor,
        )
        return self.get_managed_plugin(plugin_id, include_details=True) or {}

    async def uninstall_plugin(self, plugin_id: str, *, actor: str = "admin", remove_files: bool = False) -> dict[str, Any]:
        row = plugin_store.get_plugin_row(plugin_id)
        if not row:
            raise KeyError(f"Plugin '{plugin_id}' not found")
        if plugin_id in self.plugins:
            raise PluginSecurityError(f"Built-in core OWASP plugin '{plugin_id}' cannot be uninstalled (use disable instead)")

        inst = self._instances.pop(plugin_id, None)
        if inst:
            inst.shutdown()
        manifest = self._manifests.get(plugin_id)
        if manifest:
            plugin_store.set_permissions(plugin_id, manifest.permissions, granted=False, actor=actor)

        should_purge = bool(remove_files and row.get("trust_level") == "third_party")
        plugin_store.delete_third_party_plugin(plugin_id, purge=should_purge)
        if should_purge:
            pkg_dir = self._package_dirs.pop(plugin_id, None)
            if pkg_dir and pkg_dir.resolve().is_relative_to(self.packages_dir.resolve()):
                shutil.rmtree(pkg_dir, ignore_errors=True)
            self._manifests.pop(plugin_id, None)

        plugin_store.record_history(plugin_id, "uninstall", from_version=row["version"], actor=actor, detail="Safely uninstalled plugin")
        await plugin_event_bus.emit("plugin.uninstalled", {"plugin_id": plugin_id, "summary": f"Uninstalled {plugin_id}"}, actor=actor)
        return self.get_managed_plugin(plugin_id, include_details=True) or {"plugin_id": plugin_id, "state": "uninstalled"}


class _LazyPluginManager:
    """Defer discovery and database writes until a caller needs the manager."""

    def __init__(self):
        self._lock = threading.Lock()
        self._instance: SecurityPluginManager | None = None

    def __getattr__(self, name: str) -> Any:
        if self._instance is None:
            with self._lock:
                if self._instance is None:
                    self._instance = SecurityPluginManager()
        return getattr(self._instance, name)


plugin_manager = _LazyPluginManager()
