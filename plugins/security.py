"""
SNMK Plugin Security, Validation, Secret Protection & Dependency Resolution
Treats external/third-party plugins as untrusted by default and enforces
manifest integrity, permission allowlists, path containment, and secret isolation.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import shutil
from pathlib import Path
from typing import Any

import yaml

from core.app_security import redact_sensitive_evidence
from core.audit import audit as audit_log
from core.credentials import decrypt_secret_value, encrypt_secret_value, is_encrypted_secret_value, mask_secret
from core.version import __version__ as SNMK_VERSION
from plugins.sdk import (
    ALLOWED_PERMISSIONS,
    FORBIDDEN_PERMISSIONS,
    PERMISSION_METADATA,
    PluginManifest,
    parse_semver,
    version_satisfies,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
TOOLS_BIN_DIR = REPO_ROOT / "tools" / "bin"

_SECRET_FIELD_TOKENS = ("api_key", "apikey", "token", "secret", "password", "passwd", "credential")


class PluginValidationError(ValueError):
    """Raised when a plugin manifest or package fails validation."""


class PluginPermissionError(PermissionError):
    """Raised when a plugin lacks a required capability permission."""


class PluginSecurityError(RuntimeError):
    """Raised when a plugin violates containment, trust, or integrity policies."""


def is_secret_field(key: str, schema: dict[str, Any] | None = None) -> bool:
    """Return True if field is explicitly marked secret in schema or matches secret naming."""
    properties = (schema or {}).get("properties", {}) if isinstance(schema, dict) else {}
    prop_spec = properties.get(key) if isinstance(properties, dict) else None
    if isinstance(prop_spec, dict):
        if prop_spec.get("secret") is True or prop_spec.get("format") == "password":
            return True
    lower = (key or "").lower()
    return any(tok in lower for tok in _SECRET_FIELD_TOKENS)


def split_and_encrypt_config(
    config: dict[str, Any],
    schema: dict[str, Any] | None = None,
    existing_encrypted: dict[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Split plaintext config into public settings + encrypted secret blobs."""
    public_cfg: dict[str, Any] = {}
    encrypted_secrets: dict[str, str] = dict(existing_encrypted or {})
    for key, value in (config or {}).items():
        if is_secret_field(key, schema):
            if value is None:
                continue
            str_val = str(value).strip()
            # Keep existing secret intact if caller sent masked placeholder
            if not str_val or "***" in str_val:
                continue
            encrypted_secrets[key] = (
                str_val if is_encrypted_secret_value(str_val) else encrypt_secret_value(str_val)
            )
            public_cfg[key] = mask_secret(str_val)
        else:
            public_cfg[key] = value
    return public_cfg, encrypted_secrets


def decrypt_runtime_config(
    public_cfg: dict[str, Any] | None,
    encrypted_secrets: dict[str, str] | None,
) -> dict[str, Any]:
    """Assemble full runtime config strictly in memory for authorized plugin execution."""
    merged = dict(public_cfg or {})
    for key, blob in (encrypted_secrets or {}).items():
        merged[key] = decrypt_secret_value(blob)
    return merged


def sanitize_config_for_api(
    public_cfg: dict[str, Any] | None,
    encrypted_secrets: dict[str, str] | None = None,
    schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return UI/API-safe configuration dict where secrets are strictly masked."""
    sanitized: dict[str, Any] = {}
    for key, val in (public_cfg or {}).items():
        if is_secret_field(key, schema):
            sanitized[key] = mask_secret(str(val)) if val else "NOT CONFIGURED"
        else:
            sanitized[key] = val
    for key, blob in (encrypted_secrets or {}).items():
        sanitized[key] = "CONFIGURED (***masked***)" if blob else "NOT CONFIGURED"
        sanitized[f"has_{key}"] = bool(blob)
    return sanitized


def redact_plugin_log(text: str) -> str:
    """Redact credentials/tokens from plugin stdout/stderr/logs."""
    return str(redact_sensitive_evidence(text) or "")


def compute_sha256(file_path: Path) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as fh:
        for chunk in iter(lambda: fh.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_safe_entry_point(package_dir: Path, entry_point: str) -> Path:
    """Ensure entry_point stays strictly inside package_dir (no path traversal or absolute escape)."""
    ep = (entry_point or "").strip()
    if not ep or "\0" in ep:
        raise PluginSecurityError("Entry point path is empty or contains null bytes")
    if os.path.isabs(ep):
        raise PluginSecurityError(f"Absolute entry_point paths are forbidden: {ep!r}")
    # Validate the untrusted segments BEFORE building any path from them.
    ep_path = Path(ep)
    if ep_path.drive or ep_path.is_absolute() or ".." in ep_path.parts:
        raise PluginSecurityError(f"Entry point contains forbidden path segments: {ep!r}")

    # Canonical containment check (same commonpath pattern used elsewhere in
    # this codebase) so the resolved path can never leave the package root.
    root_resolved = os.path.realpath(str(package_dir))
    candidate_resolved = os.path.realpath(os.path.join(root_resolved, ep))
    if os.path.commonpath([root_resolved, candidate_resolved]) != root_resolved:
        raise PluginSecurityError(f"Entry point escapes plugin package directory: {ep!r}")
    return Path(candidate_resolved)


def load_manifest_file(manifest_path: Path) -> dict[str, Any]:
    """Load plugin.json or plugin.yaml safely."""
    raw_text = manifest_path.read_text(encoding="utf-8")
    if manifest_path.suffix.lower() in {".yaml", ".yml"}:
        loaded = yaml.safe_load(raw_text)
    else:
        loaded = json.loads(raw_text)
    if not isinstance(loaded, dict):
        raise PluginValidationError(f"Manifest {manifest_path.name} must decode to a key/value object")
    return loaded


def validate_manifest_and_package(
    raw_manifest: dict[str, Any],
    *,
    package_dir: Path | None = None,
    source: str = "builtin",
) -> tuple[PluginManifest, str]:
    """Validate manifest schema, SNMK version compatibility, permissions, path safety & integrity."""
    try:
        manifest = PluginManifest(**raw_manifest)
    except Exception as exc:
        raise PluginValidationError(f"Invalid manifest schema: {exc}") from exc

    # Version compatibility check against core.version.__version__
    try:
        if parse_semver(SNMK_VERSION) < parse_semver(manifest.minimum_snmk_version):
            raise PluginValidationError(
                f"Plugin '{manifest.resolved_id}' requires SNMK >= {manifest.minimum_snmk_version} (running {SNMK_VERSION})"
            )
    except ValueError as exc:
        raise PluginValidationError(str(exc)) from exc

    # Permission allowlist verification
    for perm in manifest.permissions:
        if perm in FORBIDDEN_PERMISSIONS:
            raise PluginSecurityError(f"Forbidden permission requested by '{manifest.resolved_id}': {perm!r}")
        if perm not in ALLOWED_PERMISSIONS:
            raise PluginValidationError(f"Unsupported permission in '{manifest.resolved_id}': {perm!r}")

    # Enforce subprocess isolation & approval requirement for third-party plugins
    if source == "third_party" or manifest.trust_level == "third_party":
        manifest.trust_level = "third_party"
        manifest.isolation_mode = "subprocess"
        manifest.requires_approval = True

    digest = ""
    if package_dir is not None:
        if ":" in manifest.entry_point and manifest.trust_level == "builtin":
            # Built-in adapter reference syntax: "plugins.adapters.security_tools:NmapPlugin"
            mod_name, _, attr_name = manifest.entry_point.partition(":")
            if not mod_name.startswith("plugins.adapters.") or not attr_name.isidentifier():
                raise PluginSecurityError(f"Invalid builtin module entry_point: {manifest.entry_point!r}")
            rel_mod = REPO_ROOT.joinpath(*mod_name.split(".")).with_suffix(".py")
            if not rel_mod.exists():
                raise PluginValidationError(f"Adapter module not found: {rel_mod}")
            digest = compute_sha256(rel_mod)
        else:
            entry_file = resolve_safe_entry_point(package_dir, manifest.entry_point)
            if not entry_file.exists() or not entry_file.is_file():
                raise PluginValidationError(f"Plugin entry_point file does not exist: {entry_file.name}")
            digest = compute_sha256(entry_file)
            if manifest.checksum_sha256 and manifest.checksum_sha256.lower() != digest.lower():
                raise PluginSecurityError(
                    f"Integrity checksum mismatch for '{manifest.resolved_id}': expected {manifest.checksum_sha256}, got {digest}"
                )

    return manifest, digest


class PluginPermissionManager:
    """Evaluates and enforces least-privilege permissions for plugin execution."""

    @staticmethod
    def describe_permissions(permissions: list[str]) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        for perm in permissions:
            meta = PERMISSION_METADATA.get(perm, {"risk": "unknown", "description": "Unrecognized permission"})
            out.append({"permission": perm, **meta})
        return out

    @staticmethod
    def assert_permissions(
        plugin_id: str,
        required: list[str],
        granted: set[str] | frozenset[str],
        *,
        actor: str = "system",
    ) -> None:
        missing = [perm for perm in required if perm not in granted]
        if missing:
            audit_log.record(
                action="plugin.permission_denied",
                resource=plugin_id,
                status="DENIED",
                detail=f"Missing granted permissions: {missing}",
                actor=actor,
            )
            raise PluginPermissionError(
                f"Plugin '{plugin_id}' denied: missing required permission(s) {missing}"
            )


class DependencyResolver:
    """Checks Python, binary, and inter-plugin dependencies plus cycle detection."""

    @staticmethod
    def check_dependencies(
        manifest: PluginManifest,
        known_manifests: dict[str, PluginManifest],
        installed_ids: set[str] | None = None,
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        installed_set = installed_ids or set()

        # 1. Python package dependencies
        for raw_dep in manifest.dependencies:
            dep_name, spec = _split_dep_spec(raw_dep)
            try:
                ver = importlib.metadata.version(dep_name)
                ok = version_satisfies(ver, spec)
                results.append({
                    "dependency_name": dep_name,
                    "version_spec": spec or "*",
                    "dep_type": "python",
                    "satisfied": ok,
                    "resolved_version": ver,
                    "detail": "OK" if ok else f"Installed {ver} does not satisfy {spec}",
                })
            except importlib.metadata.PackageNotFoundError:
                results.append({
                    "dependency_name": dep_name,
                    "version_spec": spec or "*",
                    "dep_type": "python",
                    "satisfied": False,
                    "resolved_version": None,
                    "detail": f"Python package '{dep_name}' is not installed",
                })

        # 2. External CLI / host binary dependencies (non-fatal unless tool directly invokes binary)
        for bin_name in manifest.binary_dependencies:
            found_path = _find_binary(bin_name)
            results.append({
                "dependency_name": bin_name,
                "version_spec": "binary",
                "dep_type": "binary",
                "satisfied": bool(found_path),
                "resolved_version": found_path or None,
                "detail": f"Found at {found_path}" if found_path else f"Host binary '{bin_name}' not installed",
            })

        # 3. Inter-plugin dependencies (with cycle check)
        cycles = detect_dependency_cycles(known_manifests)
        for plug_dep in manifest.plugin_dependencies:
            dep_id, spec = _split_dep_spec(plug_dep)
            dep_manifest = known_manifests.get(dep_id)
            if not dep_manifest:
                results.append({
                    "dependency_name": dep_id,
                    "version_spec": spec or "*",
                    "dep_type": "plugin",
                    "satisfied": False,
                    "resolved_version": None,
                    "detail": f"Required plugin '{dep_id}' is not registered",
                })
                continue
            ver_ok = version_satisfies(dep_manifest.version, spec)
            in_cycle = manifest.resolved_id in cycles
            inst_ok = dep_id in installed_set or not installed_set
            ok = ver_ok and not in_cycle and inst_ok
            detail = "OK"
            if in_cycle:
                detail = f"Dependency cycle detected involving '{manifest.resolved_id}'"
            elif not ver_ok:
                detail = f"Version {dep_manifest.version} fails constraint {spec}"
            elif not inst_ok:
                detail = f"Required plugin '{dep_id}' is not installed"
            results.append({
                "dependency_name": dep_id,
                "version_spec": spec or "*",
                "dep_type": "plugin",
                "satisfied": ok,
                "resolved_version": dep_manifest.version,
                "detail": detail,
            })

        return results


def _split_dep_spec(raw: str) -> tuple[str, str]:
    text = (raw or "").strip()
    for op in (">=", "<=", "==", "!=", ">", "<"):
        if op in text:
            idx = text.index(op)
            return text[:idx].strip(), text[idx:].strip()
    return text, ""


def _find_binary(binary_name: str) -> str | None:
    candidates = [binary_name]
    if os.name == "nt" and not binary_name.lower().endswith((".exe", ".bat", ".cmd")):
        candidates = [f"{binary_name}.exe", f"{binary_name}.bat", f"{binary_name}.cmd", binary_name]
    for cand in candidates:
        in_tools = TOOLS_BIN_DIR / cand
        if in_tools.is_file():
            return str(in_tools)
        on_path = shutil.which(cand)
        if on_path:
            return on_path
    return None


def detect_dependency_cycles(manifests: dict[str, PluginManifest]) -> set[str]:
    """Return IDs of plugins participating in a dependency cycle using 3-color DFS."""
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=visited
    cycle_nodes: set[str] = set()

    def dfs(node: str, stack: list[str]) -> None:
        state[node] = 1
        stack.append(node)
        m = manifests.get(node)
        if m:
            for dep in m.plugin_dependencies:
                dep_id, _ = _split_dep_spec(dep)
                st = state.get(dep_id, 0)
                if st == 1:
                    idx = stack.index(dep_id) if dep_id in stack else 0
                    cycle_nodes.update(stack[idx:])
                elif st == 0 and dep_id in manifests:
                    dfs(dep_id, stack)
        stack.pop()
        state[node] = 2

    for pid in manifests:
        if state.get(pid, 0) == 0:
            dfs(pid, [])
    return cycle_nodes
