"""
SNMK Subprocess Plugin Sandbox Runner
Executes untrusted or subprocess-isolated plugins in an isolated Python child
process (`python -I`) with stripped environment variables, temporary workdir,
POSIX resource caps (when available), strict wall-clock timeouts, and JSON IPC.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import textwrap
import time
from pathlib import Path
from typing import Any

from core.error_sanitizer import safe_error
from core.time_utils import utc_iso
from plugins.sdk import PluginExecutionResult, PluginManifest
from plugins.security import redact_plugin_log, resolve_safe_entry_point

_CHILD_HARNESS = textwrap.dedent(
    """
    import importlib.util
    import json
    import os
    import pathlib
    import sys

    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (15, 15))
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
    except Exception:
        pass

    payload = json.loads(sys.stdin.read() or "{}")
    entry_path = pathlib.Path(payload["entry_path"]).resolve()
    plugin_dir = pathlib.Path(payload["plugin_dir"]).resolve()
    if not entry_path.is_relative_to(plugin_dir):
        print(json.dumps({"status": "FAILED", "success": False, "error": "Sandbox path violation"}))
        sys.exit(2)

    granted = set(payload.get("granted_permissions") or [])
    request_data = payload.get("request") or {}
    config_data = payload.get("config") or {}
    context_info = {
        "plugin_id": payload.get("plugin_id"),
        "granted_permissions": sorted(granted),
        "config": config_data,
        "workdir": os.getcwd(),
    }

    spec = importlib.util.spec_from_file_location("snmk_sandboxed_plugin", str(entry_path))
    if spec is None or spec.loader is None:
        print(json.dumps({"status": "FAILED", "success": False, "error": "Unable to load entry module"}))
        sys.exit(3)

    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    if hasattr(mod, "run") and callable(mod.run):
        out = mod.run(request_data, context_info)
    elif hasattr(mod, "execute") and callable(mod.execute):
        out = mod.execute(request_data, context_info)
    else:
        raise RuntimeError("Sandboxed plugin must expose run(request, context) or execute(request, context)")

    if not isinstance(out, dict):
        out = {"status": "COMPLETED", "success": True, "data": {"result": out}}
    print(json.dumps(out, default=str))
    """
).strip()


async def run_sandboxed_plugin(
    manifest: PluginManifest,
    package_dir: Path,
    *,
    request: dict[str, Any],
    config: dict[str, Any],
    granted_permissions: set[str] | frozenset[str],
    execution_id: str,
) -> PluginExecutionResult:
    """Run an external/isolated plugin inside a child python -I process."""
    started_at = utc_iso()
    t0 = time.perf_counter()

    try:
        entry_file = resolve_safe_entry_point(package_dir, manifest.entry_point)
    except Exception as exc:
        return PluginExecutionResult(
            execution_id=execution_id,
            plugin_id=manifest.resolved_id,
            status="FAILED",
            success=False,
            executed=False,
            error=safe_error("Plugin sandbox path validation failed.", exc),
            started_at=started_at,
            completed_at=utc_iso(),
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    # Strictly clean child environment (no .env secrets or parent credentials)
    clean_env: dict[str, str] = {
        "SNMK_PLUGIN_SANDBOX": "1",
        "SNMK_PLUGIN_ID": manifest.resolved_id,
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for sys_var in ("PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP"):
        if os.environ.get(sys_var):
            clean_env[sys_var] = os.environ[sys_var]

    ipc_payload = json.dumps(
        {
            "plugin_id": manifest.resolved_id,
            "entry_path": str(entry_file),
            # entry_file was validated by resolve_safe_entry_point, so its
            # parent is the only directory path sent to the child.
            "plugin_dir": str(entry_file.parent),
            "granted_permissions": sorted(granted_permissions),
            "config": config,
            "request": request,
        },
        default=str,
    ).encode("utf-8")

    with tempfile.TemporaryDirectory(prefix=f"snmk_plug_{manifest.resolved_id}_") as tmp_dir:
        try:
            proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-I",
                "-c",
                _CHILD_HARNESS,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=tmp_dir,
                env=clean_env,
            )
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(ipc_payload),
                timeout=float(manifest.timeout_seconds),
            )
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await proc.wait()
            except Exception as exc:  # noqa: BLE001
                # The process may already have exited; nothing left to clean up.
                safe_error("Failed to terminate timed-out sandbox process.", exc)
            return PluginExecutionResult(
                execution_id=execution_id,
                plugin_id=manifest.resolved_id,
                status="FAILED",
                success=False,
                executed=True,
                summary=f"Plugin exceeded isolation timeout ({manifest.timeout_seconds}s)",
                error=f"Plugin execution timed out after {manifest.timeout_seconds}s",
                started_at=started_at,
                completed_at=utc_iso(),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        except Exception as exc:
            return PluginExecutionResult(
                execution_id=execution_id,
                plugin_id=manifest.resolved_id,
                status="FAILED",
                success=False,
                executed=False,
                error=safe_error("Subprocess execution failed.", exc),
                started_at=started_at,
                completed_at=utc_iso(),
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    stdout_text = redact_plugin_log(stdout_b.decode("utf-8", errors="replace").strip())
    stderr_text = redact_plugin_log(stderr_b.decode("utf-8", errors="replace").strip())

    if proc.returncode != 0:
        return PluginExecutionResult(
            execution_id=execution_id,
            plugin_id=manifest.resolved_id,
            status="FAILED",
            success=False,
            executed=True,
            summary="Isolated plugin process exited with error",
            error=stderr_text or stdout_text or f"Exit code {proc.returncode}",
            started_at=started_at,
            completed_at=utc_iso(),
            duration_ms=duration_ms,
        )

    last_line = stdout_text.splitlines()[-1] if stdout_text else "{}"
    try:
        parsed = json.loads(last_line)
    except json.JSONDecodeError:
        return PluginExecutionResult(
            execution_id=execution_id,
            plugin_id=manifest.resolved_id,
            status="FAILED",
            success=False,
            executed=True,
            error="Sandboxed plugin returned non-JSON output",
            data={"raw_stdout": stdout_text[:1000]},
            started_at=started_at,
            completed_at=utc_iso(),
            duration_ms=duration_ms,
        )

    status_val = str(parsed.get("status", "COMPLETED"))
    ok = bool(parsed.get("success", status_val == "COMPLETED"))
    return PluginExecutionResult(
        execution_id=execution_id,
        plugin_id=manifest.resolved_id,
        status=status_val,
        success=ok,
        executed=bool(parsed.get("executed", True)),
        summary=str(parsed.get("summary", "Sandboxed plugin execution finished")),
        data=parsed.get("data", parsed),
        findings=parsed.get("findings", []),
        warnings=[stderr_text] if stderr_text else list(parsed.get("warnings", [])),
        error=parsed.get("error"),
        started_at=started_at,
        completed_at=utc_iso(),
        duration_ms=duration_ms,
    )
