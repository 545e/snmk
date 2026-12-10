"""
SNMK - Controlled Hydra authentication audit
============================================

THC-Hydra is integrated only for authorized authentication-hardening tests
against owner-approved test accounts in an isolated lab. The adapter is
plan-first: a request is validated and returns an auditable plan; execution
requires every guard to pass.

Mandatory guards for execution:

* explicit written-authorization confirmation from the caller;
* the target must be an authorized lab target (scope policy);
* exactly one owner-approved test account and a small, bounded password list;
* a hard attempt budget and a minimum delay between attempts;
* an optional testing time window;
* the service must be on a small safe allowlist;
* an emergency-stop switch (cancellation).

Recovered passwords are never logged or returned in clear text.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.scope_policy import scope_policy

__all__ = ["HydraEngine", "HydraError"]

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALLOWED_SERVICES = ("ssh", "ftp", "http-get", "https-get")
MAX_ATTEMPTS = 20
MIN_WAIT_SECONDS = 3
DEFAULT_WAIT_SECONDS = 5


class HydraError(ValueError):
    """Raised when an authentication audit request is not permitted."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class HydraEngine:
    _jobs: dict[str, dict[str, Any]] = {}
    _procs: dict[str, asyncio.subprocess.Process] = {}
    _cancelled: set[str] = set()

    @staticmethod
    def find_binary() -> str | None:
        for candidate in ("hydra", "hydra.exe"):
            bundled = PROJECT_ROOT / "tools" / "bin" / candidate
            if bundled.is_file():
                return str(bundled)
        return shutil.which("hydra") or shutil.which("hydra.exe")

    @classmethod
    def detect(cls) -> dict[str, Any]:
        binary = cls.find_binary()
        lab_available = bool(scope_policy.allow_lab_mode)
        return {
            "tool_id": "hydra",
            "installed": bool(binary),
            "binary_path": binary,
            "status": "READY" if (binary and lab_available) else ("NOT_INSTALLED" if not binary else "LAB_DISABLED"),
            "execution_enabled": bool(binary and lab_available),
            "message": "Hydra is available for authorized lab authentication audits."
            if (binary and lab_available)
            else "Hydra execution stays disabled outside an authorized lab.",
            "allowed_services": list(ALLOWED_SERVICES),
            "max_attempts": MAX_ATTEMPTS,
            "checked_at": _utc_now(),
        }

    @classmethod
    def build_plan(
        cls,
        *,
        target: str,
        service: str,
        username: str,
        passwords: list[str],
        port: int | None = None,
        authorized: bool = False,
        wait_seconds: int = DEFAULT_WAIT_SECONDS,
        window_start_hour: int | None = None,
        window_end_hour: int | None = None,
    ) -> dict[str, Any]:
        """Validates a request and returns the plan (no execution)."""
        reasons: list[str] = []
        if authorized is not True:
            reasons.append("Written authorization confirmation is required.")
        if service not in ALLOWED_SERVICES:
            reasons.append(f"Service must be one of: {', '.join(ALLOWED_SERVICES)}.")
        if not username or not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", username):
            reasons.append("Exactly one owner-approved test account is required.")
        if not passwords:
            reasons.append("A password list is required.")
        elif len(passwords) > MAX_ATTEMPTS:
            reasons.append(f"At most {MAX_ATTEMPTS} candidate passwords are allowed.")
        if len(set(passwords)) != len(passwords):
            reasons.append("Duplicate candidate passwords are not allowed.")
        if wait_seconds < MIN_WAIT_SECONDS:
            reasons.append(f"The delay between attempts must be at least {MIN_WAIT_SECONDS}s.")
        attempts = max(1, len(set(passwords)))
        if attempts > MAX_ATTEMPTS:
            reasons.append("Attempt budget exceeded.")

        host = (target or "").strip()
        if not host:
            reasons.append("A target host is required.")
        else:
            try:
                if not scope_policy.is_lab_target(host):
                    reasons.append("The target is not a configured lab target.")
                if not scope_policy.is_lab_authorized(host):
                    reasons.append("The target is not authorized for lab testing.")
            except Exception:
                reasons.append("The target could not be validated by the scope policy.")

        if window_start_hour is not None and window_end_hour is not None:
            hour = datetime.now(timezone.utc).hour
            in_window = window_start_hour <= hour <= window_end_hour if window_start_hour <= window_end_hour else (hour >= window_start_hour or hour <= window_end_hour)
            if not in_window:
                reasons.append("The current time is outside the authorized testing window.")

        return {
            "target": host,
            "service": service,
            "port": port,
            "username": username,
            "password_count": len(set(passwords)),
            "wait_seconds": wait_seconds,
            "attempt_budget": MAX_ATTEMPTS,
            "authorized": authorized is True,
            "executable": not reasons,
            "refusal_reasons": reasons,
            "created_at": _utc_now(),
        }

    @classmethod
    async def run_audit(
        cls,
        *,
        target: str,
        service: str,
        username: str,
        passwords: list[str],
        port: int | None = None,
        authorized: bool = False,
        wait_seconds: int = DEFAULT_WAIT_SECONDS,
        window_start_hour: int | None = None,
        window_end_hour: int | None = None,
        timeout: int = 300,
    ) -> dict[str, Any]:
        plan = cls.build_plan(
            target=target, service=service, username=username, passwords=passwords,
            port=port, authorized=authorized, wait_seconds=wait_seconds,
            window_start_hour=window_start_hour, window_end_hour=window_end_hour,
        )
        if not plan["executable"]:
            raise HydraError("; ".join(plan["refusal_reasons"]))
        binary = cls.find_binary()
        job_id = f"hydra_{uuid.uuid4().hex[:10]}"
        job: dict[str, Any] = {
            "job_id": job_id, "tool_id": "hydra", "target": target, "service": service,
            "status": "UNAVAILABLE" if not binary else "RUNNING",
            "attempts_planned": plan["password_count"], "found": False,
            "masked_result": None, "started_at": _utc_now(), "completed_at": None,
            "message": None,
        }
        cls._jobs[job_id] = job
        if not binary:
            job["message"] = "Hydra is not installed on the host."
            return dict(job)

        work_dir = Path(tempfile.mkdtemp(prefix="snmk_hydra_"))
        password_file = work_dir / "candidates.txt"
        # Owner-only permissions: the candidate list is sensitive and is
        # deleted together with the whole work directory in `finally`.
        fd = os.open(str(password_file), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(passwords) + "\n")
        try:
            os.chmod(password_file, 0o600)
        except OSError as exc:
            logging.getLogger(__name__).debug("Could not tighten permissions on the candidate file: %s", exc)
        output_file = work_dir / "hydra.out"
        command = [binary, "-l", username, "-P", str(password_file), "-t", "1", "-W", str(wait_seconds), "-f", "-o", str(output_file)]
        if port:
            command += ["-s", str(port)]
        command += [target, service]
        job["command_summary"] = f"hydra -l {username} -P <candidates> -t 1 -W {wait_seconds} -f {target} {service}"

        try:
            proc = await asyncio.create_subprocess_exec(
                *command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            cls._procs[job_id] = proc
            try:
                await asyncio.wait_for(proc.communicate(), timeout=timeout)
                job["status"] = "COMPLETED"
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                job["status"] = "TIMED_OUT"
            finally:
                cls._procs.pop(job_id, None)
            if job_id in cls._cancelled:
                job["status"] = "CANCELLED"
            found = cls._parse_output(output_file)
            job["found"] = bool(found)
            job["masked_result"] = found
        except OSError as exc:
            job["status"] = "FAILED"
            job["message"] = f"Could not start Hydra: {exc.__class__.__name__}."
        finally:
            # Destroy the candidate list and any clear-text credential output.
            shutil.rmtree(work_dir, ignore_errors=True)
            job["completed_at"] = _utc_now()
        return dict(job)

    @staticmethod
    def _parse_output(output_file: Path) -> dict[str, str] | None:
        """Parses Hydra's output but returns only a masked credential."""
        if not output_file.is_file():
            return None
        for line in output_file.read_text(encoding="utf-8", errors="replace").splitlines():
            match = re.search(r"login:\s*(\S+)\s+password:\s*(\S+)", line)
            if match:
                secret = match.group(2)
                return {
                    "username": match.group(1),
                    "password_masked": f"{secret[0]}{'*' * max(0, len(secret) - 1)} ({len(secret)} chars)",
                }
        return None

    @classmethod
    def get_job(cls, job_id: str) -> dict[str, Any] | None:
        job = cls._jobs.get(job_id)
        return dict(job) if job else None

    @classmethod
    def list_jobs(cls) -> list[dict[str, Any]]:
        return [dict(job) for job in cls._jobs.values()]

    @classmethod
    async def cancel_job(cls, job_id: str) -> bool:
        cls._cancelled.add(job_id)
        proc = cls._procs.get(job_id)
        job = cls._jobs.get(job_id)
        if proc is None or job is None:
            return False
        proc.terminate()
        job["status"] = "CANCELLED"
        job["completed_at"] = _utc_now()
        return True
