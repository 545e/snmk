"""
SNMK - Hashcat offline password audit
=====================================

Runs Hashcat only against an owner-supplied hash dataset, in an isolated
worker directory, with a bounded runtime. It never touches a live
authentication system and never returns recovered plaintext: only masked,
length-preserving summaries. The full potfile stays in the protected work
directory.

The audit requires an explicit authorization confirmation from the caller.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from core.app_security import safe_resolve_path

__all__ = ["HashcatEngine", "HashcatError"]

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WORK_ROOT = Path(os.environ.get("HASHCAT_WORK_ROOT", str(PROJECT_ROOT / "data" / "hashcat")))
MAX_HASH_FILE_BYTES = 10 * 1024 * 1024

# Conservative identification of common hash formats. A mode is a candidate,
# never an authoritative answer; the operator confirms it.
_HASH_MODES: list[dict[str, Any]] = [
    {"mode": 0, "name": "MD5", "re": r"^[a-f0-9]{32}$"},
    {"mode": 100, "name": "SHA1", "re": r"^[a-f0-9]{40}$"},
    {"mode": 1400, "name": "SHA256", "re": r"^[a-f0-9]{64}$"},
    {"mode": 1700, "name": "SHA512", "re": r"^[a-f0-9]{128}$"},
    {"mode": 1000, "name": "NTLM", "re": r"^[a-f0-9]{32}$"},
    {"mode": 500, "name": "md5crypt", "re": r"^\$1\$[./A-Za-z0-9]{1,8}\$.{22}$"},
    {"mode": 3200, "name": "bcrypt", "re": r"^\$2[aby]?\$\d{2}\$.{53}$"},
    {"mode": 1800, "name": "sha512crypt", "re": r"^\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$.{86}$"},
    {"mode": 5500, "name": "NetNTLMv1", "re": r"^[^:]+::[^:]+:[a-f0-9]{48}:[a-f0-9]{16}:[a-f0-9]{16}$"},
]


class HashcatError(ValueError):
    """Raised for invalid or unauthorized audit requests."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def mask_secret(plaintext: str) -> str:
    """Returns a non-reversible-ish summary: first/last char and length."""
    text = plaintext or ""
    if len(text) <= 2:
        return f"{'*' * len(text)} ({len(text)} chars)"
    return f"{text[0]}{'*' * (len(text) - 2)}{text[-1]} ({len(text)} chars)"


class HashcatEngine:
    """Detection, hash identification and bounded offline audits."""

    _jobs: dict[str, dict[str, Any]] = {}
    _procs: dict[str, asyncio.subprocess.Process] = {}

    # ------------------------------------------------------------------
    # Detection
    # ------------------------------------------------------------------
    @staticmethod
    def find_binary() -> str | None:
        for candidate in ("hashcat", "hashcat.exe"):
            bundled = PROJECT_ROOT / "tools" / "bin" / candidate
            if bundled.is_file():
                return str(bundled)
        return shutil.which("hashcat") or shutil.which("hashcat.exe")

    @classmethod
    def detect(cls) -> dict[str, Any]:
        binary = cls.find_binary()
        return {
            "tool_id": "hashcat",
            "installed": bool(binary),
            "binary_path": binary,
            "status": "READY" if binary else "NOT_INSTALLED",
            "execution_mode": "Offline hash audit (isolated worker)",
            "message": "Hashcat is available for authorized offline audits."
            if binary else "Hashcat was not found on the host.",
            "gpu_worker": "detected at runtime by hashcat -I" if binary else "unavailable",
            "checked_at": _utc_now(),
        }

    # ------------------------------------------------------------------
    # Identification
    # ------------------------------------------------------------------
    @staticmethod
    def identify_hash(hash_value: str) -> dict[str, Any]:
        """Returns candidate hash modes. Never claims certainty."""
        value = (hash_value or "").strip()
        if not value:
            raise HashcatError("A hash value is required.")
        candidates = [
            {"mode": item["mode"], "name": item["name"]}
            for item in _HASH_MODES
            if re.fullmatch(item["re"], value)
        ]
        return {
            "hash_length": len(value),
            "prefix": value[:7] + ("..." if len(value) > 7 else ""),
            "candidates": candidates,
            "note": "Candidates are heuristic. Confirm the mode before running an audit."
            if len(candidates) != 1 else "Single matching mode.",
        }

    # ------------------------------------------------------------------
    # Audit execution
    # ------------------------------------------------------------------
    @staticmethod
    def _confined_hash_path(path: str) -> Path:
        root = WORK_ROOT.resolve()
        root.mkdir(parents=True, exist_ok=True)
        try:
            candidate = Path(safe_resolve_path(str(root), path))
        except Exception as exc:  # noqa: BLE001 - containment refusal is reported as a domain error
            raise HashcatError(f"The hash file must live inside the hashcat work root ({root}).") from exc
        if not candidate.is_file():
            raise HashcatError("Hash file not found.")
        if candidate.stat().st_size > MAX_HASH_FILE_BYTES:
            raise HashcatError("Hash file exceeds the 10 MB limit.")
        return candidate

    @staticmethod
    def _confined_wordlist(path: str) -> Path:
        """The wordlist is read by hashcat, so it is confined like the hash file."""
        root = WORK_ROOT.resolve()
        root.mkdir(parents=True, exist_ok=True)
        try:
            candidate = Path(safe_resolve_path(str(root), path))
        except Exception as exc:  # noqa: BLE001 - containment refusal is reported as a domain error
            raise HashcatError(f"The wordlist must live inside the hashcat work root ({root}).") from exc
        if not candidate.is_file():
            raise HashcatError("Wordlist not found.")
        return candidate

    @classmethod
    def _build_command(
        cls, binary: str, hash_mode: int, hash_file: str, wordlist: str, potfile: str, outfile: str, runtime_s: int
    ) -> list[str]:
        return [
            binary, "-m", str(hash_mode), "-a", "0",
            hash_file, wordlist,
            "--potfile-path", potfile,
            "--outfile", outfile,
            "--outfile-format", "2",
            "--runtime", str(runtime_s),
            "--status", "--status-json", "--quiet",
        ]

    @classmethod
    async def run_audit(
        cls,
        *,
        hash_file: str,
        wordlist: str,
        hash_mode: int,
        authorized: bool,
        runtime_s: int = 300,
    ) -> dict[str, Any]:
        """Runs a bounded dictionary audit. ``authorized`` must be True."""
        if authorized is not True:
            raise HashcatError("Explicit authorization confirmation is required for a hash audit.")
        if hash_mode <= 0:
            raise HashcatError("A valid hash mode is required.")

        binary = cls.find_binary()
        job_id = f"hc_{uuid.uuid4().hex[:10]}"
        job: dict[str, Any] = {
            "job_id": job_id,
            "tool_id": "hashcat",
            "status": "UNAVAILABLE" if not binary else "QUEUED",
            "hash_mode": hash_mode,
            "started_at": _utc_now(),
            "completed_at": None,
            "message": None,
            "cracked": 0,
            "total_hashes": 0,
            "recovered_masked": [],
        }
        cls._jobs[job_id] = job
        if not binary:
            job["message"] = "Hashcat is not installed on the host."
            return dict(job)

        hashes_path = cls._confined_hash_path(hash_file)
        wordlist_path = cls._confined_wordlist(wordlist)
        with open(hashes_path, "r", encoding="utf-8", errors="replace") as handle:
            total = sum(1 for line in handle if line.strip() and not line.startswith("#"))
        job["total_hashes"] = total

        work_dir = WORK_ROOT.resolve() / job_id
        work_dir.mkdir(parents=True, exist_ok=True)
        potfile = str(work_dir / "audit.pot")
        outfile = str(work_dir / "recovered.txt")
        command = cls._build_command(binary, hash_mode, str(hashes_path), str(wordlist_path), potfile, outfile, max(10, int(runtime_s)))

        job["status"] = "RUNNING"
        started = time.perf_counter()
        try:
            proc = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            job["status"] = "FAILED"
            job["message"] = f"Could not start Hashcat: {exc.__class__.__name__}."
            job["completed_at"] = _utc_now()
            return dict(job)

        cls._procs[job_id] = proc
        try:
            _stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=runtime_s + 30)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            job["status"] = "TIMED_OUT"
            job["message"] = "Hashcat exceeded the bounded runtime."
        else:
            job["exit_code"] = proc.returncode
            if proc.returncode in (0, 1):  # hashcat: 0 exhausted, 1 cracked
                job["status"] = "COMPLETED"
            else:
                job["status"] = "FAILED"
                job["message"] = (stderr.decode("utf-8", errors="replace").strip()[-400:] or f"Hashcat exit code {proc.returncode}")
        finally:
            cls._procs.pop(job_id, None)

        recovered = cls._read_potfile(potfile)
        job["cracked"] = len(recovered)
        job["recovered_masked"] = [mask_secret(item["plaintext"]) for item in recovered]
        job["potfile_reference"] = potfile
        job["duration_s"] = round(time.perf_counter() - started, 2)
        job["completed_at"] = _utc_now()
        cls._record_execution(job)
        return dict(job)

    @staticmethod
    def _read_potfile(potfile: str) -> list[dict[str, str]]:
        """Reads hash:plaintext pairs. Plaintext stays in-process."""
        results: list[dict[str, str]] = []
        if not os.path.isfile(potfile):
            return results
        with open(potfile, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.rstrip("\n")
                if not line or ":" not in line:
                    continue
                hash_value, _, plaintext = line.partition(":")
                results.append({"hash": hash_value, "plaintext": plaintext})
        return results

    @staticmethod
    def _record_execution(job: dict[str, Any]) -> None:
        """Best-effort audit trail in the existing tool_executions table."""
        try:
            from core.database import db

            with db.get_connection() as conn:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO tool_executions
                    (id, scan_id, tool_id, tool_name, execution_status, arguments_metadata,
                     started_at, completed_at, exit_code, error_message, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        job["job_id"], job["job_id"], "hashcat", "Hashcat Offline Auditor",
                        job["status"], json.dumps({"hash_mode": job["hash_mode"], "total_hashes": job["total_hashes"]}),
                        job["started_at"], job["completed_at"], job.get("exit_code"),
                        job.get("message"), job["started_at"],
                    ),
                )
                conn.commit()
        except Exception:
            # The audit result is still returned even if the trail cannot be stored.
            pass

    @classmethod
    def get_job(cls, job_id: str) -> dict[str, Any] | None:
        job = cls._jobs.get(job_id)
        return dict(job) if job else None

    @classmethod
    def list_jobs(cls) -> list[dict[str, Any]]:
        return [dict(job) for job in cls._jobs.values()]

    @classmethod
    def cancel_job(cls, job_id: str) -> bool:
        proc = cls._procs.get(job_id)
        job = cls._jobs.get(job_id)
        if not proc or not job or job["status"] != "RUNNING":
            return False
        proc.terminate()
        job["status"] = "CANCELLED"
        job["completed_at"] = _utc_now()
        return True
