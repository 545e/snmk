"""
SNMK AI Auto-Fix Engine
=======================
Turns verified findings into *tested* source patches on isolated git branches.

Safety model (a patch is never trusted because a model produced it):

    finding validation -> rule/AI patch -> isolated branch -> static check
    -> test gate -> diff review -> human approval

* The working tree must be clean before a branch is created.
* Only files inside the repository are touched.
* A patch that fails static analysis or its tests is rolled back automatically.
* Nothing is merged or pushed automatically; approval is a separate step.
* Risk level 3 changes (auth, database, credentials) are never auto-merged.
"""

from __future__ import annotations

import dataclasses
import datetime
import difflib
import os
import re
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Callable

from core.error_sanitizer import safe_log_text

PROJECT_ROOT = Path(__file__).resolve().parent.parent

TEST_TIMEOUT_SEC = 900


@dataclasses.dataclass
class FixRule:
    id: str
    risk_level: int
    root_cause: str
    proposed_change: str
    apply: Callable[[str], str]


def _rule_yaml_load(content: str) -> str:
    # yaml.load without an explicit Loader can instantiate arbitrary objects.
    pattern = re.compile(r"\byaml\.load\((?![^)]*\bLoader\s*=)")
    return pattern.sub("yaml.safe_load(", content)


def _rule_unverified_ssl(content: str) -> str:
    return content.replace("ssl._create_unverified_context()", "ssl.create_default_context()")


FIX_RULES: dict[str, FixRule] = {
    "yaml-unsafe-load": FixRule(
        id="yaml-unsafe-load",
        risk_level=1,
        root_cause="yaml.load() without a safe Loader can instantiate arbitrary Python objects.",
        proposed_change="Use yaml.safe_load(), which only builds primitive types.",
        apply=_rule_yaml_load,
    ),
    "ssl-unverified-context": FixRule(
        id="ssl-unverified-context",
        risk_level=1,
        root_cause="ssl._create_unverified_context() disables certificate verification.",
        proposed_change="Use ssl.create_default_context() so certificates are verified.",
        apply=_rule_unverified_ssl,
    ),
}


class AutoFixError(Exception):
    """A proposal could not be created safely."""


class AutoFixEngine:
    """Creates, tests, reviews and rolls back source patches."""

    def __init__(
        self,
        repo_root: Path | str | None = None,
        finding_lookup: Callable[[str], Any] | None = None,
        store: Any | None = None,
    ):
        self.repo_root = Path(repo_root or PROJECT_ROOT).resolve()
        self.backup_dir = self.repo_root / "data" / "autofix_backups"
        self._finding_lookup = finding_lookup or self._default_finding_lookup
        self._store = store
        self._proposals: dict[str, dict[str, Any]] = {}

    # -- persistence ---------------------------------------------------------
    @staticmethod
    def _default_finding_lookup(finding_id: str) -> Any:
        from core.database import db

        return db.get_finding(finding_id)

    def _persist(self, proposal: dict[str, Any]) -> None:
        if self._store is None:
            return
        try:
            self._store.record_result(f"autofix_{proposal['id']}", "patch_proposal", proposal)
        except Exception:
            proposal["persistence_error"] = "proposal could not be persisted"

    def _update(self, proposal: dict[str, Any], **fields: Any) -> None:
        proposal.update(fields)
        proposal["updated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        self._persist(proposal)

    def list_proposals(self) -> list[dict[str, Any]]:
        return list(self._proposals.values())

    def get_proposal(self, proposal_id: str) -> dict[str, Any] | None:
        return self._proposals.get(proposal_id)

    # -- git helpers ---------------------------------------------------------
    def _git(self, *args: str, check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", *args],
            cwd=str(self.repo_root),
            capture_output=True,
            text=True,
            timeout=120,
            check=check,
        )

    def _current_branch(self) -> str:
        return self._git("rev-parse", "--abbrev-ref", "HEAD").stdout.strip()

    def _working_tree_is_clean(self) -> bool:
        return not self._git("status", "--porcelain").stdout.strip()

    # -- validation ----------------------------------------------------------
    def _validate_finding(self, finding_id: str, finding: Any) -> str | None:
        if finding is None:
            return f"Finding '{finding_id}' does not exist."
        lifecycle = str(getattr(finding, "lifecycle_status", "") or "").upper()
        if lifecycle in ("FALSE_POSITIVE", "DUPLICATE"):
            return f"Finding '{finding_id}' is marked {lifecycle}; refusing to patch it."
        return None

    def _resolve_target(self, file_path: str) -> Path:
        candidate = (self.repo_root / file_path).resolve()
        if not candidate.is_relative_to(self.repo_root):
            raise AutoFixError(f"Path escapes the repository: {file_path}")
        if not candidate.is_file():
            raise AutoFixError(f"File not found: {file_path}")
        return candidate

    # -- main workflow -------------------------------------------------------
    def propose(
        self,
        finding_id: str,
        file_path: str,
        rule_id: str | None = None,
        test_command: str | None = None,
    ) -> dict[str, Any]:
        """Create a patch proposal for a finding on an isolated branch.

        Returns the proposal record. Raises AutoFixError only for unsafe
        preconditions; patch/test failures are recorded on the proposal.
        """
        proposal_id = f"patch_{uuid.uuid4().hex[:10]}"
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        proposal: dict[str, Any] = {
            "id": proposal_id,
            "finding_id": finding_id,
            "file_path": file_path,
            "rule_id": rule_id,
            "risk_level": None,
            "status": "PROPOSED",
            "root_cause": "",
            "proposed_change": "",
            "branch": None,
            "original_branch": None,
            "diff": "",
            "backup_path": None,
            "static_result": None,
            "test_command": test_command,
            "test_result": None,
            "verification": {
                "patch_applied": False,
                "static_analysis_passed": False,
                "tests_passed": None,
                "independent_verification": "PENDING",
            },
            "approved_by": None,
            "error": None,
            "created_at": now,
            "updated_at": now,
        }
        self._proposals[proposal_id] = proposal

        finding = self._finding_lookup(finding_id)
        problem = self._validate_finding(finding_id, finding)
        if problem:
            self._update(proposal, status="REFUSED", error=problem)
            return proposal

        try:
            target = self._resolve_target(file_path)
        except AutoFixError as exc:
            self._update(proposal, status="REFUSED", error=str(exc))
            return proposal

        original_content = target.read_text(encoding="utf-8", errors="surrogateescape")

        rules = [FIX_RULES[rule_id]] if rule_id in FIX_RULES else list(FIX_RULES.values())
        rule = next((r for r in rules if r.apply(original_content) != original_content), None)
        if rule is None:
            self._update(
                proposal,
                status="NO_PATCH_AVAILABLE",
                error="No supported deterministic fix applies to this file.",
            )
            return proposal

        patched_content = rule.apply(original_content)
        proposal.update({
            "rule_id": rule.id,
            "risk_level": rule.risk_level,
            "root_cause": rule.root_cause,
            "proposed_change": rule.proposed_change,
        })

        try:
            self._git("rev-parse", "--git-dir")
        except subprocess.CalledProcessError:
            self._update(proposal, status="REFUSED", error="Not a git repository.")
            return proposal

        if not self._working_tree_is_clean():
            self._update(
                proposal,
                status="REFUSED",
                error="Working tree is not clean; commit or stash changes before auto-fix.",
            )
            return proposal

        original_branch = self._current_branch()
        branch = f"autofix/{proposal_id}"
        proposal.update({"original_branch": original_branch, "branch": branch})

        backup_dir = self.backup_dir / proposal_id
        backup_dir.mkdir(parents=True, exist_ok=True)
        backup_path = backup_dir / target.name
        shutil.copy2(target, backup_path)
        proposal["backup_path"] = str(backup_path)

        try:
            self._git("checkout", "-b", branch)
        except subprocess.CalledProcessError as exc:
            self._update(proposal, status="FAILED", error=safe_log_text(exc.stderr)[:300])
            return proposal

        target.write_text(patched_content, encoding="utf-8")
        proposal["diff"] = "".join(
            difflib.unified_diff(
                original_content.splitlines(keepends=True),
                patched_content.splitlines(keepends=True),
                fromfile=f"a/{file_path}",
                tofile=f"b/{file_path}",
            )
        )
        proposal["verification"]["patch_applied"] = True
        self._update(proposal, status="PATCH_APPLIED")

        # Static analysis
        static = self._run_static_check(target)
        proposal["static_result"] = static
        proposal["verification"]["static_analysis_passed"] = static["passed"]
        if not static["passed"]:
            self._rollback(proposal, reason="Static analysis failed.")
            return proposal

        # Test gate
        if test_command:
            test_result = self._run_tests(test_command)
            proposal["test_result"] = test_result
            proposal["verification"]["tests_passed"] = test_result["passed"]
            if not test_result["passed"]:
                self._rollback(proposal, reason="Tests failed.")
                return proposal

        self._update(proposal, status="AWAITING_REVIEW")
        return proposal

    def _run_static_check(self, target: Path) -> dict[str, Any]:
        if target.suffix != ".py":
            return {"command": None, "passed": True, "output": "No Python static check required."}
        proc = subprocess.run(
            [sys.executable, "-m", "py_compile", str(target)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        return {
            "command": f"{Path(sys.executable).name} -m py_compile {target.name}",
            "passed": proc.returncode == 0,
            "output": (proc.stderr or proc.stdout or "")[-2000:],
        }

    def _run_tests(self, test_command: str) -> dict[str, Any]:
        import shlex

        try:
            # shell=False: no shell metacharacters are interpreted, so an
            # operator-supplied command cannot chain other commands.
            # Windows hands the command line to CreateProcess (which understands
            # quoted paths); POSIX needs an explicit argument vector.
            argv: Any = test_command if os.name == "nt" else shlex.split(test_command)
            proc = subprocess.run(
                argv,
                cwd=str(self.repo_root),
                shell=False,
                capture_output=True,
                text=True,
                timeout=TEST_TIMEOUT_SEC,
            )
            return {
                "command": test_command,
                "passed": proc.returncode == 0,
                "exit_code": proc.returncode,
                "output": ((proc.stdout or "") + (proc.stderr or ""))[-4000:],
            }
        except subprocess.TimeoutExpired:
            return {
                "command": test_command,
                "passed": False,
                "exit_code": None,
                "output": f"Test command timed out after {TEST_TIMEOUT_SEC}s.",
            }

    def _rollback(self, proposal: dict[str, Any], reason: str) -> None:
        """Restore the original branch and delete the isolated branch."""
        branch = proposal.get("branch")
        original = proposal.get("original_branch")
        try:
            self._git("checkout", "--", ".")
            if original:
                self._git("checkout", original, check=False)
            if branch:
                self._git("branch", "-D", branch, check=False)
            rolled_back = True
        except Exception as exc:  # noqa: BLE001
            rolled_back = False
            reason = f"{reason} Rollback error: {safe_log_text(exc)}"
        self._update(proposal, status="ROLLED_BACK" if rolled_back else "FAILED", error=reason)

    def approve(self, proposal_id: str, approved_by: str) -> dict[str, Any] | None:
        """Record human approval. Never merges or pushes."""
        proposal = self._proposals.get(proposal_id)
        if proposal is None:
            return None
        if proposal["status"] != "AWAITING_REVIEW":
            raise AutoFixError(
                f"Proposal {proposal_id} is {proposal['status']}, not AWAITING_REVIEW."
            )
        if proposal.get("risk_level", 3) >= 3:
            raise AutoFixError("Risk level 3 changes require a manual merge review.")
        self._update(proposal, status="APPROVED", approved_by=approved_by)
        return proposal

    def rollback(self, proposal_id: str) -> dict[str, Any] | None:
        proposal = self._proposals.get(proposal_id)
        if proposal is None:
            return None
        if proposal["status"] == "ROLLED_BACK":
            return proposal
        self._rollback(proposal, reason="Rolled back by operator.")
        return proposal


auto_fix_engine = AutoFixEngine()
