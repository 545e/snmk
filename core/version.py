"""
SWA AI - Single source of truth for the application version.
Keep the API banner, health endpoint, reports, CLI and README in sync.
"""

import os
from functools import lru_cache
from pathlib import Path

__version__ = "2.4.0"
VERSION = __version__
CODENAME = "Sentinel"


@lru_cache(maxsize=1)
def git_info() -> dict[str, str]:
    """Best-effort commit and branch of the running checkout.

    Reads ``.git`` directly (works for normal clones, worktrees and packed
    refs) so no ``git`` subprocess is spawned at request time. Explicit
    ``SNMK_GIT_COMMIT`` / ``SNMK_GIT_BRANCH`` environment variables win, which
    is what a container build should provide.
    """
    env_commit = os.environ.get("SNMK_GIT_COMMIT")
    env_branch = os.environ.get("SNMK_GIT_BRANCH")
    if env_commit:
        return {"commit": env_commit[:12], "branch": env_branch or "unknown"}

    git_dir = Path(__file__).resolve().parent.parent / ".git"
    try:
        if git_dir.is_file():
            # Worktree / submodule: ".git" contains "gitdir: <path>".
            target = git_dir.read_text(encoding="utf-8").strip()
            git_dir = Path(target.split(":", 1)[1].strip())
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
        if not head.startswith("ref: "):
            return {"commit": head[:12], "branch": "detached"}
        ref = head[5:]
        branch = ref[len("refs/heads/"):] if ref.startswith("refs/heads/") else ref.rsplit("/", 1)[-1]
        ref_file = git_dir / ref
        if ref_file.is_file():
            sha = ref_file.read_text(encoding="utf-8").strip()
        else:
            sha = ""
            packed = git_dir / "packed-refs"
            if packed.is_file():
                for line in packed.read_text(encoding="utf-8").splitlines():
                    if line.endswith(" " + ref):
                        sha = line.split(" ", 1)[0]
                        break
        return {"commit": sha[:12] or "unknown", "branch": env_branch or branch}
    except (OSError, IndexError, ValueError):
        return {"commit": "unknown", "branch": "unknown"}
