"""SHA-256 evidence manifest for SNMK assessment evidence.

Usage::

    python tools/evidence_manifest.py generate <evidence_dir> [--out manifest.json]
    python tools/evidence_manifest.py verify   <evidence_dir> [--manifest manifest.json]

Rules:

* only regular files are recorded, by path relative to the evidence root;
* the manifest file itself (and any file named like it) is never recorded;
* entries are sorted, so the manifest is deterministic;
* ``verify`` distinguishes OK / CHANGED / MISSING / EXTRA and exits 1 when the
  evidence no longer matches the manifest.

The manifest never contains file contents - only relative path, size, SHA-256
and the generation timestamp.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import sys
from typing import Iterable

MANIFEST_VERSION = 1
DEFAULT_NAME = "evidence_manifest.json"


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _iter_files(root: str, exclude: Iterable[str]) -> list[str]:
    """Relative paths of regular files under ``root``, sorted, symlinks skipped."""
    excluded = {os.path.normcase(os.path.abspath(p)) for p in exclude}
    found = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            full = os.path.abspath(os.path.join(dirpath, name))
            if os.path.normcase(full) in excluded:
                continue
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            found.append(os.path.relpath(full, root).replace(os.sep, "/"))
    return sorted(found)


def build_manifest(root: str, exclude: Iterable[str] = ()) -> dict:
    root = os.path.abspath(root)
    if not os.path.isdir(root):
        raise NotADirectoryError(root)
    entries = []
    for rel in _iter_files(root, exclude):
        full = os.path.join(root, rel)
        entries.append({
            "path": rel,
            "size": os.path.getsize(full),
            "sha256": _sha256(full),
        })
    return {
        "manifest_version": MANIFEST_VERSION,
        "root_name": os.path.basename(root.rstrip("\\/")) or root,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "files": entries,
    }


def verify_manifest(root: str, manifest: dict, exclude: Iterable[str] = ()) -> list[dict]:
    """Compare the evidence directory with a manifest.

    Returns issue rows: ``{"path", "status"}`` where status is OK, CHANGED,
    MISSING or EXTRA. ``exclude`` should name the manifest file when it lives
    inside the evidence directory.
    """
    root = os.path.abspath(root)
    recorded = {e["path"]: e for e in manifest.get("files", [])}
    present = _iter_files(root, exclude=exclude)
    issues = []
    for rel in present:
        entry = recorded.get(rel)
        if entry is None:
            issues.append({"path": rel, "status": "EXTRA"})
            continue
        full = os.path.join(root, rel)
        if os.path.getsize(full) != entry.get("size") or _sha256(full) != entry.get("sha256"):
            issues.append({"path": rel, "status": "CHANGED"})
        else:
            issues.append({"path": rel, "status": "OK"})
    for rel in sorted(set(recorded) - set(present)):
        issues.append({"path": rel, "status": "MISSING"})
    return issues


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify a SHA-256 evidence manifest")
    parser.add_argument("action", choices=("generate", "verify"))
    parser.add_argument("evidence_dir")
    parser.add_argument("--manifest", dest="manifest", default=None,
                        help=f"manifest path (default: <evidence_dir>/{DEFAULT_NAME})")
    args = parser.parse_args(argv)

    manifest_path = args.manifest or os.path.join(args.evidence_dir, DEFAULT_NAME)

    if args.action == "generate":
        manifest = build_manifest(args.evidence_dir, exclude=[manifest_path])
        with open(manifest_path, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle, indent=2)
            handle.write("\n")
        print(f"Wrote {manifest_path} ({len(manifest['files'])} files)")
        return 0

    with open(manifest_path, encoding="utf-8") as handle:
        manifest = json.load(handle)
    issues = verify_manifest(args.evidence_dir, manifest, exclude=[manifest_path])
    bad = [i for i in issues if i["status"] != "OK"]
    for issue in issues:
        print(f"{issue['status']:<8} {issue['path']}")
    print(f"\n{len(issues) - len(bad)} OK, {len(bad)} problem(s)")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
