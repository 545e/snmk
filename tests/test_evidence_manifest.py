"""Tests for tools/evidence_manifest.py (generate + verify)."""

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

import evidence_manifest as em  # noqa: E402


def _make_evidence(root: Path) -> None:
    (root / "raw").mkdir(parents=True)
    (root / "raw" / "nmap.xml").write_text("<nmaprun/>", encoding="utf-8")
    (root / "logs.txt").write_text("scan ok\n", encoding="utf-8")


class TestManifest:
    def test_generate_and_verify_clean(self, tmp_path):
        _make_evidence(tmp_path)
        manifest = em.build_manifest(str(tmp_path))
        assert [e["path"] for e in manifest["files"]] == ["logs.txt", "raw/nmap.xml"]
        assert all(i["status"] == "OK" for i in em.verify_manifest(str(tmp_path), manifest))

    def test_manifest_file_itself_is_excluded(self, tmp_path):
        _make_evidence(tmp_path)
        manifest_path = tmp_path / em.DEFAULT_NAME
        manifest_path.write_text("{}", encoding="utf-8")
        manifest = em.build_manifest(str(tmp_path), exclude=[str(manifest_path)])
        assert em.DEFAULT_NAME not in [e["path"] for e in manifest["files"]]

    def test_changed_file_is_detected(self, tmp_path):
        _make_evidence(tmp_path)
        manifest = em.build_manifest(str(tmp_path))
        (tmp_path / "logs.txt").write_text("tampered\n", encoding="utf-8")
        statuses = {i["path"]: i["status"] for i in em.verify_manifest(str(tmp_path), manifest)}
        assert statuses["logs.txt"] == "CHANGED"
        assert statuses["raw/nmap.xml"] == "OK"

    def test_missing_and_extra_files_are_detected(self, tmp_path):
        _make_evidence(tmp_path)
        manifest = em.build_manifest(str(tmp_path))
        (tmp_path / "logs.txt").unlink()
        (tmp_path / "new.txt").write_text("new", encoding="utf-8")
        statuses = {i["path"]: i["status"] for i in em.verify_manifest(str(tmp_path), manifest)}
        assert statuses["logs.txt"] == "MISSING"
        assert statuses["new.txt"] == "EXTRA"

    def test_cli_exit_codes(self, tmp_path, capsys):
        _make_evidence(tmp_path)
        manifest_path = tmp_path / "m.json"
        assert em.main(["generate", str(tmp_path), "--manifest", str(manifest_path)]) == 0
        assert em.main(["verify", str(tmp_path), "--manifest", str(manifest_path)]) == 0
        (tmp_path / "logs.txt").write_text("tampered\n", encoding="utf-8")
        assert em.main(["verify", str(tmp_path), "--manifest", str(manifest_path)]) == 1

    def test_manifest_is_deterministic(self, tmp_path):
        _make_evidence(tmp_path)
        m1 = em.build_manifest(str(tmp_path))
        m2 = em.build_manifest(str(tmp_path))
        m1.pop("generated_at")
        m2.pop("generated_at")
        assert m1 == m2


class TestNmapEvidenceIntegration:
    def test_nmap_engine_writes_evidence_manifest(self, tmp_path):
        (tmp_path / "discovery.xml").write_text("<nmaprun/>", encoding="utf-8")
        from core.nmap_scan_engine import _write_evidence_manifest

        summary = _write_evidence_manifest(str(tmp_path))
        assert summary is not None
        assert summary["files"] == 1
        manifest = json.loads((tmp_path / "evidence_manifest.json").read_text(encoding="utf-8"))
        assert [e["path"] for e in manifest["files"]] == ["discovery.xml"]
