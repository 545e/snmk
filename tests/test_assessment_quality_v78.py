"""Offline checks on the export boundary. No live targets or credentials."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from core.models import ReconResult, ScanConfig, ScanJob, Severity, VulnerabilityFinding
from core.scoring import compute_posture
from reports.generator import ReportGenerator


class QualityTest(unittest.TestCase):
    def setUp(self):
        url = "http://localhost/fixture/"
        self.scan = ScanJob(id="qa", target_url=url, config=ScanConfig(target_url=url),
                            recon_data=ReconResult(target=url, subdomains=[
                                {"name": "localhost"}, {"hostname": "other.invalid"},
                                {"subdomain": "notlocalhost"}]))
        self.f = VulnerabilityFinding(scan_id="qa", title="Example", severity=Severity.LOW,
                                      endpoint=url, description="Offline observation", cvss_score=4.3)

    def test_foreign(self):
        other = self.f.model_copy(update={"scan_id": "other", "title": "FOREIGN_ROW"})
        g = ReportGenerator(self.scan, [other, self.f])
        self.assertEqual(g.quality["excluded_scan_rows"], 1)
        self.assertEqual(g._compute_posture()["score"], 97)
        for output in [g.generate_json(), g.generate_csv(), g.generate_markdown(), g.generate_html()]:
            self.assertNotIn("FOREIGN_ROW", output)
            self.assertNotIn("other.invalid", output)

    def test_copy(self):
        g = ReportGenerator(self.scan, [])
        self.assertEqual(g.quality["withheld_hostnames"], 2)
        self.assertEqual(len(self.scan.recon_data.subdomains), 3)
        self.assertEqual(len(g.scan.recon_data.subdomains), 1)

    def test_scope(self):
        for url, expected in [("http://localhost:80/fixture/?x=y", "Same path"),
                              ("http://localhost/other", "Different path"),
                              ("http://localhost:8000/fixture/", "Different origin"),
                              ("http://[", "Unknown")]:
            self.f.endpoint = url
            q = ReportGenerator(self.scan, [self.f]).quality
            self.assertEqual(q["records"][0]["path_check"], expected)

    def test_evidence(self):
        g = ReportGenerator(self.scan, [self.f])
        self.assertEqual(g.quality["missing_response"], 1)
        self.assertEqual(g.quality["rating_review"], 1)
        self.assertIn("Evidence Explorer", g.generate_html())
        self.assertNotIn("Evidence Explorer", g.generate_html(mode="executive"))
        self.assertEqual(json.loads(g.generate_json())["assessment_quality"], g.quality)

    def test_group(self):
        f2 = self.f.model_copy(update={"id": "second", "title": "Separate issue"})
        g = ReportGenerator(self.scan, [self.f, f2])
        self.assertEqual(g.quality["shared_endpoint_groups"], 1)
        self.assertEqual(len(g.findings), 2)

    def test_transactions(self):
        mock = SimpleNamespace()
        with patch.dict("sys.modules", {"core.database": SimpleNamespace(db=mock)}):
            g = ReportGenerator(self.scan, [])
            self.assertIn("lookup failed", g._http_analysis_html())
            mock.list_http_transactions = lambda **kw: []
            self.assertIn("No HTTP observations", g._http_analysis_html())

    def test_historical_weights(self):
        self.assertEqual(compute_posture(counts={"MEDIUM": 4, "LOW": 8})["score"], 44)
