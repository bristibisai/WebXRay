import unittest
from unittest.mock import patch
from analyzer.main import analyze_target
from analyzer.fetcher import PoliteFetcher
from analyzer.sample_targets import SAMPLE_SNAPSHOTS
from analyzer.checks import run_all_checks
from analyzer.scoring import calculate_score, score_to_grade
from analyzer.fetcher import is_allowlisted_lab_host
from analyzer.report import generate_html_report, generate_json_report

class TestPassiveSecurityAnalyzer(unittest.TestCase):
    def test_grade_boundaries(self):
        self.assertEqual(score_to_grade(95), "A")
        self.assertEqual(score_to_grade(85), "B")
        self.assertEqual(score_to_grade(75), "C")
        self.assertEqual(score_to_grade(65), "D")
        self.assertEqual(score_to_grade(42), "F")

    def test_hardened_site_scores_grade_a(self):
        snap = SAMPLE_SNAPSHOTS["owasp.org"]
        findings = run_all_checks(snap, active_lab_mode=False)
        result = calculate_score(findings)
        self.assertGreaterEqual(result["final_score"], 90)
        self.assertEqual(result["grade"], "A")

    def test_vulnerable_site_scores_grade_f_and_detects_cves(self):
        snap = SAMPLE_SNAPSHOTS["testphp.vulnweb.com"]
        findings = run_all_checks(snap, active_lab_mode=False)
        result = calculate_score(findings)
        self.assertLess(result["final_score"], 60)
        self.assertEqual(result["grade"], "F")
        cve_issues = [f for f in findings if f.check_name == "CVE Lookup" and "CVE-" in f.issue]
        self.assertGreaterEqual(len(cve_issues), 2)

    def test_lab_allowlist_blocks_external_hosts(self):
        self.assertTrue(is_allowlisted_lab_host("localhost:3000"))
        self.assertTrue(is_allowlisted_lab_host("127.0.0.1"))
        self.assertTrue(is_allowlisted_lab_host("juiceshop.local"))
        self.assertFalse(is_allowlisted_lab_host("owasp.org"))
        self.assertFalse(is_allowlisted_lab_host("google.com"))

        snap = SAMPLE_SNAPSHOTS["owasp.org"]
        findings = run_all_checks(snap, active_lab_mode=True)
        blocked = [f for f in findings if "blocked by safety allowlist" in f.issue]
        self.assertEqual(len(blocked), 1)

    def test_report_generators_produce_valid_outputs(self):
        snap = SAMPLE_SNAPSHOTS["localhost:3000"]
        findings = run_all_checks(snap, active_lab_mode=True)
        scoring = calculate_score(findings)
        html_out = generate_html_report(snap, scoring)
        json_out = generate_json_report(snap, scoring)
        self.assertIn("Passive Website Security Assessment Report", html_out)
        self.assertIn("OWASP Top 10:2021", html_out)
        self.assertIn('"final_score":', json_out)

    def test_sample_sites_are_scanned_live_unless_preset_requested(self):
        live = dict(SAMPLE_SNAPSHOTS["owasp.org"], hostname="live-marker")
        with patch.object(PoliteFetcher, "collect_target_snapshot", return_value=live):
            result = analyze_target("https://www.owasp.org")
        self.assertEqual(result["snapshot"]["hostname"], "live-marker")

    def test_unreachable_site_is_an_error_not_a_score(self):
        fetcher = PoliteFetcher(delay_seconds=0)
        with patch.object(PoliteFetcher, "get", return_value=None):
            with self.assertRaises(ValueError):
                fetcher.collect_target_snapshot("https://unreachable.invalid")

if __name__ == "__main__":
    unittest.main()
