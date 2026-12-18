#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from eu_inspection_fixture_lib import DETECTORS, FIXTURES, SIGNAL_ONLY, run_all  # noqa: E402
from inspection_runtime import run_module_inspection_checks  # noqa: E402
from run_eu_inspection_fixtures import PENDING_AFTER_REASSESSMENT  # noqa: E402


class EuInspectionFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = json.loads(
            (ROOT / "registry" / "jurisdictions" / "eu-gdpr.json").read_text(encoding="utf-8")
        )
        cls.check_ids = [c["check_id"] for c in cls.module["inspection_checks"]]
        cls.obligation_ids = {o["id"] for o in cls.module["obligations"]}

    def test_every_module_check_has_detector_and_fixtures(self) -> None:
        self.assertEqual(len(self.check_ids), 41)
        self.assertEqual(set(self.check_ids), set(DETECTORS))
        self.assertEqual(set(self.check_ids), set(FIXTURES))
        for cid in self.check_ids:
            self.assertEqual(set(FIXTURES[cid]), {"positive", "negative", "edge"})

    def test_all_synthetic_fixtures_match_spec(self) -> None:
        report = run_all(self.check_ids)
        if not report["passed"]:
            details = [
                f"{r['check_id']} {r['case']} -> {r['verdict']} ({r['reason']})"
                for r in report["rows"]
                if not r["ok"]
            ]
            self.fail("fixture mismatches:\n" + "\n".join(details))
        self.assertEqual(report["case_count"], 123)

    def test_signal_only_never_fail(self) -> None:
        for cid in SIGNAL_ONLY:
            for case, files in FIXTURES[cid].items():
                self.assertNotEqual(DETECTORS[cid](files)["verdict"], "fail", (cid, case))

    def test_finding_policy_edges_never_fail(self) -> None:
        policy_ids = {
            c["check_id"] for c in self.module["inspection_checks"] if c.get("finding_policy")
        }
        self.assertTrue(policy_ids)
        for cid in policy_ids:
            self.assertNotEqual(DETECTORS[cid](FIXTURES[cid]["edge"])["verdict"], "fail", cid)

    def test_unrelated_tree_is_never_na_or_fail(self) -> None:
        for cid, det in DETECTORS.items():
            verdict = det({"app.py": "x = 1\n"})["verdict"]
            self.assertEqual(verdict, "requires_review", cid)

    def test_foreign_destination_alone_is_never_gap(self) -> None:
        det = DETECTORS["EU-TRANSFER-001"]
        for text in (
            "region: us-east-1\n",
            "region: us-east-1\negress: true\nforeign_destination_unmapped: true\n",
            "egress: true\nregion: ap-south-1\n",
        ):
            self.assertNotEqual(det({"infra.yaml": text})["verdict"], "fail", text)

    def test_art32_is_not_a_checklist(self) -> None:
        tree = {"app.py": "user_email = row\nno_siem = True\nno_sast = True\n"}
        for cid in ("EU-SECURITY-001", "EU-INTEGRITY-001", "EU-CRYPTO-001", "EU-LOGS-001"):
            self.assertNotEqual(DETECTORS[cid](tree)["verdict"], "fail", cid)
        cleartext_low_risk = {"cfg.yaml": "user_email: true\nendpoint: http://api.example\n"}
        self.assertEqual(DETECTORS["EU-CRYPTO-001"](cleartext_low_risk)["verdict"], "requires_review")

    def test_identifier_boundaries_prevent_collisions(self) -> None:
        self.assertEqual(
            DETECTORS["EU-OBJECT-001"]({"a": "objection = True\nno_objection_flag = True\n"})["verdict"],
            "fail",
        )
        self.assertNotEqual(
            DETECTORS["EU-ADM-001"]({"a": "credit_score = 1\nno_human_review = True\n"})["verdict"],
            "pass",
        )

    def test_cookie_tags_without_gate_fail_and_banner_absence_alone_does_not(self) -> None:
        det = DETECTORS["EU-DEVICE-001"]
        self.assertEqual(det({"i.html": "<script>gtag('js')</script>\n"})["verdict"], "fail")
        self.assertEqual(det({"i.html": "<script>app()</script>\n"})["verdict"], "requires_review")

    def test_no_secret_values_in_verdicts(self) -> None:
        verdict = DETECTORS["EU-SECRETS-001"]({"config.py": "password = 'hunter2'\n"})
        self.assertEqual(verdict["verdict"], "fail")
        self.assertNotIn("hunter2", verdict["reason"])

    def test_runtime_wiring(self) -> None:
        report = run_module_inspection_checks(
            module_id="eu-gdpr",
            module=self.module,
            files={"api.py": "api = True\nuser_email = row\n@login_required\n@authorize_resource\n"},
        )
        self.assertTrue(report["available"])
        self.assertEqual(report["ran_count"], 41)
        self.assertEqual(report["by_control_id"]["tech_iam_authn_authz"]["verdict"], "pass")
        self.assertTrue(report["by_check_id"]["EU-TRANSFER-001"]["signal_only"])

    def test_pending_scanner_ids_exist_and_never_verified(self) -> None:
        self.assertEqual(len(PENDING_AFTER_REASSESSMENT), 11)
        self.assertTrue(PENDING_AFTER_REASSESSMENT.issubset(self.obligation_ids))
        for o in self.module["obligations"]:
            self.assertIn(
                o["technical_coverage_status"], {"pending", "partially_verified"}, o["id"]
            )
        self.assertEqual(self.module["review_status"], "unverified")


if __name__ == "__main__":
    unittest.main()
