#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from inspection_runtime import run_module_inspection_checks  # noqa: E402
from run_uy_inspection_fixtures import (  # noqa: E402
    realistic_report,
    reassess_scanner_coverage,
)
from uy_inspection_fixture_lib import (  # noqa: E402
    CONTROL_BY_CHECK,
    DETECTORS,
    FIXTURES,
    SIGNAL_ONLY,
    run_all,
)
from uy_realistic_trees import BAD, BAD_MUST_FAIL, GOOD, GOOD_ALT, NEUTRAL  # noqa: E402


def _module() -> dict:
    return json.loads((ROOT / "registry" / "jurisdictions" / "uy-privacy.json").read_text(encoding="utf-8"))


class UyInspectionFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = _module()
        cls.checks = cls.module["inspection_checks"]
        cls.check_ids = [c["check_id"] for c in cls.checks]
        cls.realistic = realistic_report()

    def test_one_check_per_obligation_with_detector_and_fixtures(self) -> None:
        obligation_ids = {o["id"] for o in self.module["obligations"]}
        self.assertEqual(len(self.check_ids), 39)
        self.assertEqual({c["control_id"] for c in self.checks}, obligation_ids)
        self.assertEqual(set(self.check_ids), set(DETECTORS))
        self.assertEqual(set(self.check_ids), set(FIXTURES))
        for check in self.checks:
            self.assertEqual(CONTROL_BY_CHECK[check["check_id"]], check["control_id"])
            self.assertEqual(set(FIXTURES[check["check_id"]]), {"positive", "negative", "edge"})

    def test_signal_only_matches_spec_automation_level(self) -> None:
        spec_signal = {c["check_id"] for c in self.checks if c["automation_level"] == "partially_automated"}
        self.assertEqual(spec_signal, set(SIGNAL_ONLY))
        for cid in ("UY-CRYPTO-001", "UY-WEBINDEX-001", "UY-CONSENT-002", "UY-XFER-001"):
            self.assertIn(cid, SIGNAL_ONLY)

    def test_synthetic_fixtures_match_contract(self) -> None:
        report = run_all(self.check_ids)
        bad = [f"{r['check_id']} {r['case']} -> {r['verdict']}" for r in report["rows"] if not r["ok"]]
        self.assertEqual(bad, [])

    def test_realistic_trees_validation_passes(self) -> None:
        self.assertEqual(self.realistic["violations"], [])

    def test_good_trees_pass_and_bad_trees_never_pass(self) -> None:
        for cid, detector in DETECTORS.items():
            with self.subTest(check=cid):
                self.assertEqual(detector(GOOD)["verdict"], "pass")
                self.assertEqual(detector(GOOD_ALT)["verdict"], "pass")
                self.assertNotEqual(detector(BAD)["verdict"], "pass")
                self.assertIn(detector(NEUTRAL)["verdict"], {"requires_review", "not_applicable"})
                if cid in BAD_MUST_FAIL:
                    self.assertEqual(detector(BAD)["verdict"], "fail")
                if cid in SIGNAL_ONLY:
                    self.assertNotEqual(detector(BAD)["verdict"], "fail")

    def test_no_express_encryption_mandate_means_no_fail(self) -> None:
        verdict = DETECTORS["UY-CRYPTO-001"](BAD)["verdict"]
        self.assertEqual(verdict, "requires_review")

    def test_module_coverage_is_derived_and_never_verified(self) -> None:
        derived = reassess_scanner_coverage(self.module, self.realistic)
        for obl in self.module["obligations"]:
            self.assertEqual(obl["technical_coverage_status"], derived[obl["id"]], obl["id"])
            self.assertNotEqual(obl["technical_coverage_status"], "verified")
        self.assertEqual(self.module["review_status"], "unverified")

    def test_partial_requires_independent_confirmation(self) -> None:
        confirmed = self.realistic["independently_confirmed"]
        for check in self.checks:
            obl = next(o for o in self.module["obligations"] if o["id"] == check["control_id"])
            if obl["technical_coverage_status"] == "partially_verified":
                self.assertTrue(confirmed[check["check_id"]], check["check_id"])

    def test_wired_into_inspection_runtime(self) -> None:
        good = run_module_inspection_checks(module_id="uy-privacy", module=self.module, files=GOOD)
        bad = run_module_inspection_checks(module_id="uy-privacy", module=self.module, files=BAD)
        self.assertTrue(good["available"])
        self.assertEqual(good["ran_count"], 39)
        self.assertEqual(good["verdict_counts"], {"pass": 39})
        self.assertNotIn("pass", bad["verdict_counts"])
        self.assertEqual(bad["verdict_counts"]["fail"], len(BAD_MUST_FAIL))


if __name__ == "__main__":
    unittest.main()
