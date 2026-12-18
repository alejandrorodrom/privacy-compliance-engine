#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from cl_inspection_fixture_lib import DETECTORS, FIXTURES, SIGNAL_ONLY, run_all  # noqa: E402
from run_cl_inspection_fixtures import (  # noqa: E402
    PENDING_AFTER_REASSESSMENT,
    reassess_scanner_coverage,
)


class ClInspectionFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = json.loads(
            (ROOT / "registry" / "jurisdictions" / "cl-privacy.json").read_text(encoding="utf-8")
        )
        cls.check_ids = [c["check_id"] for c in cls.module["inspection_checks"]]

    def test_every_module_check_has_detector_and_fixtures(self) -> None:
        self.assertEqual(len(self.check_ids), 78)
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

    def test_signal_only_negative_never_fail(self) -> None:
        report = run_all(self.check_ids)
        for row in report["rows"]:
            if row["check_id"] in SIGNAL_ONLY and row["case"] == "negative":
                self.assertNotEqual(row["verdict"], "fail", row)

    def test_deferred_track_edge_not_gap(self) -> None:
        report = run_all(self.check_ids)
        deferred = [cid for cid in self.check_ids if cid.endswith("-002") or cid in {
            "CL-PROOF-001",
            "CL-CONSENT-003",
            "CL-CONSENT-004",
            "CL-HEALTH-001",
            "CL-BIOMETRIC-001",
            "CL-MINIM-001",
            "CL-GEO-001",
            "CL-ACCESS-003",
            "CL-OPPOSE-001",
            "CL-ADM-001",
            "CL-PORTAB-001",
            "CL-CONTACT-001",
            "CL-ANON-001",
            "CL-AFFIL-001",
            "CL-RESEARCH-001",
            "CL-PBD-001",
            "CL-SECREV-001",
            "CL-AUDIT-001",
            "CL-CONFID-001",
            "CL-SUBPROC-001",
            "CL-CESION-001",
            "CL-XFER-001",
            "CL-NNA-001",
            "CL-INCIDENT-001",
        }]
        for row in report["rows"]:
            if row["check_id"] in deferred and row["case"] == "edge":
                self.assertIn(row["verdict"], {"not_applicable", "requires_review", "pass"}, row)

    def test_scanner_reassessment_never_verified(self) -> None:
        coverage = reassess_scanner_coverage(self.module)
        self.assertTrue(PENDING_AFTER_REASSESSMENT)
        self.assertTrue(PENDING_AFTER_REASSESSMENT <= set(coverage))
        self.assertNotIn("verified", set(coverage.values()))
        for oid in PENDING_AFTER_REASSESSMENT:
            self.assertEqual(coverage[oid], "pending", oid)
        for oid, status in coverage.items():
            if oid not in PENDING_AFTER_REASSESSMENT:
                self.assertEqual(status, "partially_verified", oid)


if __name__ == "__main__":
    unittest.main()
