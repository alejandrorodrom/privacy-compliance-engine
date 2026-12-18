#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from ca_inspection_fixture_lib import DETECTORS, FIXTURES, SIGNAL_ONLY, run_all  # noqa: E402
from run_ca_inspection_fixtures import PENDING_SCANNER  # noqa: E402


class CaInspectionFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        module = json.loads(
            (ROOT / "registry" / "jurisdictions" / "ca-pipeda.json").read_text(
                encoding="utf-8"
            )
        )
        cls.check_ids = [c["check_id"] for c in module["inspection_checks"]]
        cls.obligation_ids = {o["id"] for o in module["obligations"]}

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

    def test_signal_only_negative_never_fail(self) -> None:
        report = run_all(self.check_ids)
        for row in report["rows"]:
            if row["check_id"] in SIGNAL_ONLY and row["case"] == "negative":
                self.assertNotEqual(row["verdict"], "fail", row)

    def test_pending_scanner_ids_exist(self) -> None:
        self.assertEqual(len(PENDING_SCANNER), 12)
        self.assertTrue(PENDING_SCANNER.issubset(self.obligation_ids))


if __name__ == "__main__":
    unittest.main()
