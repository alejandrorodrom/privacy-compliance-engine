#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from mx_inspection_fixture_lib import (  # noqa: E402
    DETECTORS,
    FIXTURES,
    REAL_CASES,
    REAL_NO_FAIL,
    SIGNAL_ONLY,
    SYNTHETIC_ONLY,
    run_all,
    run_real_cases,
)
from run_mx_inspection_fixtures import PENDING_AFTER_REASSESSMENT  # noqa: E402


class MxInspectionFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        module = json.loads(
            (ROOT / "registry" / "jurisdictions" / "mx-lfpdppp.json").read_text(
                encoding="utf-8"
            )
        )
        cls.module = module
        cls.check_ids = [c["check_id"] for c in module["inspection_checks"]]
        cls.obligation_ids = {o["id"] for o in module["obligations"]}

    def test_every_module_check_has_detector_and_fixtures(self) -> None:
        self.assertEqual(len(self.check_ids), 35)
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
        self.assertEqual(report["case_count"], 105)

    def test_signal_only_negative_never_fail(self) -> None:
        report = run_all(self.check_ids)
        for row in report["rows"]:
            if row["check_id"] in SIGNAL_ONLY and row["case"] == "negative":
                self.assertNotEqual(row["verdict"], "fail", row)

    def test_foreign_destination_alone_is_never_gap(self) -> None:
        det = DETECTORS["MX-XBORDER-001"]
        for text in ("region=us-east\n", "region=eu-west\nunmapped=true\n", "foreign_alone_gap\nregion=us-east\n"):
            self.assertNotEqual(det({"infra.yaml": text})["verdict"], "fail")

    def test_finding_policy_edges_never_fail(self) -> None:
        """Each finding_policy edge fixture must stay out of 'fail'."""
        policy_ids = {
            c["check_id"] for c in self.module["inspection_checks"] if c.get("finding_policy")
        }
        self.assertTrue(policy_ids)
        report = run_all(self.check_ids)
        for row in report["rows"]:
            if row["check_id"] in policy_ids and row["case"] == "edge":
                self.assertNotEqual(row["verdict"], "fail", row)

    def test_no_secret_values_in_verdicts(self) -> None:
        report = run_all(self.check_ids)
        for row in report["rows"] + run_real_cases(self.check_ids)["rows"]:
            self.assertNotIn("hunter2", row["reason"])
            self.assertNotIn("abcd", row["reason"])

    def test_substring_collision_regressions(self) -> None:
        self.assertEqual(
            DETECTORS["MX-OPPOSE-001"]({"a": "arco_channel=true\nno_oppose_flag=true\n"})["verdict"],
            "fail",
        )
        self.assertEqual(
            DETECTORS["MX-ADM-001"](
                {"a": "adm=true\nlegal_effects=true\nno_oppose_channel=true\nstop_flow=true\n"}
            )["verdict"],
            "fail",
        )

    def test_realistic_code_cases_match(self) -> None:
        report = run_real_cases(self.check_ids)
        bad = [
            f"{r['check_id']} {r['case']} -> {r['verdict']} (allowed {r['allowed']})"
            for r in report["rows"]
            if not r["ok"]
        ]
        self.assertFalse(bad, "\n".join(bad))
        self.assertEqual(report["checks_with_real_cases"], 35)

    def test_real_cases_and_synthetic_only_are_disjoint(self) -> None:
        self.assertFalse(SYNTHETIC_ONLY & set(REAL_CASES))
        self.assertTrue(SYNTHETIC_ONLY.issubset(set(self.check_ids)))

    def test_every_non_signal_check_has_real_fail_or_review_case(self) -> None:
        """Each detector is exercised on real code beyond the happy path."""
        for cid in self.check_ids:
            allowed = set().union(*(a for _, _, a in REAL_CASES[cid]))
            self.assertTrue(allowed - {"pass"}, cid)

    def test_real_no_fail_checks_never_fail_on_real_code(self) -> None:
        self.assertEqual(REAL_NO_FAIL, {"MX-PURPOSE-001", "MX-DISSOC-001"})
        from mx_realistic_trees import BAD, GOOD

        for cid in REAL_NO_FAIL:
            det = DETECTORS[cid]
            for _, files, allowed in REAL_CASES[cid]:
                self.assertNotIn("fail", allowed, cid)
                self.assertNotEqual(det(files)["verdict"], "fail", cid)
            for tree in (GOOD, BAD):
                self.assertNotEqual(det(tree)["verdict"], "fail", cid)

    def test_real_pattern_false_positive_regressions(self) -> None:
        # Dump with example.com addresses is not production PII.
        self.assertNotEqual(
            DETECTORS["MX-OPS-001"](
                {"db/prod_seed.sql": "INSERT INTO clientes (email) VALUES ('a@example.com');\n"}
            )["verdict"],
            "fail",
        )
        # Open rules on a non-personal collection are not a tenant-ACL failure.
        self.assertNotEqual(
            DETECTORS["MX-OUTSOURCE-001"](
                {"firestore.rules": "match /productos/{id} {\n  allow read: if true;\n}\n"}
            )["verdict"],
            "fail",
        )
        # Rejection flag checked before sending: no transfer failure.
        self.assertNotEqual(
            DETECTORS["MX-XFER-001"](
                {"crm.py": "if not c.allow_sharing:\n    return\nhubspot.create(c)\n"}
            )["verdict"],
            "fail",
        )
        # Time-bound vendor admin is review, not permanent-admin failure.
        self.assertNotEqual(
            DETECTORS["MX-ENCARGADO-001"](
                {"vendor.tf": "AdministratorAccess\nmax_session_duration = 3600\n"}
            )["verdict"],
            "fail",
        )
        # Role-gated export without trace is review, not failure.
        self.assertEqual(
            DETECTORS["MX-EXFIL-001"](
                {"admin.py": "@permission_required('x')\ndef exportar_clientes(r): ...\n"}
            )["verdict"],
            "requires_review",
        )
        # Hashing is pseudonymisation, never shown as irreversible dissociation.
        self.assertEqual(
            DETECTORS["MX-DISSOC-001"](
                {"anonymize.py": "df.drop(columns=['email'])\nhashlib.sha256(x)\n"}
            )["verdict"],
            "requires_review",
        )

    def test_realistic_trees_discriminate(self) -> None:
        from mx_realistic_trees import BAD, GOOD

        good = {cid: det(GOOD)["verdict"] for cid, det in DETECTORS.items()}
        bad = {cid: det(BAD)["verdict"] for cid, det in DETECTORS.items()}
        self.assertNotIn("fail", good.values())
        self.assertNotIn("pass", bad.values())
        self.assertGreaterEqual(list(good.values()).count("pass"), 30)
        self.assertGreaterEqual(list(bad.values()).count("fail"), 16)
        for cid in (
            "MX-EXFIL-001",
            "MX-CONF-001",
            "MX-XFER-001",
            "MX-ENCARGADO-001",
            "MX-DOWNSTREAM-001",
            "MX-OUTSOURCE-001",
            "MX-OPS-001",
        ):
            self.assertEqual(good[cid], "pass", cid)
            self.assertEqual(bad[cid], "fail", cid)

    def test_absence_in_sample_is_never_not_applicable(self) -> None:
        """Missing keywords in a bounded sample must not flip a control to N/A."""
        for cid, det in DETECTORS.items():
            if cid in SIGNAL_ONLY:
                continue
            for files in ({"app.py": "x = 1\n"}, {"README.md": "Proyecto de ejemplo\n"}):
                self.assertNotEqual(det(files)["verdict"], "not_applicable", cid)

    def test_pending_scanner_ids_exist_and_never_verified(self) -> None:
        self.assertEqual(
            PENDING_AFTER_REASSESSMENT,
            {"tech_dissociation", "tech_consent_sensitive_written", "tech_purpose_binding"},
        )
        self.assertTrue(PENDING_AFTER_REASSESSMENT.issubset(self.obligation_ids))
        for o in self.module["obligations"]:
            self.assertIn(
                o["technical_coverage_status"], {"pending", "partially_verified"}, o["id"]
            )
        self.assertEqual(self.module["review_status"], "unverified")


if __name__ == "__main__":
    unittest.main()
