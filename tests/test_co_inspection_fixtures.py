#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from co_inspection_fixture_lib import DETECTORS, FIXTURES, SIGNAL_ONLY, run_all  # noqa: E402
from co_realistic_trees import (  # noqa: E402
    BAD_MUST_FAIL,
    BAD_TREES,
    GOOD_MUST_PASS,
    GOOD_TREES,
    MIXED_MUST_BE_REVIEW,
    TREES,
)
from run_co_inspection_fixtures import (  # noqa: E402
    pending_obligation_ids,
    realistic_report,
    reassess_scanner_coverage,
)


class CoInspectionFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = json.loads(
            (ROOT / "registry" / "jurisdictions" / "co-1581.json").read_text(encoding="utf-8")
        )
        cls.check_ids = [c["check_id"] for c in cls.module["inspection_checks"]]

    def test_every_module_check_has_detector_and_fixtures(self) -> None:
        self.assertEqual(len(self.check_ids), 34)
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

    def test_signal_only_checks_never_fail_on_realistic_code(self) -> None:
        for tree, files in TREES.items():
            for cid in SIGNAL_ONLY:
                self.assertNotEqual(DETECTORS[cid](files)["verdict"], "fail", (tree, cid))

    # --- realistic trees: detection on natural identifiers -----------------

    def test_realistic_trees_validation_passes(self) -> None:
        report = realistic_report()
        self.assertTrue(report["passed"], "\n".join(report["violations"]))

    def test_good_trees_pass_and_never_fail(self) -> None:
        """Both independent good trees (Python/Flask, TypeScript/Express) pass every check."""
        for tree in GOOD_TREES:
            verdicts = {c: DETECTORS[c](TREES[tree])["verdict"] for c in DETECTORS}
            self.assertNotIn("fail", verdicts.values(), tree)
            for cid in GOOD_MUST_PASS:
                self.assertEqual(verdicts[cid], "pass", (tree, cid))

    def test_bad_trees_fail_where_explicit_and_never_pass(self) -> None:
        for tree in BAD_TREES:
            verdicts = {c: DETECTORS[c](TREES[tree])["verdict"] for c in DETECTORS}
            self.assertNotIn("pass", verdicts.values(), tree)
            for cid in BAD_MUST_FAIL:
                self.assertEqual(verdicts[cid], "fail", (tree, cid))

    def test_neutral_tree_never_decides(self) -> None:
        for cid, det in DETECTORS.items():
            self.assertIn(
                det(TREES["neutral"])["verdict"], {"requires_review", "not_applicable"}, cid
            )

    def test_mixed_signals_stay_inconclusive(self) -> None:
        for cid in MIXED_MUST_BE_REVIEW:
            self.assertEqual(DETECTORS[cid](TREES["mixed"])["verdict"], "requires_review", cid)

    def test_false_positive_probes_stay_inconclusive(self) -> None:
        probes = {
            "remember_me_prechecked": ("CO-AUTH-001", {"a.html": '<input type="checkbox" name="remember_me" checked>\n<input name="email">'}),
            "log_message_word_only": ("CO-MINIMIZE-001", {"a.py": 'import logging\nlogging.info("email sent to queue")\nuser_email = 1'}),
            "hash_is_not_at_rest": ("CO-ENCRYPT-001", {"a.py": "import bcrypt\nuser_email = 1\nssl = True"}),
            "bare_current_user": ("CO-IAM-001", {"a.py": "x = current_user\nuser_email = 1"}),
            "placeholder_secret": ("CO-SECRETS-001", {"a.py": 'API_KEY = "your_api_key_here_please"\nuser_email = 1'}),
            "bind_all_interfaces": ("CO-DBHARDEN-001", {"a.py": 'app.run(host="0.0.0.0")\nuser_email = 1\ndb = 1'}),
            # the nine controls added by "los patrones": generic vocabulary must not decide
            "health_endpoint_not_sensitive": ("CO-SENSITIVE-001", {"a.py": "@app.get('/health')\ndef health():\n    email = 1  # encrypt tls"}),
            "clothes_not_inventory": ("CO-INVENTORY-001", {"a.py": "# catalogo de ropa\nemail = 1"}),
            "jwt_claims_not_rectify": ("CO-RECTIFY-001", {"a.py": "@app.put('/x')\ndef u(): pass\nclaims = jwt.decode(t)\nemail = 1"}),
            "update_route_without_claim_legend": ("CO-RECTIFY-001", {"a.py": "@app.patch('/profile')\ndef u(): pass\nemail = 1\nvalidate(x)"}),
            "unrelated_sync_delete_processor": ("CO-SYNC-001", {"a.py": "def sync_cache():\n    delete(old)\nclass ImageProcessor: pass\nemail = 1\nwebhook = 1"}),
            "child_process_not_minors": ("CO-MINORS-001", {"a.js": "const cp = require('child_process');\nconst fechaNacimiento = 1;"}),
            "tutorial_not_tutor": ("CO-MINORS-001", {"a.py": "birth_date = 1\nis_minor = lambda d: d < 18\n# see tutorial"}),
            "reclamos_without_ticket": ("CO-CHANNEL-001", {"a.py": "email = 1\nreclamos = []\nrequest_id = 1"}),
            "region_only_not_transfer_mechanism": ("CO-XBORDER-001", {"a.tf": "region = 'us-east-1'\nemail = 1"}),
            "policy_version_without_reconsent": ("CO-POLICYCHG-001", {"a.py": "POLICY_VERSION = '1'\nemail = 1"}),
            "map_data_not_inventory": ("CO-INVENTORY-001", {"a.py": "email = 1\nmap_data(x)"}),
            "required_input_not_sensitive": ("CO-SENSITIVE-001", {"a.html": "<input name='email' required>"}),
        }
        for name, (cid, files) in probes.items():
            self.assertEqual(DETECTORS[cid](files)["verdict"], "requires_review", name)

    def test_detectors_never_echo_matched_values(self) -> None:
        secret_like = "zq9x8w7v6u5t4s3r2q1p0o9n"
        files = {"a.py": f'API_KEY = "{secret_like}"\nuser_email = "person@example.org"\n'}
        for cid, det in DETECTORS.items():
            result = det(files)
            blob = json.dumps(result)
            self.assertNotIn(secret_like, blob, cid)
            self.assertNotIn("person@example.org", blob, cid)

    # --- derived coverage ---------------------------------------------------

    def test_scanner_coverage_is_derived_and_never_verified(self) -> None:
        coverage = reassess_scanner_coverage(self.module)
        self.assertEqual(set(coverage), {o["id"] for o in self.module["obligations"]})
        self.assertNotIn("verified", coverage.values())
        self.assertLessEqual(set(coverage.values()), {"partially_verified", "pending"})

    def test_derivation_falls_back_to_pending_when_detector_stops_discriminating(self) -> None:
        report = realistic_report()
        broken = json.loads(json.dumps(report))
        broken["discriminating"]["CO-SYNC-001"] = False
        derived = reassess_scanner_coverage(self.module, broken)
        self.assertEqual(derived[self._oid("CO-SYNC-001")], "pending")
        self.assertEqual(sum(v == "pending" for v in derived.values()), 1)

    def _oid(self, check_id: str) -> str:
        return next(c["control_id"] for c in self.module["inspection_checks"] if c["check_id"] == check_id)

    def test_runtime_reads_prisma_schemas(self) -> None:
        from inspection_runtime import _TEXT_SUFFIX

        for suffix in (".prisma", ".graphql", ".kt", ".cs", ".vue", ".svelte", ".hcl"):
            self.assertIn(suffix, _TEXT_SUFFIX)

    def test_module_coverage_matches_derivation(self) -> None:
        derived = reassess_scanner_coverage(self.module)
        for obl in self.module["obligations"]:
            self.assertEqual(obl["technical_coverage_status"], derived[obl["id"]], obl["id"])
        counts = self.module["validation"]["counts_from_technical_coverage_status"]
        self.assertEqual(counts.get("pending", 0), len(pending_obligation_ids(self.module)))

    def test_pending_means_no_demonstrated_discrimination(self) -> None:
        report = realistic_report()
        by_control = {c["control_id"]: c["check_id"] for c in self.module["inspection_checks"]}
        for oid in pending_obligation_ids(self.module):
            self.assertFalse(report["discriminating"][by_control[oid]], oid)
        for oid, status in reassess_scanner_coverage(self.module).items():
            if status == "partially_verified":
                self.assertTrue(report["discriminating"][by_control[oid]], oid)

    def test_module_keeps_executable_state(self) -> None:
        """co-1581 must not regress to specification_only."""
        checks = self.module["inspection_checks"]
        self.assertTrue(all(c["validation_status"] == "executable" for c in checks))
        self.assertEqual(self.module["validation"]["inspection_checks_status"], "executable")
        self.assertEqual(self.module["validation"]["fixtures_status"], "passed")
        self.assertEqual(self.module["review_status"], "unverified")
        ids = [r["id"] for r in self.module["out_of_scope_reminders"]]
        self.assertEqual(len(ids), len(set(ids)), "duplicated out_of_scope_reminders")


if __name__ == "__main__":
    unittest.main()
