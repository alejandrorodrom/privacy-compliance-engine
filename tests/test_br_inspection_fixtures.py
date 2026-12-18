#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from br_inspection_fixture_lib import (  # noqa: E402
    DETECTORS,
    FIXTURES,
    SIGNAL_ONLY,
    run_all,
)
from br_realistic_trees import (  # noqa: E402
    BAD_MUST_FAIL,
    BAD_TREES,
    GOOD_MUST_PASS,
    GOOD_TREES,
    MIXED_MUST_BE_REVIEW,
    TREES,
)
from evaluate_obligations import evaluate_run  # noqa: E402
from inspection_runtime import run_module_inspection_checks  # noqa: E402
from run_br_inspection_fixtures import (  # noqa: E402
    cross_check_report,
    pending_obligation_ids,
    realistic_report,
    reassess_scanner_coverage,
)

MINORS_CONTROLS = {
    "tech_children_adolescents",
    "tech_eca_privacy_defaults",
    "tech_eca_age_assurance",
    "tech_eca_parental_controls",
    "tech_eca_nna_profiling_ads",
}
_INVENTORY = {
    "by_category": {
        "pii_field": {"count": 1, "top_paths": [{"path": "models/user.py", "count": 1}]},
        "storage": {"count": 1, "top_paths": [{"path": "db/schema.sql", "count": 1}]},
    },
    "signals": [],
}


def _drafts_for(module_id: str, intake: dict) -> dict[str, dict]:
    with tempfile.TemporaryDirectory() as tmp:
        run_dir = Path(tmp)
        (run_dir / "code").mkdir()
        (run_dir / "intake").mkdir()
        (run_dir / "manifest.json").write_text(
            json.dumps({"run_id": "t", "modules": [module_id]}), encoding="utf-8"
        )
        (run_dir / "code" / "privacy_inventory.json").write_text(
            json.dumps(_INVENTORY), encoding="utf-8"
        )
        (run_dir / "intake" / "answers.json").write_text(json.dumps(intake), encoding="utf-8")
        evaluate_run(run_dir, merge=False, as_of=date(2026, 12, 17))
        items = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8"))["items"]
    return {item["obligation_ids"][0]: item for item in items}


class BrInspectionFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = json.loads(
            (ROOT / "registry" / "jurisdictions" / "br-lgpd.json").read_text(encoding="utf-8")
        )
        cls.check_ids = [c["check_id"] for c in cls.module["inspection_checks"]]

    def test_every_module_check_has_detector_and_fixtures(self) -> None:
        self.assertEqual(len(self.check_ids), 41)
        self.assertEqual(set(self.check_ids), set(DETECTORS))
        self.assertEqual(set(self.check_ids), set(FIXTURES))
        self.assertEqual(set(self.check_ids), set(GOOD_MUST_PASS))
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

    def test_signal_only_checks_never_fail(self) -> None:
        report = run_all(self.check_ids)
        for row in report["rows"]:
            if row["check_id"] in SIGNAL_ONLY:
                self.assertNotEqual(row["verdict"], "fail", row)
        for tree, files in TREES.items():
            for cid in SIGNAL_ONLY:
                self.assertNotEqual(DETECTORS[cid](files)["verdict"], "fail", (tree, cid))

    def test_portability_and_foreign_destination_are_never_auto_gaps(self) -> None:
        for cid in ("BR-PORTABILITY-001", "BR-XFER-001"):
            self.assertIn(cid, SIGNAL_ONLY)

    def test_module_checks_are_executable_and_fixtures_passed(self) -> None:
        for check in self.module["inspection_checks"]:
            self.assertEqual(check["validation_status"], "executable", check["check_id"])
            plan = check["fixture_plan"]
            self.assertTrue(plan["executed"] and plan["passed"], check["check_id"])
            self.assertEqual(plan["status"], "passed", check["check_id"])

    # --- realistic trees & cross-check --------------------------------------

    def test_realistic_trees_validation_passes(self) -> None:
        report = realistic_report()
        self.assertTrue(report["passed"], "\n".join(report["violations"]))

    def test_good_trees_pass_every_check_and_never_fail(self) -> None:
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

    def test_foreign_trees_never_produce_false_fails_or_bad_passes(self) -> None:
        cross = cross_check_report()
        self.assertTrue(cross["trees"], "no foreign trees loaded")
        self.assertEqual(cross["demoted"], {}, cross["demoted"])
        self.assertEqual(cross["bad_tree_passes"], [], cross["bad_tree_passes"])

    def test_false_positive_probes_stay_inconclusive(self) -> None:
        probes = {
            "remember_me_prechecked": (
                "BR-CONSENT-001",
                {"a.html": '<input type="checkbox" name="remember_me" checked>\n<input name="email">'},
            ),
            "log_message_word_only": (
                "BR-MINIMIZE-001",
                {"a.py": 'import logging\nlogging.info("email enviado para fila")\nemail = 1'},
            ),
            "hash_is_not_at_rest": (
                "BR-CRYPTO-001",
                {"a.py": "import bcrypt\nemail = 1\nssl = True"},
            ),
            "placeholder_secret": (
                "BR-SECRETS-001",
                {"a.py": 'API_KEY = "sua_chave_api_aqui_exemplo"\nemail = 1'},
            ),
            "bind_all_interfaces": (
                "BR-STORAGE-001",
                {"a.py": 'app.run(host="0.0.0.0")\nemail = 1\ndb = 1'},
            ),
            "egress_open_ingress_private": (
                "BR-STORAGE-001",
                {
                    "db.tf": 'resource "aws_security_group" "db" {\n'
                    '  ingress { from_port = 5432 cidr_blocks = ["10.0.0.0/16"] }\n'
                    '  egress { cidr_blocks = ["0.0.0.0/0"] }\n}\nemail = 1\n'
                },
            ),
            "sincronizar_is_not_cron": (
                "BR-RETENTION-001",
                {"a.py": "email = 1\nretention = 30\ndef sincronizar(): pass\n"},
            ),
            # Probes for the 6 controls elevated via realistic patterns:
            "bare_purpose_without_legal_basis": (
                "BR-BASIS-001",
                {"a.py": "email = 1\npurpose = 'faturamento'\nis_legal = True\n"},
            ),
            "bare_privacy_link_without_art9_elements": (
                "BR-NOTICE-001",
                {"a.html": '<a href="/politica-de-privacidade">Privacidade</a>\n<input name="email">'},
            ),
            "ui_relevance_score_not_adm": (
                "BR-ADM-001",
                {"a.py": "email = 1\ndef ordenar_por_relevancia(items): return sorted(items)\n"},
            ),
            "product_catalog_public_flag_not_pbdesign": (
                "BR-PBDESIGN-001",
                {"a.py": "email = 1\nclass Produto:\n    is_public = True\n"},
            ),
            "security_audit_log_not_ropa_register": (
                "BR-RECORDS-001",
                {"a.py": 'email = 1\naudit_log.info("login")\n# catalogo de roupa\n'},
            ),
            "healthcheck_endpoint_not_health_data": (
                "BR-HEALTH-001",
                {"a.py": "@app.get('/health')\ndef health(): return {'ok': True}\nemail = 1\n"},
            ),
        }
        for name, (cid, files) in probes.items():
            self.assertEqual(DETECTORS[cid](files)["verdict"], "requires_review", name)

    # --- derived coverage & module isolation --------------------------------

    def test_scanner_coverage_is_derived_and_never_verified(self) -> None:
        coverage = reassess_scanner_coverage(self.module)
        self.assertEqual(set(coverage), {o["id"] for o in self.module["obligations"]})
        self.assertNotIn("verified", coverage.values())
        self.assertEqual(set(coverage.values()), {"partially_verified"})
        self.assertEqual(len(pending_obligation_ids(self.module)), 0)
        for obl in self.module["obligations"]:
            self.assertEqual(obl["technical_coverage_status"], coverage[obl["id"]], obl["id"])
        counts = self.module["validation"]["counts_from_technical_coverage_status"]
        self.assertEqual(counts, {"partially_verified": 41})

    def test_derivation_falls_back_to_pending_when_detector_stops_discriminating(self) -> None:
        report = realistic_report()
        broken = json.loads(json.dumps(report))
        broken["discriminating"]["BR-HEALTH-001"] = False
        derived = reassess_scanner_coverage(self.module, broken)
        self.assertEqual(derived["tech_health_data_sharing_limits"], "pending")
        self.assertEqual(sum(v == "pending" for v in derived.values()), 1)

    def test_br_conditional_rights_and_minors_intake_do_not_affect_other_modules(self) -> None:
        br = _drafts_for("br-lgpd", {"rights_tech_channel": False})
        for oid in ("tech_rights_portability", "tech_rights_opposition_flags"):
            self.assertEqual(br[oid]["status"], "needs_manual", oid)
            self.assertIn("rule:rights_conditional_no_auto_gap", br[oid]["technical"]["rule_notes"])
        self.assertEqual(br["tech_rights_channel"]["status"], "gap")

        br_no = _drafts_for("br-lgpd", {"children_digital_access": "no"})
        for oid in MINORS_CONTROLS:
            self.assertEqual(br_no[oid]["status"], "not_applicable", oid)

        # Other modules must remain completely untouched by br-lgpd rules:
        cl = _drafts_for("cl-privacy", {"rights_tech_channel": False, "children_digital_access": "no"})
        self.assertEqual(cl["tech_rights_channel"]["status"], "gap")
        self.assertNotIn(
            "rule:rights_conditional_no_auto_gap", cl["tech_rights_channel"]["technical"]["rule_notes"]
        )
        co = _drafts_for("co-1581", {"children_digital_access": "no"})
        self.assertNotEqual(co["tech_minors_digital"]["status"], "not_applicable")

    def test_runtime_runs_every_detector_without_leaking_values(self) -> None:
        secret_like = "zq9x8w7v6u5t4s3r2q1p0o9n"
        files = {"app.py": f'API_KEY = "{secret_like}"\nuser_email = "person@example.org"\n'}
        report = run_module_inspection_checks(
            module_id="br-lgpd", module=self.module, files=files
        )
        self.assertTrue(report["available"])
        self.assertEqual(report["ran_count"], 41)
        blob = json.dumps(report)
        self.assertNotIn(secret_like, blob)
        self.assertNotIn("person@example.org", blob)
        for row in report["rows"]:
            if row["signal_only"]:
                self.assertNotEqual(row["verdict"], "fail", row)


if __name__ == "__main__":
    unittest.main()
