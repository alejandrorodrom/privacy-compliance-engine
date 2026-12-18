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

from inspection_runtime import run_module_inspection_checks  # noqa: E402
from run_uk_inspection_fixtures import PENDING_AFTER_REASSESSMENT  # noqa: E402
from uk_inspection_fixture_lib import DETECTORS, FIXTURES, SIGNAL_ONLY, run_all  # noqa: E402


class UkInspectionFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = json.loads(
            (ROOT / "registry" / "jurisdictions" / "uk-gdpr.json").read_text(encoding="utf-8")
        )
        cls.check_ids = [c["check_id"] for c in cls.module["inspection_checks"]]
        cls.obligation_ids = {o["id"] for o in cls.module["obligations"]}

    def test_every_module_check_has_detector_and_fixtures(self) -> None:
        self.assertEqual(len(self.check_ids), 42)
        self.assertTrue(all(cid.startswith("GB-") for cid in self.check_ids))
        self.assertEqual(set(self.check_ids), set(DETECTORS))
        self.assertEqual(set(self.check_ids), set(FIXTURES))
        self.assertEqual({c["control_id"] for c in self.module["inspection_checks"]}, self.obligation_ids)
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
        self.assertEqual(report["case_count"], 126)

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

    def test_transfer_signal_and_eu_scc_without_addendum(self) -> None:
        det = DETECTORS["GB-TRANSFER-001"]
        for text in (
            "region: us-east-1\n",
            "region: us-east-1\negress: true\nforeign_destination_unmapped: true\n",
            "egress: true\nregion: ap-south-1\n",
        ):
            self.assertNotEqual(det({"infra.yaml": text})["verdict"], "fail", text)
        scc_only = "region: us-east-1\ntransfer_mechanism: scc\neu_scc_only: true\nidta: x\n"
        self.assertEqual(det({"infra.yaml": scc_only})["verdict"], "requires_review")

    def test_recognised_legitimate_interest_needs_annex1_condition(self) -> None:
        det = DETECTORS["GB-BASIS-001"]
        without = {"b.py": "lawful_basis = 1\nrecognised_legitimate_interest = True\n"}
        with_cond = {"b.py": "lawful_basis = 1\nrecognised_legitimate_interest = True\nannex1_condition = 'crime'\n"}
        self.assertEqual(det(without)["verdict"], "requires_review")
        self.assertEqual(det(with_cond)["verdict"], "pass")

    def test_pecr_schedule_a1_exceptions(self) -> None:
        det = DETECTORS["GB-DEVICE-001"]
        self.assertEqual(det({"i.html": "<script>facebook_pixel.init()</script>\n"})["verdict"], "fail")
        self.assertEqual(det({"i.html": "<script>gtag('js')</script>\n"})["verdict"], "fail")
        stats = {"i.html": "<script>gtag('js')</script>\ncookie_info\nanalytics_opt_out\n"}
        self.assertEqual(det(stats)["verdict"], "requires_review")
        self.assertEqual(det({"i.html": "session()\nstrictly_necessary_only\n"})["verdict"], "not_applicable")
        self.assertEqual(det({"i.html": "<script>app()</script>\n"})["verdict"], "requires_review")

    def test_marketing_soft_opt_in_is_review_not_pass(self) -> None:
        det = DETECTORS["GB-MARKETING-001"]
        for marker in ("soft_opt_in_claimed", "charity_soft_opt_in"):
            tree = {"m.py": f"campaign = True\nunsubscribe_link = True\n{marker} = True\n"}
            self.assertEqual(det(tree)["verdict"], "requires_review", marker)

    def test_complaints_channel_is_decisive(self) -> None:
        det = DETECTORS["GB-COMPLAINTS-001"]
        self.assertEqual(det({"p.py": "user_email = row\nno_complaint_channel = True\n"})["verdict"], "fail")
        self.assertEqual(
            det({"c.py": "complaints = True\ncomplaint_form = Form()\ncomplaint_ack_30d = True\n"})["verdict"],
            "pass",
        )
        control = next(o for o in self.module["obligations"] if o["id"] == "tech_complaints_channel")
        self.assertEqual(control.get("applies_from"), "2026-06-19")

    def test_adm_restrictions_stay_review(self) -> None:
        det = DETECTORS["GB-ADM-001"]
        for marker in ("adm_basis_recognised_li", "special_category_adm", "no_human_review"):
            tree = {"d.py": f"significant_decision = True\n{marker} = True\n"}
            self.assertEqual(det(tree)["verdict"], "requires_review", marker)

    def test_identifier_boundaries_prevent_collisions(self) -> None:
        self.assertEqual(
            DETECTORS["GB-OBJECT-001"]({"a": "objection = True\nno_objection_flag = True\n"})["verdict"],
            "fail",
        )
        self.assertNotEqual(
            DETECTORS["GB-ADM-001"]({"a": "credit_score = 1\nno_human_review = True\n"})["verdict"],
            "pass",
        )

    def test_art32_is_not_a_checklist(self) -> None:
        tree = {"app.py": "user_email = row\nno_siem = True\nno_sast = True\n"}
        for cid in ("GB-SECURITY-001", "GB-INTEGRITY-001", "GB-CRYPTO-001", "GB-LOGS-001"):
            self.assertNotEqual(DETECTORS[cid](tree)["verdict"], "fail", cid)
        cleartext_low_risk = {"cfg.yaml": "user_email: true\nendpoint: http://api.example\n"}
        self.assertEqual(DETECTORS["GB-CRYPTO-001"](cleartext_low_risk)["verdict"], "requires_review")

    def test_no_secret_values_in_verdicts(self) -> None:
        verdict = DETECTORS["GB-SECRETS-001"]({"config.py": "password = 'hunter2'\n"})
        self.assertEqual(verdict["verdict"], "fail")
        self.assertNotIn("hunter2", verdict["reason"])

    def test_runtime_wiring(self) -> None:
        report = run_module_inspection_checks(
            module_id="uk-gdpr",
            module=self.module,
            files={"api.py": "api = True\nuser_email = row\n@login_required\n@authorize_resource\n"},
        )
        self.assertTrue(report["available"])
        self.assertEqual(report["ran_count"], 42)
        self.assertEqual(report["by_control_id"]["tech_iam_authn_authz"]["verdict"], "pass")
        self.assertTrue(report["by_check_id"]["GB-TRANSFER-001"]["signal_only"])

    def test_end_to_end_verdicts_never_create_gaps_and_respect_complaints_date(self) -> None:
        from evaluate_obligations import evaluate_run

        good = {
            "api/users.py": "api = True\nuser_email = row\n@login_required\n@authorize_resource\n",
            "privacy/complaints.py": "complaints = True\ncomplaint_form = Form()\ncomplaint_ack_30d = True\n",
            "web/index.html": "<script>gtag('js')</script>\ncmp_loaded\nblock_until_consent\nreject_all\n",
        }
        bad = {
            "api/users.py": "api = True\nuser_email = row\npublic_pii_route = True\nno_complaint_channel = True\n",
            "web/index.html": "<script>facebook_pixel.init()</script>\nfires_before_consent\n",
        }

        def audit(tree: dict[str, str], run_id: str, as_of: date) -> tuple[dict, list[dict]]:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for rel, text in tree.items():
                    path = root / rel
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text, encoding="utf-8")
                run_dir = root / "privacy-audit" / f"run-{run_id}"
                (run_dir / "code" / "evaluations").mkdir(parents=True)
                (run_dir / "findings").mkdir()
                (run_dir / "manifest.json").write_text(
                    json.dumps({"run_id": run_id, "modules": ["uk-gdpr"]}) + "\n", encoding="utf-8"
                )
                inv = {"by_category": {}, "signals": [{"path": rel} for rel in tree]}
                (run_dir / "code" / "privacy_inventory.json").write_text(
                    json.dumps(inv) + "\n", encoding="utf-8"
                )
                summary = evaluate_run(run_dir, as_of=as_of, merge=False, code_root=root)
                items = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8"))[
                    "items"
                ]
                return summary, items

        today = date(2026, 12, 17)
        good_summary, good_items = audit(good, "uk-good", today)
        bad_summary, bad_items = audit(bad, "uk-bad", today)
        good_mod = good_summary["inspection_runtime"]["modules"]["uk-gdpr"]
        bad_mod = bad_summary["inspection_runtime"]["modules"]["uk-gdpr"]
        self.assertGreaterEqual(good_mod["verdict_counts"].get("pass", 0), 3)
        self.assertNotIn("fail", good_mod["verdict_counts"])
        self.assertGreaterEqual(bad_mod["verdict_counts"].get("fail", 0), 3)
        for items in (good_items, bad_items):
            self.assertFalse(any(f.get("status") in {"gap", "pass"} for f in items))

        def complaint_ids(items: list[dict]) -> list[dict]:
            return [f for f in items if "tech_complaints_channel" in json.dumps(f)]

        self.assertTrue(complaint_ids(good_items))
        _, before_items = audit(good, "uk-before-s164a", date(2026, 5, 1))
        self.assertFalse(complaint_ids(before_items))

    def test_pending_scanner_ids_exist_and_never_verified(self) -> None:
        self.assertEqual(len(PENDING_AFTER_REASSESSMENT), 12)
        self.assertTrue(PENDING_AFTER_REASSESSMENT.issubset(self.obligation_ids))
        for o in self.module["obligations"]:
            expected = "pending" if o["id"] in PENDING_AFTER_REASSESSMENT else "partially_verified"
            self.assertEqual(o["technical_coverage_status"], expected, o["id"])
        self.assertEqual(self.module["review_status"], "unverified")
        self.assertEqual(self.module["validation"]["fixtures_status"], "passed")


if __name__ == "__main__":
    unittest.main()
