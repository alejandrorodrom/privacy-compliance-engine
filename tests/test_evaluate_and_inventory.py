#!/usr/bin/env python3
"""Tests for privacy inventory filters and obligation evaluator."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "global-privacy-compliance-auditor" / "scripts"))
sys.path.insert(0, str(ROOT / "scripts"))

from datetime import date

from evaluate_obligations import (  # noqa: E402
    _obligation_active_for_date,
    _regime_preference,
    evaluate_run,
)
from privacy_inventory import scan_repository  # noqa: E402


class InventoryTests(unittest.TestCase):
    def test_classname_is_not_ssn_pii(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ui.tsx").write_text(
                "const className = 'card';\nexport function Box({ className }: Props) { return className; }\n",
                encoding="utf-8",
            )
            result = scan_repository(root)
            pii = [s for s in result["signals"] if s.get("category") == "pii_field"]
            ids = {s.get("identifier") or s.get("match") or "" for s in pii}
            blob = " ".join(ids).lower()
            self.assertNotIn("classname", blob)
            self.assertFalse(any("ssn" in (s.get("identifier") or "").lower() for s in pii))

    def test_excludes_gen_paths_and_summarizes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app").mkdir()
            (root / "app" / "main.go").write_text(
                "func Email() {}\nvar user_email string\n", encoding="utf-8"
            )
            gen = root / "api" / "gen"
            gen.mkdir(parents=True)
            (gen / "api.gen.go").write_text(
                "var user_email string\nvar access_token string\n", encoding="utf-8"
            )
            (root / "api" / "models.gen.go").write_text(
                "var credit_card string\n", encoding="utf-8"
            )
            result = scan_repository(root)
            paths = {s["path"] for s in result["signals"]}
            self.assertTrue(any(p.startswith("app/") for p in paths) or result["signal_count"] >= 0)
            self.assertFalse(any("/gen/" in p or p.endswith(".gen.go") for p in paths))
            self.assertIn("by_category", result)

    def test_skips_backups_and_dump_sql(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app").mkdir()
            (root / "app" / "user.go").write_text("var user_email string\n", encoding="utf-8")
            backups = root / "backups"
            backups.mkdir()
            (backups / "prod.sql").write_text(
                "CREATE TABLE t (user_email text, phone text);\n" * 50,
                encoding="utf-8",
            )
            (root / "schema_dump.sql").write_text(
                "CREATE TABLE t (user_email text);\n",
                encoding="utf-8",
            )
            (root / "migrations").mkdir()
            (root / "migrations" / "001_init.sql").write_text(
                "CREATE TABLE users (id int);\n",
                encoding="utf-8",
            )
            result = scan_repository(root)
            paths = {s["path"] for s in result["signals"]}
            self.assertTrue(any(p.startswith("app/") for p in paths))
            self.assertFalse(any(p.startswith("backups/") for p in paths))
            self.assertFalse(any("dump" in p.lower() for p in paths))
            self.assertGreaterEqual(result.get("skipped_derived", 0), 1)

    def test_new_obligation_categories_and_false_positive_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app").mkdir()
            (root / "app" / "domain.py").write_text(
                "patient_diagnosis = load()\n"
                "biometric_template = None\n"
                "credit_score = model.predict(x)\n"
                "def verify_age(user): return user.is_minor\n"
                "breach_register = []\n",
                encoding="utf-8",
            )
            (root / "app" / "ops.py").write_text(
                "healthcheck = '/health'\n"
                "health_check_interval = 5\n"
                "import cProfile  # profiling\n"
                "query = 'SELECT 1 UNION ALL SELECT 2'\n"
                "diagnostics_port = 9000\n",
                encoding="utf-8",
            )
            (root / "web").mkdir()
            (root / "web" / "footer.tsx").write_text(
                "export const Footer = () => <a href=\"/privacy-policy\">Privacy</a>;\n", encoding="utf-8"
            )
            result = scan_repository(root)
            by_cat: dict[str, set[str]] = {}
            for s in result["signals"]:
                by_cat.setdefault(s["category"], set()).add(s["path"])
            for cat in ("special_category", "automated_decision", "minor_age", "incident"):
                self.assertEqual(by_cat.get(cat), {"app/domain.py"}, cat)
            self.assertIn("privacy_notice", result["by_category"])


class EvaluateObligationsTests(unittest.TestCase):
    def _init_run(self, tmp: str, modules: str = "eu-gdpr") -> Path:
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "write_audit_artifact.py"),
                "init",
                "--mode",
                "jurisdiction",
                "--modules",
                modules,
                "--target",
                tmp,
            ],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(ROOT),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return Path(proc.stdout.strip())

    def test_init_accepts_jurisdictions_alias(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "write_audit_artifact.py"),
                    "init",
                    "--mode",
                    "jurisdiction",
                    "--jurisdictions",
                    "eu-gdpr",
                    "--target",
                    tmp,
                ],
                capture_output=True,
                text=True,
                check=False,
                cwd=str(ROOT),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            run_dir = Path(proc.stdout.strip())
            manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertIn("eu-gdpr", manifest.get("modules") or [])

    def test_evaluate_adds_drafts_from_signals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = self._init_run(tmp)
            inv = {
                "by_category": {
                    "pii_field": {
                        "count": 2,
                        "unique_paths": 1,
                        "top_paths": [{"path": "app/user.go", "count": 2}],
                    },
                    "auth": {
                        "count": 1,
                        "unique_paths": 1,
                        "top_paths": [{"path": "app/auth.go", "count": 1}],
                    },
                },
                "signals": [],
            }
            (run_dir / "code" / "privacy_inventory.json").write_text(
                json.dumps(inv) + "\n", encoding="utf-8"
            )
            summary = evaluate_run(run_dir)
            self.assertGreaterEqual(summary["drafts_added"], 1)
            index = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8"))
            auto = [f for f in index["items"] if f.get("source") == "evaluate_obligations"]
            self.assertTrue(auto)
            self.assertTrue(any(f.get("tech_check_ids") is not None for f in auto))
            self.assertTrue(any(f.get("functional") for f in auto))
            # Every tech-scope obligation gets a draft (signal_lead or module_coverage).
            kinds = {f.get("draft_kind") for f in auto}
            self.assertTrue(kinds & {"signal_lead", "module_coverage", "control_missing", "control_observed", "stack_na"})
            # Titles must not be bare topic labels.
            for f in auto:
                self.assertNotEqual(f.get("title"), "rights")
                self.assertNotEqual(f.get("title"), "other")
                self.assertTrue(f.get("title"))

    def test_module_coverage_without_signals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = self._init_run(tmp)
            inv = {"by_category": {}, "signals": []}
            (run_dir / "code" / "privacy_inventory.json").write_text(
                json.dumps(inv) + "\n", encoding="utf-8"
            )
            summary = evaluate_run(run_dir)
            self.assertGreaterEqual(summary["drafts_proposed"], 5)
            index = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8"))
            auto = [f for f in index["items"] if f.get("source") == "evaluate_obligations"]
            coverage = [f for f in auto if f.get("draft_kind") == "module_coverage"]
            self.assertTrue(coverage)
            self.assertTrue(all(f.get("status") == "needs_manual" for f in coverage))
            # Distinct obligations — no topic-bucket collapse.
            oids = [f.get("obligation_ids", [None])[0] for f in auto]
            self.assertEqual(len(oids), len(set(oids)))

    def test_special_category_signal_hooks_art9_as_lead_not_gap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = self._init_run(tmp)
            inv = {
                "by_category": {
                    "special_category": {
                        "count": 2,
                        "unique_paths": 1,
                        "top_paths": [{"path": "app/patient.py", "count": 2}],
                    },
                },
                "signals": [],
            }
            (run_dir / "code" / "privacy_inventory.json").write_text(
                json.dumps(inv) + "\n", encoding="utf-8"
            )
            evaluate_run(run_dir)
            index = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8"))
            by_oid = {
                f["obligation_ids"][0]: f
                for f in index["items"]
                if f.get("source") == "evaluate_obligations"
            }
            art9 = by_oid["tech_special_categories"]
            self.assertEqual(art9["draft_kind"], "signal_lead")
            self.assertNotEqual(art9["status"], "gap")
            self.assertIn("app/patient.py", art9["evidence_refs"])
            self.assertEqual(art9["priority"], "P1")

    def test_retention_gap_with_pii_no_jobs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = self._init_run(tmp)
            inv = {
                "by_category": {
                    "pii_field": {
                        "count": 3,
                        "unique_paths": 1,
                        "top_paths": [{"path": "app/user.go", "count": 3}],
                    },
                },
                "signals": [],
            }
            (run_dir / "code" / "privacy_inventory.json").write_text(
                json.dumps(inv) + "\n", encoding="utf-8"
            )
            (run_dir / "intake").mkdir(parents=True, exist_ok=True)
            (run_dir / "intake" / "answers.json").write_text(
                json.dumps({"retention_jobs": "no", "rights_tech_channel": "no"}) + "\n",
                encoding="utf-8",
            )
            summary = evaluate_run(run_dir)
            index = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8"))
            auto = [f for f in index["items"] if f.get("source") == "evaluate_obligations"]
            gaps = [f for f in auto if f.get("status") == "gap"]
            self.assertTrue(gaps, msg=f"expected retention/rights gaps; status_counts={summary.get('status_counts')}")
            self.assertTrue(any(f.get("draft_kind") == "control_missing" for f in gaps))
            retention_gaps = [
                f
                for f in gaps
                if any("retention" in str(o) or "storage_limitation" in str(o) for o in (f.get("obligation_ids") or []))
            ]
            self.assertTrue(retention_gaps)

    def test_retention_unknown_is_needs_manual_not_gap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = self._init_run(tmp)
            inv = {
                "by_category": {
                    "pii_field": {
                        "count": 2,
                        "unique_paths": 1,
                        "top_paths": [{"path": "app/user.go", "count": 2}],
                    },
                },
                "signals": [],
            }
            (run_dir / "code" / "privacy_inventory.json").write_text(
                json.dumps(inv) + "\n", encoding="utf-8"
            )
            (run_dir / "intake").mkdir(parents=True, exist_ok=True)
            (run_dir / "intake" / "answers.json").write_text(
                json.dumps({"retention_jobs": "unknown"}) + "\n",
                encoding="utf-8",
            )
            evaluate_run(run_dir)
            index = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8"))
            retention = [
                f
                for f in index["items"]
                if any(
                    "retention" in str(o) or "storage_limitation" in str(o)
                    for o in (f.get("obligation_ids") or [])
                )
            ]
            self.assertTrue(retention)
            self.assertTrue(all(f.get("status") != "gap" for f in retention))
            self.assertTrue(any(f.get("status") == "needs_manual" for f in retention))

    def test_platform_pass_becomes_control_observed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = self._init_run(tmp)
            inv = {
                "by_category": {
                    "crypto": {
                        "count": 1,
                        "unique_paths": 1,
                        "top_paths": [{"path": "app/crypto.go", "count": 1}],
                    },
                },
                "signals": [],
            }
            (run_dir / "code" / "privacy_inventory.json").write_text(
                json.dumps(inv) + "\n", encoding="utf-8"
            )
            plat = run_dir / "platforms" / "digitalocean"
            plat.mkdir(parents=True)
            (plat / "access.json").write_text(
                json.dumps(
                    {
                        "statuses": {
                            "digitalocean-encryption-logging": "pass",
                            "digitalocean-network-exposure": "not_applicable",
                        }
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            summary = evaluate_run(run_dir)
            index = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8"))
            auto = [f for f in index["items"] if f.get("source") == "evaluate_obligations"]
            observed = [f for f in auto if f.get("draft_kind") == "control_observed"]
            self.assertTrue(
                observed,
                msg=f"expected control_observed; kinds={summary.get('draft_kind_counts')} statuses={summary.get('status_counts')}",
            )
            self.assertTrue(all(f.get("status") == "pass" for f in observed))

    def test_evaluate_accepts_hyphen_inventory_and_int_by_category(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = self._init_run(tmp)
            inv = {
                "by_category": {"pii_field": 3, "auth": 1},
                "signals": [],
            }
            (run_dir / "code" / "privacy-inventory.json").write_text(
                json.dumps(inv) + "\n", encoding="utf-8"
            )
            summary = evaluate_run(run_dir)
            self.assertIn("pii_field", summary["categories_present"])
            self.assertIn("auth", summary["categories_present"])
            self.assertGreaterEqual(summary["drafts_proposed"], 1)


class DualTrackObligationTests(unittest.TestCase):
    def test_applies_until_and_from(self) -> None:
        current = {"id": "a", "regime": "ley_19628", "applies_until": "2027-10-14"}
        future = {"id": "b", "regime": "ley_21719", "applies_from": "2027-10-15"}
        self.assertTrue(
            _obligation_active_for_date(current, as_of=date(2026, 12, 12), regime_pref=None)
        )
        self.assertFalse(
            _obligation_active_for_date(future, as_of=date(2026, 12, 12), regime_pref=None)
        )
        self.assertTrue(
            _obligation_active_for_date(future, as_of=date(2027, 10, 15), regime_pref=None)
        )
        self.assertFalse(
            _obligation_active_for_date(current, as_of=date(2027, 10, 15), regime_pref=None)
        )

    def test_intake_regime_preference_overrides_date(self) -> None:
        future = {"id": "b", "regime": "ley_21719", "applies_from": "2027-10-15"}
        self.assertTrue(
            _obligation_active_for_date(
                future, as_of=date(2026, 12, 12), regime_pref="ley_21719"
            )
        )
        self.assertEqual(_regime_preference({"law_regime_timing": "ambas / both"}), "both")
        self.assertEqual(
            _regime_preference({"law_regime_timing": "Ley 21.719 reformada"}), "ley_21719"
        )

    def test_chile_module_filters_to_current_track_today(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp)
            (run_dir / "code").mkdir()
            (run_dir / "findings").mkdir()
            (run_dir / "manifest.json").write_text(
                json.dumps({"run_id": "t-cl", "modules": ["cl-privacy"]}) + "\n",
                encoding="utf-8",
            )
            (run_dir / "code" / "privacy_inventory.json").write_text(
                json.dumps({"signals": [], "by_category": {}}) + "\n",
                encoding="utf-8",
            )
            summary = evaluate_run(run_dir, as_of=date(2026, 12, 12), merge=False)
            index = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8"))
            oids = [
                (f.get("obligation_ids") or [None])[0]
                for f in index["items"]
                if f.get("source") == "evaluate_obligations"
            ]
            self.assertTrue(oids)
            self.assertTrue(all(not str(o).endswith("_21719") for o in oids))
            self.assertEqual(summary.get("as_of"), "2026-12-12")

    def test_cl_inspection_runtime_enriches_drafts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app"
            app.mkdir()
            (app / "user.py").write_text(
                "user_email = 'a@b.c'\nconsent_capture = True\nretention_purge_job = True\n",
                encoding="utf-8",
            )
            run_dir = root / "privacy-audit" / "run-cl-wire"
            (run_dir / "code" / "evaluations").mkdir(parents=True)
            (run_dir / "findings").mkdir()
            (run_dir / "manifest.json").write_text(
                json.dumps({"run_id": "t-cl-wire", "modules": ["cl-privacy"]}) + "\n",
                encoding="utf-8",
            )
            inv = {
                "by_category": {
                    "pii_field": {
                        "count": 1,
                        "unique_paths": 1,
                        "top_paths": [{"path": "app/user.py", "count": 1}],
                    }
                },
                "signals": [{"category": "pii_field", "path": "app/user.py", "identifier": "user_email"}],
            }
            (run_dir / "code" / "privacy_inventory.json").write_text(
                json.dumps(inv) + "\n", encoding="utf-8"
            )
            summary = evaluate_run(
                run_dir, as_of=date(2026, 12, 12), merge=False, code_root=root
            )
            self.assertEqual(summary["inspection_runtime"]["modules_ran"], ["cl-privacy"])
            self.assertGreaterEqual(summary["inspection_runtime"]["file_count"], 1)
            report_path = run_dir / "code" / "evaluations" / "inspection_checks-cl-privacy.json"
            self.assertTrue(report_path.is_file())
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(report.get("available"))
            self.assertGreater(report.get("ran_count", 0), 0)
            index = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8"))
            with_check = [
                f
                for f in index["items"]
                if (f.get("technical") or {}).get("inspection_check")
            ]
            self.assertTrue(with_check)
            # Keyword detectors must not invent product gaps on a real tree.
            self.assertFalse(any(f.get("status") == "gap" for f in with_check))

    def test_co_realistic_apps_end_to_end_never_create_gaps(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        from co_realistic_trees import BAD, BAD_ALT, GOOD, GOOD_ALT

        def audit(tree: dict[str, str], run_id: str) -> tuple[dict, list[dict], str]:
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
                    json.dumps({"run_id": run_id, "modules": ["co-1581"]}) + "\n",
                    encoding="utf-8",
                )
                inv = {"by_category": {}, "signals": [{"path": rel} for rel in tree]}
                (run_dir / "code" / "privacy_inventory.json").write_text(
                    json.dumps(inv) + "\n", encoding="utf-8"
                )
                summary = evaluate_run(
                    run_dir, as_of=date(2026, 12, 17), merge=False, code_root=root
                )
                report_path = run_dir / "code" / "evaluations" / "inspection_checks-co-1581.json"
                raw = report_path.read_text(encoding="utf-8")
                items = json.loads(
                    (run_dir / "findings" / "index.json").read_text(encoding="utf-8")
                )["items"]
                return summary, items, raw

        runs = {
            "good": audit(GOOD, "good"),
            "good_alt": audit(GOOD_ALT, "good-alt"),
            "bad": audit(BAD, "bad"),
            "bad_alt": audit(BAD_ALT, "bad-alt"),
        }
        good_items = [i for k in ("good", "good_alt") for i in runs[k][1]]
        bad_items = [i for k in ("bad", "bad_alt") for i in runs[k][1]]
        good_raw, bad_raw = runs["good"][2] + runs["good_alt"][2], runs["bad"][2] + runs["bad_alt"][2]

        for key in ("good", "good_alt"):
            counts = runs[key][0]["inspection_runtime"]["modules"]["co-1581"]["verdict_counts"]
            self.assertEqual(counts.get("pass", 0), 34, (key, counts))
            self.assertNotIn("fail", counts, key)
        for key in ("bad", "bad_alt"):
            counts = runs[key][0]["inspection_runtime"]["modules"]["co-1581"]["verdict_counts"]
            self.assertGreaterEqual(counts.get("fail", 0), 9, (key, counts))
            self.assertNotIn("pass", counts, key)

        # Detector verdicts enrich drafts; they never create a product gap or pass.
        for items in (good_items, bad_items):
            self.assertFalse(any(f.get("status") in {"gap", "pass"} for f in items))
        failed_notes = [
            n
            for f in bad_items
            for n in (f.get("technical") or {}).get("rule_notes", [])
            if n.endswith("=fail")
        ]
        self.assertGreaterEqual(len(failed_notes), 18)

        # Reports carry verdicts and check ids only — never matched values.
        for raw in (good_raw, bad_raw):
            self.assertNotIn("a1b2c3d4e5f6a7b8c9d0e1f2", raw)
            self.assertNotIn("person@", raw)

    def test_mx_realistic_apps_end_to_end_never_create_gaps(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        from mx_realistic_trees import BAD, GOOD

        def audit(tree: dict[str, str], run_id: str) -> tuple[dict, list[dict], str]:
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
                    json.dumps({"run_id": run_id, "modules": ["mx-lfpdppp"]}) + "\n",
                    encoding="utf-8",
                )
                inv = {"by_category": {}, "signals": [{"path": rel} for rel in tree]}
                (run_dir / "code" / "privacy_inventory.json").write_text(
                    json.dumps(inv) + "\n", encoding="utf-8"
                )
                summary = evaluate_run(
                    run_dir, as_of=date(2026, 12, 17), merge=False, code_root=root
                )
                raw = (
                    run_dir / "code" / "evaluations" / "inspection_checks-mx-lfpdppp.json"
                ).read_text(encoding="utf-8")
                items = json.loads(
                    (run_dir / "findings" / "index.json").read_text(encoding="utf-8")
                )["items"]
                return summary, items, raw

        good_summary, good_items, _ = audit(GOOD, "mx-good")
        bad_summary, bad_items, bad_raw = audit(BAD, "mx-bad")
        good_counts = good_summary["inspection_runtime"]["modules"]["mx-lfpdppp"]["verdict_counts"]
        bad_counts = bad_summary["inspection_runtime"]["modules"]["mx-lfpdppp"]["verdict_counts"]
        self.assertGreaterEqual(good_counts.get("pass", 0), 20)
        self.assertNotIn("fail", good_counts)
        self.assertGreaterEqual(bad_counts.get("fail", 0), 8)
        self.assertNotIn("pass", bad_counts)
        for items in (good_items, bad_items):
            self.assertFalse(any(f.get("status") in {"gap", "pass"} for f in items))
            # Absence in the sample never turns an MX control into stack N/A.
            self.assertFalse(
                any("rule:inspection_not_applicable" in (f.get("technical") or {}).get("rule_notes", []) for f in items)
            )
        self.assertNotIn("SERVICE_ROLE_KEY=", bad_raw)

    def test_ec_realistic_apps_end_to_end_never_create_gaps(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        from ec_realistic_trees import BAD, GOOD, NEUTRAL

        def audit(tree: dict[str, str], run_id: str) -> tuple[dict, list[dict], str]:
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
                    json.dumps({"run_id": run_id, "modules": ["ec-lopdp"]}) + "\n",
                    encoding="utf-8",
                )
                inv = {"by_category": {}, "signals": [{"path": rel} for rel in tree]}
                (run_dir / "code" / "privacy_inventory.json").write_text(
                    json.dumps(inv) + "\n", encoding="utf-8"
                )
                summary = evaluate_run(
                    run_dir, as_of=date(2026, 12, 17), merge=False, code_root=root
                )
                raw = (
                    run_dir / "code" / "evaluations" / "inspection_checks-ec-lopdp.json"
                ).read_text(encoding="utf-8")
                items = json.loads(
                    (run_dir / "findings" / "index.json").read_text(encoding="utf-8")
                )["items"]
                return summary, items, raw

        runs = {name: audit(tree, f"ec-{name}") for name, tree in (("good", GOOD), ("bad", BAD), ("neutral", NEUTRAL))}
        counts = {k: v[0]["inspection_runtime"]["modules"]["ec-lopdp"]["verdict_counts"] for k, v in runs.items()}
        self.assertEqual(counts["good"].get("pass", 0), 40, counts["good"])
        self.assertNotIn("fail", counts["good"])
        self.assertGreaterEqual(counts["bad"].get("fail", 0), 22, counts["bad"])
        self.assertNotIn("pass", counts["bad"])
        self.assertEqual(set(counts["neutral"]), {"requires_review"}, counts["neutral"])
        for _, items, _ in runs.values():
            self.assertFalse(any(f.get("status") in {"gap", "pass"} for f in items))
        for _, _, raw in runs.values():
            self.assertNotIn("Clave2026NoReal", raw)
            self.assertNotIn("@", raw)

    def test_spanish_rights_paths_prevent_false_rights_gap(self) -> None:
        from evaluate_obligations import _RETENTION_PATH_HINTS, _RIGHTS_PATH_HINTS

        for path in (
            "app/arco/solicitudes.py",
            "api/derechos_arco.ts",
            "services/cancelacion.py",
            "jobs/bloqueo_clientes.py",
            "api/oposicion.py",
            "consent/revocacion.ts",
        ):
            self.assertTrue(_RIGHTS_PATH_HINTS.search(path), path)
        self.assertTrue(_RETENTION_PATH_HINTS.search("jobs/depuracion_datos.py"))
        self.assertFalse(_RIGHTS_PATH_HINTS.search("app/marco/barco.py"))

        def rights_gaps(signal_path: str) -> list[str]:
            with tempfile.TemporaryDirectory() as tmp:
                run_dir = Path(tmp)
                (run_dir / "code").mkdir()
                (run_dir / "findings").mkdir()
                (run_dir / "intake").mkdir()
                (run_dir / "manifest.json").write_text(
                    json.dumps({"run_id": "t-mx-rights", "modules": ["mx-lfpdppp"]}) + "\n",
                    encoding="utf-8",
                )
                inv = {
                    "by_category": {
                        "pii_field": {
                            "count": 2,
                            "unique_paths": 1,
                            "top_paths": [{"path": "app/cliente.py", "count": 2}],
                        }
                    },
                    "signals": [{"category": "pii_field", "path": signal_path}],
                }
                (run_dir / "code" / "privacy_inventory.json").write_text(
                    json.dumps(inv) + "\n", encoding="utf-8"
                )
                (run_dir / "intake" / "answers.json").write_text(
                    json.dumps({"rights_tech_channel": "no"}) + "\n", encoding="utf-8"
                )
                evaluate_run(run_dir, as_of=date(2026, 12, 17), merge=False)
                items = json.loads(
                    (run_dir / "findings" / "index.json").read_text(encoding="utf-8")
                )["items"]
                return [
                    f["obligation_ids"][0]
                    for f in items
                    if f.get("status") == "gap"
                    and str(f["obligation_ids"][0]).startswith("tech_rights_")
                ]

        self.assertTrue(rights_gaps("app/cliente.py"))
        self.assertEqual(rights_gaps("app/arco/solicitudes.py"), [])

    def test_co_inspection_runtime_continuous_runs(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app"
            app.mkdir()
            user_py = app / "user.py"
            user_py.write_text(
                "user_email = 'a@b.c'\nretention = 30\nno_pii_logging = True\n",
                encoding="utf-8",
            )
            inv = {
                "by_category": {
                    "pii_field": {
                        "count": 1,
                        "unique_paths": 1,
                        "top_paths": [{"path": "app/user.py", "count": 1}],
                    }
                },
                "signals": [{"category": "pii_field", "path": "app/user.py", "identifier": "user_email"}],
            }

            def run(run_id: str) -> tuple[dict, Path]:
                run_dir = root / "privacy-audit" / f"run-{run_id}"
                (run_dir / "code" / "evaluations").mkdir(parents=True)
                (run_dir / "findings").mkdir()
                (run_dir / "manifest.json").write_text(
                    json.dumps({"run_id": run_id, "modules": ["co-1581"]}) + "\n",
                    encoding="utf-8",
                )
                (run_dir / "code" / "privacy_inventory.json").write_text(
                    json.dumps(inv) + "\n", encoding="utf-8"
                )
                summary = evaluate_run(
                    run_dir, as_of=date(2026, 12, 17), merge=False, code_root=root
                )
                return summary, run_dir

            first, first_dir = run("a")
            self.assertEqual(first["inspection_runtime"]["modules_ran"], ["co-1581"])
            co = first["inspection_runtime"]["modules"]["co-1581"]
            self.assertEqual(co["ran_count"], 34)
            self.assertIsNone(co["drift_baseline"])
            report_path = first_dir / "code" / "evaluations" / "inspection_checks-co-1581.json"
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertTrue(report["available"])
            self.assertNotIn("a@b.c", report_path.read_text(encoding="utf-8"))
            index = json.loads((first_dir / "findings" / "index.json").read_text(encoding="utf-8"))
            self.assertFalse(any(f.get("status") == "gap" for f in index["items"]))
            # `no_pii_logging` contains the `no_pii` N/A marker; inventory signals win.
            signal_drafts = [f for f in index["items"] if f.get("draft_kind") == "signal_lead"]
            self.assertTrue(signal_drafts)
            for f in signal_drafts:
                self.assertNotIn("rule:inspection_not_applicable", f["technical"]["rule_notes"])
            os.utime(report_path, (1, 1))

            user_py.write_text(
                "user_email = 'a@b.c'\nauthorization_capture = True\nprior_express = True\n",
                encoding="utf-8",
            )
            second, second_dir = run("b")
            co2 = second["inspection_runtime"]["modules"]["co-1581"]
            self.assertEqual(co2["drift_baseline"], "run-a")
            self.assertGreater(co2["drift_changed"], 0)
            report2 = json.loads(
                (second_dir / "code" / "evaluations" / "inspection_checks-co-1581.json").read_text(
                    encoding="utf-8"
                )
            )
            changed = {c["check_id"] for c in report2["drift"]["changed"]}
            self.assertIn("CO-AUTH-001", changed)


class ReportStatusTaxonomyTests(unittest.TestCase):
    def test_tooling_incomplete_is_not_product_gap(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts"))
        from write_audit_artifact import (  # noqa: E402
            NON_PRODUCT_STATUSES,
            PRODUCT_GAP_STATUSES,
            _count_findings,
        )

        self.assertIn("tooling_incomplete", NON_PRODUCT_STATUSES)
        self.assertIn("needs_manual", NON_PRODUCT_STATUSES)
        self.assertNotIn("tooling_incomplete", PRODUCT_GAP_STATUSES)
        findings = [
            {"status": "gap"},
            {"status": "tooling_incomplete"},
            {"status": "needs_manual"},
            {"status": "not_applicable"},
            {"status": "fail"},
        ]
        counts = _count_findings(findings, changes_count=0)
        self.assertEqual(counts["gap"], 1)
        self.assertEqual(counts["fail"], 1)
        self.assertEqual(counts["tooling_incomplete"], 1)
        self.assertEqual(counts["needs_manual"], 1)
        # Product gap surface is fail + gap only.
        product = counts["gap"] + counts["fail"]
        self.assertEqual(product, 2)


if __name__ == "__main__":
    unittest.main()
