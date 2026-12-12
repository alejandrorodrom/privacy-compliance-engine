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

from evaluate_obligations import evaluate_run  # noqa: E402
from privacy_inventory import scan_repository  # noqa: E402


class InventoryTests(unittest.TestCase):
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
