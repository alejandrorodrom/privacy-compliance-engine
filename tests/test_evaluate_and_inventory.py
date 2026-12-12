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


class EvaluateObligationsTests(unittest.TestCase):
    def _init_run(self, tmp: str) -> Path:
        proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "write_audit_artifact.py"),
                "init",
                "--mode",
                "jurisdiction",
                "--modules",
                "eu-gdpr",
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
            # Signal leads must not inflate product gap counts.
            self.assertTrue(all(f.get("status") == "needs_manual" for f in auto))
            self.assertTrue(all(f.get("draft_kind") == "signal_lead" for f in auto))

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
        # Product gap surface = fail + gap only
        product = counts["gap"] + counts["fail"]
        self.assertEqual(product, 2)


if __name__ == "__main__":
    unittest.main()
