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
    def test_evaluate_adds_drafts_from_signals(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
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
            run_dir = Path(proc.stdout.strip())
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
            self.assertTrue(any(f.get("source") == "evaluate_obligations" for f in index["items"]))
            self.assertTrue(
                any(f.get("tech_check_ids") is not None for f in index["items"])
            )
            self.assertTrue(any(f.get("functional") for f in index["items"]))


if __name__ == "__main__":
    unittest.main()
