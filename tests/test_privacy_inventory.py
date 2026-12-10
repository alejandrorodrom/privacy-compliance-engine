#!/usr/bin/env python3
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "global-privacy-compliance-auditor" / "scripts"))

from privacy_inventory import scan_repository  # noqa: E402


class PrivacyInventoryTests(unittest.TestCase):
    def test_fixture_finds_signals_without_secret_values(self):
        fixture = ROOT / "tests" / "fixtures" / "sample_repo"
        result = scan_repository(fixture)
        self.assertGreater(result["signal_count"], 0)
        blob = json.dumps(result)
        self.assertNotIn("REDACTED_PLACEHOLDER_NOT_A_REAL_SECRET", blob)
        categories = {s["category"] for s in result["signals"]}
        self.assertTrue({"pii_field", "auth", "tracking", "storage"} & categories)
        for signal in result["signals"]:
            self.assertIn("path", signal)
            self.assertIn("line", signal)
            self.assertIn("category", signal)
            self.assertIn("identifier", signal)

    def test_skips_env_and_node_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "node_modules").mkdir()
            (root / "node_modules" / "x.js").write_text("email = 1\n", encoding="utf-8")
            (root / ".env").write_text("SECRET=supersecretvalue\n", encoding="utf-8")
            (root / "ok.py").write_text("user_email = None\n", encoding="utf-8")
            result = scan_repository(root)
            paths = {s["path"] for s in result["signals"]}
            self.assertIn("ok.py", paths)
            self.assertTrue(all(not p.startswith("node_modules") for p in paths))
            self.assertNotIn("supersecretvalue", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
