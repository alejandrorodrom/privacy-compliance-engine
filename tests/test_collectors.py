#!/usr/bin/env python3
"""Collector smoke tests (no live cloud required)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from collectors.runner import collect_platform  # noqa: E402


class CollectorTests(unittest.TestCase):
    def test_aws_writes_access_and_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "aws"
            summary = collect_platform("aws", out)
            access = json.loads((out / "access.json").read_text(encoding="utf-8"))
            self.assertEqual(access["platform_id"], "aws")
            self.assertEqual(access["secret_material"], "never_captured")
            self.assertIn("checks", summary)
            check_files = list((out / "checks").glob("*.json"))
            self.assertGreaterEqual(len(check_files), 1)

    def test_all_platform_profiles_load(self) -> None:
        platforms = list((ROOT / "registry" / "platforms").glob("*.json"))
        self.assertGreaterEqual(len(platforms), 10)
        with tempfile.TemporaryDirectory() as tmp:
            for path in platforms:
                pid = path.stem
                collect_platform(pid, Path(tmp) / pid)


if __name__ == "__main__":
    unittest.main()
