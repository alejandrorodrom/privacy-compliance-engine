#!/usr/bin/env python3
"""Tests for suggest_platforms heuristic + access_options schema."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from suggest_platforms import suggest  # noqa: E402


class SuggestPlatformsTests(unittest.TestCase):
    def test_detects_wrangler_and_vercel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "wrangler.toml").write_text('name = "x"\n', encoding="utf-8")
            (root / "vercel.json").write_text("{}\n", encoding="utf-8")
            (root / "package.json").write_text(
                '{"dependencies": {"wrangler": "3.0.0", "vercel": "32.0.0"}}\n',
                encoding="utf-8",
            )
            payload = suggest(root)
            ids = {c["mapped_id"] for c in payload["candidates"]}
            self.assertIn("cloudflare", ids)
            self.assertIn("vercel", ids)
            cf = next(c for c in payload["candidates"] if c["mapped_id"] == "cloudflare")
            self.assertTrue(cf.get("access_options"))
            self.assertTrue(any(o.get("kind") == "mcp" for o in cf["access_options"]))

    def test_all_platforms_have_access_options(self) -> None:
        platforms = list((ROOT / "registry" / "platforms").glob("*.json"))
        self.assertGreaterEqual(len(platforms), 12)
        for path in platforms:
            data = json.loads(path.read_text(encoding="utf-8"))
            access = data.get("access_profile") or {}
            opts = access.get("access_options") or []
            self.assertGreaterEqual(len(opts), 1, path.name)
            self.assertIn("probe", access)
            for opt in opts:
                self.assertIn(opt.get("kind"), {"mcp", "plugin", "cli"}, path.name)
                self.assertTrue(opt.get("setup_url") or opt.get("mcp_endpoint"), path.name)

    def test_cli_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "firebase.json").write_text("{}\n", encoding="utf-8")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "suggest_platforms.py"),
                    "--root",
                    str(root),
                ],
                capture_output=True,
                text=True,
                check=False,
                cwd=str(ROOT),
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertIn("firebase", {c["mapped_id"] for c in payload["candidates"]})


if __name__ == "__main__":
    unittest.main()
