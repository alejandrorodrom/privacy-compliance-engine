#!/usr/bin/env python3
"""Unit tests for scripts/detect_release_tag.py helpers."""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "detect_release_tag.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("detect_release_tag", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class DetectReleaseTagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_module()

    def test_changelog_heading_and_notes(self) -> None:
        text = (
            "# Changelog\n\n"
            "## [1.0.0] — 2026-12-12\n\n"
            "### Added\n\n"
            "- First public release.\n\n"
            "## [0.1.0] — 2026\n\n"
            "### Added\n\n"
            "- Scaffold.\n"
        )
        self.assertTrue(self.mod.changelog_has_version(text, "1.0.0"))
        notes = self.mod.extract_changelog_section(text, "1.0.0")
        self.assertTrue(notes.startswith("## [1.0.0]"))
        self.assertIn("First public release", notes)
        self.assertNotIn("## [0.1.0]", notes)
        self.assertNotIn("# Changelog", notes)
        self.assertNotIn("Scaffold", notes)

    def test_workspace_versions_are_in_sync(self) -> None:
        version = self.mod.version_at(None)
        self.assertIsNotNone(version)
        errors = self.mod.check_sync(version)  # type: ignore[arg-type]
        self.assertEqual(errors, [])

    def test_script_runs_against_repo(self) -> None:
        import subprocess
        import sys

        with tempfile.TemporaryDirectory() as tmp:
            notes = Path(tmp) / "notes.md"
            # Without requiring path change: may skip if version unchanged vs HEAD^.
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--notes-file", str(notes)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("should_tag=", proc.stdout)


if __name__ == "__main__":
    unittest.main()
