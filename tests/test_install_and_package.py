#!/usr/bin/env python3
"""Tests for install paths and packaging."""

from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


class InstallAndPackageTests(unittest.TestCase):
    def test_install_vscode_copilot_and_windsurf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            for agent, rel in [
                ("vscode-copilot", ".github/skills/global-privacy-compliance-auditor"),
                ("windsurf", ".windsurf/skills/global-privacy-compliance-auditor"),
                ("cursor", ".agents/skills/global-privacy-compliance-auditor"),
            ]:
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "scripts" / "install_skill.py"),
                        "--agent",
                        agent,
                        "--scope",
                        "project",
                        "--project-root",
                        str(project),
                        "--force",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                skill_md = project / rel / "SKILL.md"
                self.assertTrue(skill_md.is_file(), f"missing {skill_md}")
            compat = project / ".agents/skills/global-privacy-compliance-auditor/SKILL.md"
            self.assertTrue(compat.is_file(), "windsurf should mirror into .agents/skills")

    def test_package_release_creates_three_zips(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "package_release.py")],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(ROOT),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        dist = ROOT / "dist"
        zips = list(dist.glob("*.zip"))
        self.assertGreaterEqual(len(zips), 3)
        skill_zip = next(p for p in zips if "skill-" in p.name)
        with zipfile.ZipFile(skill_zip) as zf:
            names = zf.namelist()
            self.assertTrue(any(n.endswith("SKILL.md") for n in names))


class AuditArtifactTests(unittest.TestCase):
    def test_demo_closes_with_report_and_checksums(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "write_audit_artifact.py"), "demo"],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(ROOT),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        run_dir = Path(proc.stdout.strip())
        self.assertTrue((run_dir / "report" / "compliance-report.md").is_file())
        self.assertTrue((run_dir / "report" / "compliance-report.json").is_file())
        self.assertTrue((run_dir / "integrity" / "checksums.sha256").is_file())


class ValidateCatalogTests(unittest.TestCase):
    def test_validate_catalog_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "validate_normative_catalog.py")],
            capture_output=True,
            text=True,
            check=False,
            cwd=str(ROOT),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn('"failed": 0', proc.stdout)


if __name__ == "__main__":
    unittest.main()
