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
    def test_default_scope_is_user(self) -> None:
        help_proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "install_skill.py"), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_proc.returncode, 0, help_proc.stderr)
        self.assertIn("user (default)", help_proc.stdout)

    def test_install_vscode_copilot_and_windsurf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            for agent, rel, ignore_needle in [
                (
                    "vscode-copilot",
                    ".github/skills/global-privacy-compliance-auditor",
                    ".github/skills/",
                ),
                (
                    "windsurf",
                    ".devin/skills/global-privacy-compliance-auditor",
                    ".devin/",
                ),
                (
                    "cursor",
                    ".agents/skills/global-privacy-compliance-auditor",
                    ".agents/",
                ),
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
                self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                self.assertIn("WARNING", proc.stdout)
                skill_md = project / rel / "SKILL.md"
                self.assertTrue(skill_md.is_file(), f"missing {skill_md}")
                gitignore = (project / ".gitignore").read_text(encoding="utf-8")
                self.assertIn(ignore_needle, gitignore)
            # Cursor docs list both .agents/skills and .cursor/skills.
            self.assertTrue(
                (project / ".cursor/skills/global-privacy-compliance-auditor/SKILL.md").is_file()
            )
            # Devin Local / Windsurf docs list .devin, .agents, and legacy .windsurf.
            self.assertTrue(
                (project / ".agents/skills/global-privacy-compliance-auditor/SKILL.md").is_file()
            )
            self.assertTrue(
                (project / ".windsurf/skills/global-privacy-compliance-auditor/SKILL.md").is_file()
            )

    def test_user_scope_does_not_touch_project_root(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            fake_home = project / "fake-home"
            env = os.environ.copy()
            env["HOME"] = str(fake_home)
            cases = [
                ("cursor", fake_home / ".agents" / "skills"),
                ("vscode-copilot", fake_home / ".copilot" / "skills"),
                ("claude-code", fake_home / ".claude" / "skills"),
                ("codex", fake_home / ".agents" / "skills"),
                ("windsurf", fake_home / ".config" / "devin" / "skills"),
            ]
            for agent, user_skills in cases:
                with self.subTest(agent=agent):
                    proc = subprocess.run(
                        [
                            sys.executable,
                            str(ROOT / "scripts" / "install_skill.py"),
                            "--agent",
                            agent,
                            "--force",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                        cwd=str(project),
                        env=env,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
                    self.assertTrue(
                        (user_skills / "global-privacy-compliance-auditor" / "SKILL.md").is_file()
                    )
                    self.assertFalse((project / ".agents").exists())
                    self.assertFalse((project / ".github" / "skills").exists())
                    self.assertFalse((project / ".devin").exists())
                    self.assertIn("Do not re-run install against the audit target", proc.stdout)
                    # Extra paths each vendor also documents for the same scope.
                    also_documented = {
                        "cursor": fake_home / ".cursor" / "skills",
                        "codex": fake_home / ".codex" / "skills",
                        "vscode-copilot": fake_home / ".agents" / "skills",
                        "windsurf": fake_home / ".agents" / "skills",
                    }
                    if agent in also_documented:
                        self.assertTrue(
                            (
                                also_documented[agent]
                                / "global-privacy-compliance-auditor"
                                / "SKILL.md"
                            ).is_file(),
                            f"missing documented user path for {agent}",
                        )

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

    def test_tech_scope_modules_finalize_includes_out_of_scope_reminders(self) -> None:
        for module_id, needle in (
            ("pe-lpdp", "RNPDP"),
            ("ar-pdpa", "AAIP"),
            ("co-1581", "RNBD"),
            ("mx-lfpdppp", "ARCO"),
            ("ec-lopdp", "SPDP"),
            ("br-lgpd", "ANPD"),
            ("cl-privacy", "APDP"),
            ("eu-gdpr", "EDPB"),
            ("us-ccpa-cpra", "CPPA"),
            ("uk-gdpr", "ICO"),
            ("uy-privacy", "URCDP"),
            ("ca-pipeda", "OPC"),
        ):
            with self.subTest(module=module_id):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "scripts" / "write_audit_artifact.py"),
                        "init",
                        "--mode",
                        "jurisdiction",
                        "--modules",
                        module_id,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    cwd=str(ROOT),
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                run_dir = Path(proc.stdout.strip())
                write_json = __import__("json").dumps
                (run_dir / "findings" / "index.json").write_text(
                    write_json({"items": []}) + "\n", encoding="utf-8"
                )
                fin = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "scripts" / "write_audit_artifact.py"),
                        "finalize",
                        "--run-dir",
                        str(run_dir),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    cwd=str(ROOT),
                )
                self.assertEqual(fin.returncode, 0, fin.stderr)
                report = __import__("json").loads(
                    (run_dir / "report" / "compliance-report.json").read_text(encoding="utf-8")
                )
                self.assertGreaterEqual(len(report.get("out_of_scope_reminders") or []), 5)
                md_en = (run_dir / "report" / "compliance-report.md").read_text(encoding="utf-8")
                md_es = (run_dir / "report" / "compliance-report.es.md").read_text(encoding="utf-8")
                self.assertIn("Out-of-scope reminders", md_en)
                self.assertIn("Recordatorios fuera de alcance", md_es)
                self.assertIn(needle, md_en)
                self.assertIn(needle, md_es)

    def test_framework_point_by_point_report(self) -> None:
        for framework_id, check_id, min_checks in (
            ("iso27701", "iso27701-tc-a-7-2-1", 45),
            ("iso27001", "iso27001-tc-a-5-1", 90),
            ("asvs", "asvs-tc-v1-1-1", 300),
            ("nist-pf", "nist-pf-tc-cm-aw-p1", 90),
            ("soc2-tsc", "soc2-tc-a1-1", 55),
            ("nist-csf", "nist-csf-tc-de-ae-02", 100),
            ("cis-controls", "cis-tc-1-1", 140),
            ("csa-ccm", "csa-ccm-tc-ana-01", 200),
            ("csa-caiq", "csa-caiq-tc-ana-01-1", 280),
            ("iso42001", "iso42001-tc-a-2-2", 35),
            ("iso29134", "iso29134-tc-5-1", 30),
            ("oecd-privacy", "oecd-tc-01-collection-limitation", 10),
            ("iapp-info", "iapp-tc-i-a-1", 45),
        ):
            with self.subTest(framework=framework_id):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "scripts" / "write_audit_artifact.py"),
                        "init",
                        "--mode",
                        "global_standards",
                        "--frameworks",
                        framework_id,
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    cwd=str(ROOT),
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                run_dir = Path(proc.stdout.strip())
                finding = {
                    "id": f"finding-{framework_id}-demo",
                    "status": "pass",
                    "title": f"{framework_id} demo signal",
                    "tech_check_ids": [check_id],
                    "control_ids": [],
                    "obligation_ids": [],
                }
                (run_dir / "findings" / "index.json").write_text(
                    __import__("json").dumps({"items": [finding]}) + "\n", encoding="utf-8"
                )
                fin = subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "scripts" / "write_audit_artifact.py"),
                        "finalize",
                        "--run-dir",
                        str(run_dir),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    cwd=str(ROOT),
                )
                self.assertEqual(fin.returncode, 0, fin.stderr)
                fw_json = run_dir / "report" / f"framework-{framework_id}.json"
                fw_md = run_dir / "report" / f"framework-{framework_id}.md"
                self.assertTrue(fw_json.is_file())
                self.assertTrue(fw_md.is_file())
                payload = __import__("json").loads(fw_json.read_text(encoding="utf-8"))
                self.assertGreaterEqual(payload.get("total_checks", 0), min_checks)
                self.assertEqual(payload["counts"].get("pass"), 1)
                self.assertIn("not_evaluated", payload["counts"])
                main = __import__("json").loads(
                    (run_dir / "report" / "compliance-report.json").read_text(encoding="utf-8")
                )
                self.assertTrue(main.get("framework_point_by_point"))
                md_en = (run_dir / "report" / "compliance-report.md").read_text(encoding="utf-8")
                md_es = (run_dir / "report" / "compliance-report.es.md").read_text(encoding="utf-8")
                self.assertIn("Point-by-point framework reports", md_en)
                self.assertIn("Informes punto a punto", md_es)
                fw_md = fw_md.read_text(encoding="utf-8")
                self.assertIn("Point-by-point report", fw_md)
                self.assertNotIn("Informe punto a punto", fw_md)
                self.assertTrue(
                    any(
                        "certific" in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower()
                        for r in main.get("out_of_scope_reminders") or []
                    )
                )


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
