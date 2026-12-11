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
                md = (run_dir / "report" / "compliance-report.es.md").read_text(encoding="utf-8")
                self.assertIn("Recordatorios fuera de alcance", md)
                self.assertIn(needle, md)

    def test_framework_point_by_point_report(self) -> None:
        for framework_id, check_id, min_checks in (
            ("iso27701", "iso27701-tc-01-pii-inventory", 40),
            ("iso27001", "iso27001-tc-01-asset-inventory", 40),
            ("asvs", "asvs-tc-01-parameterized-queries", 45),
            ("nist-pf", "nist-pf-tc-01-pii-system-inventory", 45),
            ("soc2-tsc", "soc2-tc-01-identity-lifecycle", 45),
            ("nist-csf", "nist-csf-tc-01-policy-as-code-gates", 45),
            ("cis-controls", "cis-tc-01-enterprise-asset-inventory", 45),
            ("csa-ccm", "csa-ccm-tc-01-secure-sdlc-gates", 45),
            ("csa-caiq", "csa-caiq-tc-01-caiq-scope-definition", 45),
            ("iso42001", "iso42001-tc-01-aims-scope-as-code", 45),
            ("iso29134", "iso29134-tc-01-pia-trigger-criteria-as-code", 45),
            ("oecd-privacy", "oecd-tc-01-collection-minimization-schemas", 45),
            ("iapp-info", "iapp-tc-01-privacy-tech-owners", 45),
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
                md = (run_dir / "report" / "compliance-report.es.md").read_text(encoding="utf-8")
                self.assertIn("Informes punto a punto", md)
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
