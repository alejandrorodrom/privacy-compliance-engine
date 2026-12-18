#!/usr/bin/env python3
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from inspection_runtime import (  # noqa: E402
    MODULE_DETECTOR_LIBS,
    compare_with_previous_run,
    load_files_for_inspection,
    resolve_code_root,
    run_module_inspection_checks,
)


def _module(mid: str) -> dict:
    import json

    return json.loads(
        (ROOT / "registry" / "jurisdictions" / f"{mid}.json").read_text(encoding="utf-8")
    )


class InspectionRuntimeTests(unittest.TestCase):
    def test_resolve_code_root_from_privacy_audit_layout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            run_dir = root / "privacy-audit" / "run-abc"
            run_dir.mkdir(parents=True)
            self.assertEqual(resolve_code_root(run_dir), root.resolve())

    def test_skips_secret_named_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("user_email='x'\n", encoding="utf-8")
            (root / ".env").write_text("SECRET=do-not-read\n", encoding="utf-8")
            inventory = {
                "by_category": {
                    "pii_field": {
                        "top_paths": [
                            {"path": "app.py", "count": 1},
                            {"path": ".env", "count": 1},
                        ]
                    }
                },
                "signals": [],
            }
            files, meta = load_files_for_inspection(root, inventory)
            self.assertIn("app.py", files)
            self.assertNotIn(".env", files)
            self.assertGreaterEqual(meta["skipped_secret_paths"], 1)

    def test_skips_test_and_fixture_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (
                "app/user.py",
                "tests/test_user.py",
                "src/user.spec.ts",
                "scripts/co_inspection_fixture_lib.py",
                "fixtures/seed.sql",
            ):
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("user_email = 'x'\nno_pii = True\n", encoding="utf-8")
            inventory = {
                "by_category": {},
                "signals": [
                    {"path": rel}
                    for rel in (
                        "app/user.py",
                        "tests/test_user.py",
                        "src/user.spec.ts",
                        "scripts/co_inspection_fixture_lib.py",
                        "fixtures/seed.sql",
                    )
                ],
            }
            files, meta = load_files_for_inspection(root, inventory)
            self.assertEqual(sorted(files), ["app/user.py"])
            self.assertEqual(meta["skipped_test_or_fixture"], 4)

    def test_cl_detectors_run_on_sample_tree(self) -> None:
        import json

        module = json.loads(
            (ROOT / "registry" / "jurisdictions" / "cl-privacy.json").read_text(encoding="utf-8")
        )
        files = {
            "app.py": (
                "pii_inventory_map = True\n"
                "consent_capture = True\n"
                "retention_purge = True\n"
            )
        }
        report = run_module_inspection_checks(
            module_id="cl-privacy", module=module, files=files
        )
        self.assertTrue(report["available"])
        self.assertEqual(report["ran_count"], 78)
        self.assertIn("tech_pii_inventory", report["by_control_id"])

    def test_every_executable_module_is_wired(self) -> None:
        for path in sorted((ROOT / "registry" / "jurisdictions").glob("*.json")):
            mod = _module(path.stem)
            checks = mod.get("inspection_checks") or []
            executable = [c for c in checks if c.get("validation_status") == "executable"]
            if not executable:
                continue
            with self.subTest(module=mod["id"]):
                self.assertIn(mod["id"], MODULE_DETECTOR_LIBS)
                lib = MODULE_DETECTOR_LIBS[mod["id"]]
                self.assertTrue(lib.endswith("_inspection_fixture_lib"))
                self.assertTrue((ROOT / "scripts" / f"{lib}.py").is_file())
                report = run_module_inspection_checks(
                    module_id=mod["id"], module=mod, files={"app.py": "x = 1\n"}
                )
                self.assertEqual(report["ran_count"], len(executable))
                self.assertEqual(sum(report["verdict_counts"].values()), len(executable))

    def test_co_detectors_run_on_sample_tree(self) -> None:
        files = {
            "app/signup.py": (
                "user_email = form.email\nauthorization_capture = True\n"
                "prior_express = True\nlogin_required = True\nauthorize_resource = True\n"
            )
        }
        report = run_module_inspection_checks(
            module_id="co-1581", module=_module("co-1581"), files=files
        )
        self.assertTrue(report["available"])
        self.assertEqual(report["ran_count"], 34)
        self.assertEqual(
            report["by_control_id"]["tech_authorization_capture"]["verdict"], "pass"
        )
        self.assertTrue(report["by_check_id"]["CO-XBORDER-001"]["signal_only"])

    def test_co_legal_hold_is_review_not_na(self) -> None:
        report = run_module_inspection_checks(
            module_id="co-1581",
            module=_module("co-1581"),
            files={"erase.py": "user_email = row\nlegal_hold = True\nart10_exception = True\n"},
        )
        by_check = report["by_check_id"]
        for cid in ("CO-DELETE-001", "CO-RETENTION-001", "CO-AUTH-001", "CO-AUTHPROOF-001"):
            self.assertNotEqual(by_check[cid]["verdict"], "not_applicable", cid)

    def test_mx_detectors_run_on_sample_project(self) -> None:
        """Realistic Mexican SaaS tree: real patterns, no synthetic markers."""
        files = {
            "prisma/schema.prisma": (
                "model Cliente {\n  id Int @id\n  email String\n  curp String\n"
                "  blocked_at DateTime?\n  deleted_at DateTime?\n}\n"
            ),
            "api/arco.py": (
                "TIPOS = ['acceso', 'rectificacion', 'cancelacion', 'oposicion']\n"
                "@router.post('/arco/solicitud')\n"
                "def crear(sol, user=Depends(get_current_user)):\n"
                "    verificar_identidad(sol.identificacion_oficial)\n"
                "def oposicion(c): c.stop_processing = True\n"
                "@router.put('/api/perfil')\ndef editar_perfil(): ...\n"
            ),
            "credit/engine.py": (
                "risk_score = model.predict(X)\n"
                "if risk_score < 0.3: queue_human_review(solicitud)\n"
            ),
            "templates/registro.html": (
                "<p>Aviso de privacidad simplificado</p>\n"
                "<a href='/aviso-de-privacidad'>Aviso integral</a>\n"
            ),
            "infra/main.tf": (
                "provider \"aws\" {\n  region = \"us-east-1\"\n}\n"
                "block_public_acls = true\nblock_public_policy = true\n"
            ),
        }
        report = run_module_inspection_checks(
            module_id="mx-lfpdppp", module=_module("mx-lfpdppp"), files=files
        )
        self.assertTrue(report["available"])
        self.assertEqual(report["ran_count"], 35)
        by_control = report["by_control_id"]
        for control in (
            "tech_rights_arco_channel",
            "tech_rights_opposition",
            "tech_rights_rectify",
            "tech_rights_cancel_block",
            "tech_automated_decisions",
            "tech_privacy_notice",
            "tech_db_storage_hardening",
        ):
            self.assertEqual(by_control[control]["verdict"], "pass", control)
        xborder = report["by_check_id"]["MX-XBORDER-001"]
        self.assertTrue(xborder["signal_only"])
        self.assertNotEqual(xborder["verdict"], "fail")
        self.assertNotIn("fail", {r["verdict"] for r in report["rows"]})

    def test_mx_arco_without_opposition_is_flagged(self) -> None:
        report = run_module_inspection_checks(
            module_id="mx-lfpdppp",
            module=_module("mx-lfpdppp"),
            files={"api/arco.py": "# solicitud_arco\nTIPOS = ['acceso', 'rectificacion', 'cancelacion']\n"},
        )
        self.assertEqual(report["by_check_id"]["MX-OPPOSE-001"]["verdict"], "fail")

    def test_shared_control_uses_most_conservative_verdict(self) -> None:
        mod = _module("ar-pdpa")
        counts: dict[str, int] = {}
        for c in mod["inspection_checks"]:
            counts[c["control_id"]] = counts.get(c["control_id"], 0) + 1
        shared = next(cid for cid, n in counts.items() if n > 1)
        report = run_module_inspection_checks(
            module_id="ar-pdpa", module=mod, files={"app.py": "x = 1\n"}
        )
        row = report["by_control_id"][shared]
        self.assertEqual(len(row["siblings"]), counts[shared])
        rank = {"fail": 0, "requires_review": 1, "pass": 2, "not_applicable": 3}
        self.assertEqual(
            rank[row["verdict"]], min(rank[s["verdict"]] for s in row["siblings"])
        )

    def test_non_executable_checks_are_skipped(self) -> None:
        mod = _module("co-1581")
        mod["inspection_checks"] = [
            {**c, "validation_status": "specification_only"} if i == 0 else c
            for i, c in enumerate(mod["inspection_checks"])
        ]
        report = run_module_inspection_checks(
            module_id="co-1581", module=mod, files={"app.py": "x = 1\n"}
        )
        self.assertEqual(report["ran_count"], 33)
        self.assertEqual(len(report["skipped_not_executable"]), 1)

    def test_drift_against_previous_run(self) -> None:
        import json
        import os

        with tempfile.TemporaryDirectory() as tmp:
            audit = Path(tmp) / "privacy-audit"
            prev = audit / "run-1" / "code" / "evaluations"
            prev.mkdir(parents=True)
            (prev / "inspection_checks-co-1581.json").write_text(
                json.dumps(
                    {
                        "available": True,
                        "by_check_id": {
                            "CO-AUTH-001": {"control_id": "tech_authorization", "verdict": "fail"},
                            "CO-OLD-001": {"control_id": "x", "verdict": "pass"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            os.utime(prev / "inspection_checks-co-1581.json", (1, 1))
            current = audit / "run-2"
            current.mkdir()
            report = {
                "available": True,
                "by_check_id": {
                    "CO-AUTH-001": {"control_id": "tech_authorization", "verdict": "pass"},
                    "CO-NEW-001": {"control_id": "y", "verdict": "requires_review"},
                },
            }
            drift = compare_with_previous_run(current, "co-1581", report)
            self.assertEqual(drift["baseline"], "run-1")
            self.assertEqual(
                drift["changed"],
                [
                    {
                        "check_id": "CO-AUTH-001",
                        "control_id": "tech_authorization",
                        "from": "fail",
                        "to": "pass",
                    }
                ],
            )
            self.assertEqual(drift["added"], ["CO-NEW-001"])
            self.assertEqual(drift["removed"], ["CO-OLD-001"])

    def test_drift_without_previous_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "privacy-audit" / "run-only"
            run_dir.mkdir(parents=True)
            drift = compare_with_previous_run(
                run_dir, "co-1581", {"available": True, "by_check_id": {}}
            )
            self.assertIsNone(drift["baseline"])


if __name__ == "__main__":
    unittest.main()
