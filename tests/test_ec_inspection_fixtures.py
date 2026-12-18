#!/usr/bin/env python3
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from ec_inspection_fixture_lib import (  # noqa: E402
    DETECTORS,
    FIXTURES,
    NON_FAILING_REASON,
    REVIEW_CEILING,
    SIGNAL_ONLY,
    run_all,
)
from ec_realistic_trees import (  # noqa: E402
    BAD_MUST_FAIL,
    GOOD_MUST_PASS,
    MIXED_MUST_BE_REVIEW,
    TREES,
)
from run_ec_inspection_fixtures import (  # noqa: E402
    cross_check_report,
    pending_obligation_ids,
    realistic_report,
    reassess_scanner_coverage,
)


class EcInspectionFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module = json.loads(
            (ROOT / "registry" / "jurisdictions" / "ec-lopdp.json").read_text(encoding="utf-8")
        )
        cls.check_ids = [c["check_id"] for c in cls.module["inspection_checks"]]

    def test_every_module_check_has_detector_and_fixtures(self) -> None:
        self.assertEqual(len(self.check_ids), 41)
        self.assertEqual(set(self.check_ids), set(DETECTORS))
        self.assertEqual(set(self.check_ids), set(FIXTURES))
        for cid in self.check_ids:
            self.assertEqual(set(FIXTURES[cid]), {"positive", "negative", "edge"})

    def test_all_synthetic_fixtures_match_spec(self) -> None:
        report = run_all(self.check_ids)
        if not report["passed"]:
            details = [
                f"{r['check_id']} {r['case']} -> {r['verdict']} ({r['reason']})"
                for r in report["rows"]
                if not r["ok"]
            ]
            self.fail("fixture mismatches:\n" + "\n".join(details))

    def test_non_failing_checks_are_documented(self) -> None:
        self.assertEqual(set(NON_FAILING_REASON), set(SIGNAL_ONLY))
        self.assertLessEqual(REVIEW_CEILING, SIGNAL_ONLY)

    def test_signal_only_checks_never_fail(self) -> None:
        report = run_all(self.check_ids)
        for row in report["rows"]:
            if row["check_id"] in SIGNAL_ONLY:
                self.assertNotEqual(row["verdict"], "fail", row)
        for tree, files in TREES.items():
            for cid in SIGNAL_ONLY:
                self.assertNotEqual(DETECTORS[cid](files)["verdict"], "fail", (tree, cid))

    def test_review_ceiling_never_decides(self) -> None:
        for tree, files in TREES.items():
            for cid in REVIEW_CEILING:
                self.assertIn(
                    DETECTORS[cid](files)["verdict"], {"requires_review", "not_applicable"}, (tree, cid)
                )

    # --- realistic trees ----------------------------------------------------

    def test_realistic_trees_validation_passes(self) -> None:
        report = realistic_report()
        self.assertTrue(report["passed"], "\n".join(report["violations"]))

    def test_good_tree_passes_and_never_fails(self) -> None:
        verdicts = {c: DETECTORS[c](TREES["good"])["verdict"] for c in DETECTORS}
        self.assertNotIn("fail", verdicts.values())
        for cid in GOOD_MUST_PASS:
            self.assertEqual(verdicts[cid], "pass", cid)

    def test_bad_tree_fails_where_explicit_and_never_passes(self) -> None:
        verdicts = {c: DETECTORS[c](TREES["bad"])["verdict"] for c in DETECTORS}
        self.assertNotIn("pass", verdicts.values())
        for cid in BAD_MUST_FAIL:
            self.assertEqual(verdicts[cid], "fail", cid)

    def test_neutral_tree_never_decides(self) -> None:
        for cid, det in DETECTORS.items():
            self.assertIn(
                det(TREES["neutral"])["verdict"], {"requires_review", "not_applicable"}, cid
            )

    def test_mixed_signals_stay_inconclusive(self) -> None:
        for cid in MIXED_MUST_BE_REVIEW:
            self.assertEqual(DETECTORS[cid](TREES["mixed"])["verdict"], "requires_review", cid)

    def test_foreign_trees_never_produce_false_fails(self) -> None:
        """Trees written for other modules act as an independent control."""
        cross = cross_check_report()
        self.assertTrue(cross["trees"], "no foreign trees loaded")
        self.assertEqual(cross["demoted"], {}, cross["demoted"])

    def test_false_positive_probes_never_fail(self) -> None:
        pii = "class Cliente(Model):\n    correo = Column(String)\n    cedula = Column(String)\n"
        probes = {
            "ttl_default_argument": {"app/cache.py": "def obtener(clave, ttl=None):\n    return clave\n"},
            "egress_open_ingress_private": {
                "infra/db.tf": 'resource "aws_security_group" "db" {\n  ingress {\n    from_port = 5432\n'
                '    cidr_blocks = ["10.0.0.0/16"]\n  }\n  egress {\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
            },
            "catalog_flag_not_profile": {"app/producto.py": "class Producto(Model):\n    is_public = Column(Boolean, default=True)\n"},
            "doc_link_http": {"README.md": "Texto oficial en http://www.registroficial.gob.ec\n"},
            "disaster_recovery_in_prod": {
                "ops/dr.sh": "pg_restore -d produccion respaldo_produccion.dump\n",
                "ci/test.yml": "run: pytest\n",
            },
            "express_authenticate_middleware": {
                "src/rutas.js": "router.get('/clientes/:id', authenticate, async (req, res) => res.json(await Cliente.findById(req.params.id)))\n"
            },
            "campaign_filtered_upstream": {
                "jobs/campana.py": "for c in clientes_suscritos():\n    enviar_promocion(c.correo)\n",
                "app/bajas.py": "def baja(correo):\n    marcar_baja(correo)\n",
            },
            "template_word_near_biometric_login": {
                "app/vistas.py": "return render_template('analytics.html', marketing=True)\n",
                "app/ingreso.py": "ok = verificar_huella(usuario)\n",
            },
            "pseudonym_mapping_table": {
                "db/boveda.sql": "CREATE TABLE boveda_seudonimos (seudonimo text, cedula text);\n"
            },
            "classifieds_registration": {"app/anuncios.py": "registro_anuncio = crear_anuncio(titulo)\n"},
        }
        for name, extra in probes.items():
            files = {"app/modelos.py": pii, **extra}
            fails = [cid for cid, det in DETECTORS.items() if det(files)["verdict"] == "fail"]
            self.assertEqual(fails, [], name)

    def test_detectors_never_echo_matched_values(self) -> None:
        secret_like = "zq9x8w7v6u5t4s3r2q1p0o9n"
        files = {
            "a.py": f'API_KEY = "{secret_like}"\ncorreo_cliente = "persona@ejemplo.ec"\ncedula = "1712345678"\n',
            **TREES["bad"],
        }
        for cid, det in DETECTORS.items():
            blob = json.dumps(det(files), ensure_ascii=False)
            for value in (secret_like, "persona@ejemplo.ec", "1712345678", "Clave2026NoReal"):
                self.assertNotIn(value, blob, cid)

    def test_env_files_are_never_read(self) -> None:
        files = {".env": "DATABASE_URL=postgresql://u:NoLeer@h/db\n", ".env.production": "x=1\n", **TREES["good"]}
        for cid, det in DETECTORS.items():
            result = det(files)
            blob = json.dumps(result, ensure_ascii=False)
            self.assertNotIn("NoLeer", blob, cid)
            self.assertNotIn(".env", json.dumps(result.get("evidence", {}).get("paths", [])), cid)

    # --- derived coverage ---------------------------------------------------

    def test_scanner_coverage_is_derived_and_never_verified(self) -> None:
        coverage = reassess_scanner_coverage(self.module)
        self.assertEqual(set(coverage), {o["id"] for o in self.module["obligations"]})
        self.assertNotIn("verified", coverage.values())
        self.assertLessEqual(set(coverage.values()), {"partially_verified", "pending"})

    def test_derivation_falls_back_to_pending_when_detector_stops_discriminating(self) -> None:
        report = realistic_report()
        before = sum(v == "pending" for v in reassess_scanner_coverage(self.module, report).values())
        broken = json.loads(json.dumps(report))
        broken["discriminating"]["EC-ERASE-001"] = False
        derived = reassess_scanner_coverage(self.module, broken)
        self.assertEqual(derived[self._oid("EC-ERASE-001")], "pending")
        self.assertEqual(sum(v == "pending" for v in derived.values()), before + 1)

    def _oid(self, check_id: str) -> str:
        return next(c["control_id"] for c in self.module["inspection_checks"] if c["check_id"] == check_id)

    def test_module_coverage_matches_derivation(self) -> None:
        derived = reassess_scanner_coverage(self.module)
        for obl in self.module["obligations"]:
            self.assertEqual(obl["technical_coverage_status"], derived[obl["id"]], obl["id"])
        counts = self.module["validation"]["counts_from_technical_coverage_status"]
        self.assertEqual(counts.get("pending", 0), len(pending_obligation_ids(self.module)))

    def test_pending_means_no_demonstrated_discrimination(self) -> None:
        report = realistic_report()
        by_control = {c["control_id"]: c["check_id"] for c in self.module["inspection_checks"]}
        for oid in pending_obligation_ids(self.module):
            self.assertFalse(report["discriminating"][by_control[oid]], oid)
        for oid, status in reassess_scanner_coverage(self.module).items():
            if status == "partially_verified":
                self.assertTrue(report["discriminating"][by_control[oid]], oid)

    def test_module_state_is_not_promoted(self) -> None:
        self.assertEqual(self.module["review_status"], "unverified")
        self.assertEqual(self.module["validation"]["catalogue_maturity"], "structure_aligned")
        self.assertEqual(self.module["validation"]["stale_risk"], "medium")
        self.assertTrue(all(c["validation_status"] == "executable" for c in self.module["inspection_checks"]))
        self.assertEqual(self.module["validation"]["fixtures_status"], "passed")


if __name__ == "__main__":
    unittest.main()
