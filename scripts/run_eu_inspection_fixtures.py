#!/usr/bin/env python3
"""Run EU-* inspection-check fixtures and optionally apply results to eu-gdpr.json.

Also records the keyword hooks evaluate_obligations.py has for each obligation
and keeps technical_coverage_status at partially_verified|pending. Fixtures
validate the check contract, not scanner capacity.
Does not change review_status. Never marks a control as verified.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from engine_paths import resolve_engine_root  # noqa: E402
from eu_inspection_fixture_lib import DETECTORS, FIXTURES, SIGNAL_ONLY, run_all  # noqa: E402

ROOT = resolve_engine_root()
MODULE = ROOT / "registry" / "jurisdictions" / "eu-gdpr.json"
REPORT = ROOT / "registry" / "sources" / "eu-gdpr-fixture-report.json"
TODAY = "2026-12-17"
VERSION = "research-v8-eu-engine-hooks-2026-12-17"
PRIOR_VERSIONS = {
    "research-v6-eu-checks-coverage-2026-12-17",
    "research-v7-eu-fixtures-scanner-2026-12-17",
    VERSION,
}

# Measured with evaluate_obligations._match_categories + its id rules: these
# controls have no hook, only incidental hooks (e.g. 'auth'/'crypto' from the
# word "security", 'privacy_notice' from "transparencia" on art. 14/26), or
# decisive evidence that is semantic (legal basis, compatibility, art. 19/11).
# Engine hooks added 2026-12-17 (special_category, automated_decision,
# minor_age, privacy_notice, incident + restriction path hint) moved arts.
# 9, 13, 18, 22, 8 and 33(5) to partially_verified. Never verified.
PENDING_AFTER_REASSESSMENT = {
    "tech_lawful_basis_signals",
    "tech_purpose_limitation",
    "tech_accuracy",
    "tech_privacy_by_design_default",
    "tech_security_of_processing",
    "tech_anti_exfiltration",
    "tech_integrity_confidentiality",
    "tech_transparency_indirect_source",
    "tech_recipient_notice",
    "tech_identification_limits",
    "tech_joint_controller_signals",
}


def measure_hooks(data: dict) -> dict[str, dict[str, list[str]]]:
    """Record evaluator keyword categories and id rules per obligation."""
    try:
        import evaluate_obligations as ev  # noqa: WPS433

        cats = set(ev.CATEGORY_HINTS)
        rules = {
            "rights": ev._RIGHTS_ID,  # noqa: SLF001
            "retention": ev._RETENTION_ID,  # noqa: SLF001
            "consent": ev._CONSENT_ID,  # noqa: SLF001
            "processor": ev._PROCESSOR_ID,  # noqa: SLF001
            "platform_encrypt": ev._ENCRYPT_ID,  # noqa: SLF001
        }
        return {
            o["id"]: {
                "categories": sorted(ev._match_categories(o, cats)),  # noqa: SLF001
                "id_rules": sorted(name for name, rx in rules.items() if rx.search(o["id"])),
            }
            for o in data.get("obligations") or []
        }
    except Exception as exc:  # pragma: no cover - measurement is best effort
        return {"_error": {"categories": [f"{type(exc).__name__}: {exc}"], "id_rules": []}}


def apply_scanner_coverage(data: dict) -> dict[str, int]:
    for obl in data.get("obligations") or []:
        obl["technical_coverage_status"] = (
            "pending" if obl["id"] in PENDING_AFTER_REASSESSMENT else "partially_verified"
        )
    return dict(Counter(o["technical_coverage_status"] for o in data["obligations"]))


def apply_results(report: dict) -> None:
    data = json.loads(MODULE.read_text(encoding="utf-8"))
    if data.get("review_status") != "unverified":
        raise SystemExit("review_status must stay unverified")
    if data.get("version") not in PRIOR_VERSIONS:
        raise SystemExit(f"unexpected module version {data.get('version')}")
    by_check: dict[str, list] = {}
    for row in report["rows"]:
        by_check.setdefault(row["check_id"], []).append(row)

    missing = [
        c["check_id"]
        for c in data.get("inspection_checks") or []
        if c["check_id"] not in DETECTORS or c["check_id"] not in FIXTURES
    ]
    if missing:
        raise SystemExit(f"Checks sin detector/fixture: {missing}")
    unknown = PENDING_AFTER_REASSESSMENT - {o["id"] for o in data["obligations"]}
    if unknown:
        raise SystemExit(f"Pending ids desconocidos: {sorted(unknown)}")

    for check in data.get("inspection_checks") or []:
        cid = check["check_id"]
        rows = by_check.get(cid) or []
        passed = bool(rows) and all(r["ok"] for r in rows)
        check["validation_status"] = "executable" if passed else "specification_only"
        plan = dict(check.get("fixture_plan") or {})
        if passed:
            plan.update({"status": "passed", "executed": True, "passed": True})
        else:
            plan.update({"status": "defined_not_executed", "executed": False, "passed": False})
        check["fixture_plan"] = plan
        tag = f"Fixtures ejecutados {TODAY} (harness sintético; no es certificación)."
        notes = (check.get("notes") or "").replace(
            "Fixtures definidos y no ejecutados. ", ""
        ).strip()
        if passed and tag not in notes:
            notes = f"{notes} {tag}".strip()
        check["notes"] = notes

    all_passed = report["passed"] and not report["failed_checks"]
    coverage = apply_scanner_coverage(data)
    pending_ids = sorted(
        o["id"] for o in data["obligations"] if o["technical_coverage_status"] == "pending"
    )
    partial_ids = sorted(
        o["id"]
        for o in data["obligations"]
        if o["technical_coverage_status"] == "partially_verified"
    )
    n_checks = len(data.get("inspection_checks") or [])
    n_obl = len(data["obligations"])
    evidence = Counter(
        r["verification_status"] for o in data["obligations"] for r in o["normative_evidence"]
    )
    evidence_txt = " / ".join(f"{n} {k}" for k, n in sorted(evidence.items()))
    cov_txt = (
        f"{coverage.get('partially_verified', 0)} partially_verified / "
        f"{coverage.get('pending', 0)} pending / 0 verified"
    )

    prior = data.get("version")
    data["version"] = VERSION
    data["review_status"] = "unverified"
    data["requirements_status_note"] = (
        f"Inventario tech-scope 2026-12-17 ({n_obl} controles). Extractos oficiales cotejados "
        f"({evidence_txt}). {n_checks} checks EU-* executable contra fixtures sintéticos {TODAY}. "
        f"Cobertura de escáner: {cov_txt}. review_status=unverified."
    )

    mp = dict(data.get("mapping_policy") or {})
    mp["inspection_checks"] = (
        f"{n_checks} EU-* executable contra fixtures sintéticos; one per tech_* obligation; "
        "wired to scripts/inspection_runtime.py; locally derived from GDPR/ePrivacy; "
        "not copied from AR/PE/CL/CO/CA/BR/MX; not a product certificate"
    )
    data["mapping_policy"] = mp

    cov = dict(data.get("coverage_model") or {})
    cov["gapfill_pass"] = "eu-gdpr-engine-hooks-2026-12-17"
    dims = dict(cov.get("semantic_dimensions") or {})
    dims["technical_coverage_status"] = (
        f"Cuánto puede ver el escáner por control. Pasada {TODAY}: {cov_txt}. "
        "partial = gancho real en evaluate_obligations; fixtures ≠ cobertura verified."
    )
    dims["verification_status"] = (
        "Si URL, artículo y extracto corresponden al texto oficial. "
        f"Pasada {TODAY}: {evidence_txt}."
    )
    cov["semantic_dimensions"] = dims
    data["coverage_model"] = cov

    cl = dict(data.get("catalogue_changelog") or {})
    cl["evaluated_at"] = TODAY
    cl["fixtures_at"] = TODAY
    cl["scanner_coverage_at"] = TODAY
    if prior != VERSION:
        cl["prior_version"] = prior
    cl["decision"] = (
        f"structure_aligned_review_status_unchanged | EDPB Rec. 01/2020 v2.0 transcrita | "
        "Ganchos de motor nuevos (special_category, automated_decision, minor_age, "
        "privacy_notice, incident, pista de limitación) | "
        f"Fixtures EU-* {TODAY}: {report['check_count']} checks / {report['case_count']} casos, "
        f"failed={report['failed_checks']}. Escáner: {cov_txt}. review_status unchanged."
    )
    cl["priority_next"] = [
        "human_review_status_promotion_separate",
        "watch_digital_omnibus_oj_publication_via_registry_sources_legislative_watch",
    ]
    data["catalogue_changelog"] = cl

    for reminder in data.get("out_of_scope_reminders") or []:
        if reminder.get("id") != "remind_digital_omnibus_not_law":
            continue
        reminder["summary_es"] = (
            "La propuesta de Reglamento ePrivacy (2017/0003) se retiró en 2025. El Digital Omnibus "
            "(2025/0360, COM(2025) 837) sigue en procedimiento: mandato del Consejo acordado en Coreper "
            "el 21/10/2026; en el Parlamento, «Awaiting committee decision» (ITRE-LIBE) a 17/12/2026; "
            "sin trílogos ni texto en el DOUE. No modelar banners/cookies ni plazos de brecha según "
            "textos no publicados. Vigilancia: registry/sources/legislative-watch.json "
            "(scripts/check_legislative_watch.py). No confundir con el Digital Omnibus sobre IA "
            "(Reglamento (UE) 2026/1744), que sí está vigente."
        )
        reminder["summary_en"] = (
            "The ePrivacy Regulation proposal (2017/0003) was withdrawn in 2025. Digital Omnibus "
            "(2025/0360, COM(2025) 837) remains in procedure: Council mandate agreed in Coreper on "
            "21/10/2026; Parliament stage 'Awaiting committee decision' (ITRE-LIBE) as of 17/12/2026; "
            "no trilogues and no OJ text. Do not model cookie banners or breach deadlines from "
            "unpublished texts. Watched in registry/sources/legislative-watch.json "
            "(scripts/check_legislative_watch.py). Distinct from the Digital Omnibus on AI "
            "(Regulation (EU) 2026/1744), which is in force."
        )
        reminder["citation"] = (
            "Procedure 2017/0003/COD (withdrawn); Procedure 2025/0360/COD (pending — OEIL checked 2026-12-17)"
        )

    data["disclaimer"] = (
        f"Research module ({VERSION}). Unverified. Not legal advice. Not a certification. "
        "Tech-scope investigation aids only — GDPR plus conditional ePrivacy device/marketing signals. "
        "EU-* checks executable against synthetic fixtures only. Scanner coverage is "
        "partially_verified|pending — never verified by fixtures. Foreign destination alone, "
        "missing universal encryption/SIEM and art. 32 as a checklist are not automatic gaps. "
        "Verify against official Regulation (EU) 2016/679, Directive 2002/58/EC and Member State law."
    )

    val = dict(data.get("validation") or {})
    val.update(
        {
            "checked_at": TODAY,
            "citation_spot_check": "official_excerpts_spotverified_2026_12_17_all_verified",
            "notes": (
                f"v8 {TODAY}. {n_obl} obligaciones; evidencias {evidence_txt}. Fixtures sintéticos: "
                f"{report['check_count']} EU-* / {report['case_count']} casos. "
                f"failed={report['failed_checks']}. Escáner: {coverage}. "
                "review_status=unverified. No certificación."
            ),
            "coverage_note": (
                "Tech-scope GDPR + ePrivacy 5(3)/13. Checks EU-* executable contra fixtures "
                "sintéticos y cableados al runtime de auditoría. Cobertura de escáner medida "
                f"contra ganchos de evaluate_obligations ({cov_txt}). No cobertura integral ni certificación."
            ),
            "normative_evidence_verification_counts": dict(evidence),
            "inspection_checks_count": n_checks,
            "inspection_checks_status": (
                "executable" if all_passed else "specification_only_not_executable"
            ),
            "fixtures_status": "passed" if all_passed else "failed",
            "obligations_with_specified_checks": len(
                {c["control_id"] for c in data.get("inspection_checks") or []}
            ),
            "counts_from_technical_coverage_status": coverage,
        }
    )
    val["technical_coverage_pass"] = {
        "version": VERSION,
        "counts": coverage,
        "note": (
            "Medición contra ganchos de evaluate_obligations (categorías + reglas por id), "
            "incluidos los ganchos añadidos 2026-12-17 (special_category, automated_decision, "
            "minor_age, privacy_notice, incident; pista de ruta de limitación/oposición): "
            "pending = sin gancho, gancho incidental o evidencia semántica no inventariable. "
            "Fixtures no promueven a verified."
        ),
        "all_controls_fully_covered": False,
        "pending_or_partial": pending_ids + partial_ids,
        "pending_ids": pending_ids,
        "partially_verified_ids": partial_ids,
    }
    if isinstance(val.get("normative_evidence_pass"), dict):
        val["normative_evidence_pass"]["version"] = VERSION
    data["validation"] = val
    MODULE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write fixture results + scanner coverage into eu-gdpr.json",
    )
    args = parser.parse_args()

    module = json.loads(MODULE.read_text(encoding="utf-8"))
    check_ids = [c["check_id"] for c in module.get("inspection_checks") or []]
    missing = [cid for cid in check_ids if cid not in DETECTORS]
    extra = [cid for cid in DETECTORS if cid not in check_ids]
    report = run_all([cid for cid in check_ids if cid in DETECTORS])
    report["module_id"] = "eu-gdpr"
    report["checked_at"] = TODAY
    report["missing_detectors"] = missing
    report["extra_detectors"] = extra
    report["signal_only_check_ids"] = sorted(SIGNAL_ONLY)
    report["scanner_reassessment"] = {
        "pending_obligation_ids": sorted(PENDING_AFTER_REASSESSMENT),
        "evaluator_hooks": measure_hooks(module),
        "note": (
            "partially_verified donde evaluate_obligations tiene gancho inventariable; "
            "pending donde no hay gancho, es incidental o la evidencia es semántica; nunca verified."
        ),
    }
    report["note"] = (
        "Synthetic fixture harness for EU-* inspection checks. "
        "Not legal advice, not certification, not a product audit."
    )
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(f"checks={report['check_count']} cases={report['case_count']} passed={report['passed']}")
    if missing:
        print("missing_detectors", missing)
    if extra:
        print("extra_detectors", extra)
    if report["failed_checks"]:
        print("failed_checks", report["failed_checks"])
        for row in report["rows"]:
            if not row["ok"]:
                print(
                    f"  {row['check_id']} {row['case']}: verdict={row['verdict']} "
                    f"allowed={row['allowed']} reason={row['reason']}"
                )
        return 1
    if missing or extra:
        return 1
    if args.apply:
        apply_results(report)
        data = json.loads(MODULE.read_text(encoding="utf-8"))
        print("applied", MODULE)
        print("coverage", data["validation"]["counts_from_technical_coverage_status"])
        print("fixtures_status", data["validation"]["fixtures_status"])
        print("inspection_checks_status", data["validation"]["inspection_checks_status"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
