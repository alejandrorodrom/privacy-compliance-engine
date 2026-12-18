#!/usr/bin/env python3
"""Run CL-* inspection-check fixtures and optionally apply results + scanner coverage.

Also reassesses technical_coverage_status from evaluate_obligations signal hooks.
Does not change review_status. Does not mark any control as verified.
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

from cl_inspection_fixture_lib import DETECTORS, FIXTURES, run_all  # noqa: E402
from engine_paths import resolve_engine_root  # noqa: E402

ROOT = resolve_engine_root()
MODULE = ROOT / "registry" / "jurisdictions" / "cl-privacy.json"
REPORT = ROOT / "registry" / "sources" / "cl-privacy-fixture-report.json"
TODAY = "2026-12-17"
VERSION = "research-v11-cl-runtime-scanner-2026-12-17"

# Controls the current engine can only draft weakly (needs_manual / no durable
# inventory hook in evaluate_obligations.py). Everything else → partially_verified.
# Never verified.
PENDING_AFTER_REASSESSMENT = frozenset(
    {
        "tech_lawful_basis_signals",
        "tech_lawful_basis_signals_21719",
        "tech_licitud_record_21719",
        "tech_commercial_risk_predictions",
        "tech_survey_transparency",
        "tech_confidentiality_access",
        "tech_security_diligence",
        "tech_anti_exfiltration",
        "tech_anti_exfiltration_21719",
        "tech_commercial_debt_comms",
        "tech_commercial_debt_comms_21719",
        "tech_health_biological_controls_21719",
        "tech_biometric_transparency_21719",
        "tech_geolocation_notice_21719",
        "tech_automated_decisions_21719",
        "tech_foreign_controller_contact_21719",
        "tech_anonymize_dissociate_21719",
        "tech_affiliation_exit_anonymize_21719",
        "tech_research_exclusive_use_21719",
        "tech_privacy_by_design_default_21719",
        "tech_security_measure_review_21719",
        "tech_subencargado_auth_21719",
        "tech_cesion_controls_21719",
        "tech_children_nna_21719",
        "tech_downstream_notify",
        "tech_downstream_notify_21719",
    }
)


def reassess_scanner_coverage(data: dict) -> dict[str, str]:
    """Return obligation_id -> technical_coverage_status after reassessment."""
    out: dict[str, str] = {}
    for obl in data.get("obligations") or []:
        oid = obl["id"]
        if oid in PENDING_AFTER_REASSESSMENT:
            out[oid] = "pending"
        else:
            out[oid] = "partially_verified"
    return out


def apply_results(report: dict) -> None:
    data = json.loads(MODULE.read_text(encoding="utf-8"))
    assert data.get("review_status") == "unverified"
    by_check: dict[str, list] = {}
    for row in report["rows"]:
        by_check.setdefault(row["check_id"], []).append(row)

    missing = []
    for check in data.get("inspection_checks") or []:
        cid = check["check_id"]
        if cid not in DETECTORS or cid not in FIXTURES:
            missing.append(cid)
            continue
        rows = by_check.get(cid) or []
        passed = bool(rows) and all(r["ok"] for r in rows)
        check["validation_status"] = "executable"
        plan = dict(check.get("fixture_plan") or {})
        plan.update(
            {
                "status": "passed" if passed else "failed",
                "positive": (
                    "Fixture sintético +: el detector cumple expected_result / "
                    "no dispara failure_conditions indebidas."
                ),
                "negative": (
                    "Fixture sintético −: dispara failure_conditions, o "
                    "(si el check es señal) no emite gap ilegal."
                ),
                "edge": (
                    "Fixture sintético límite: requires_review / not_applicable "
                    "según track diferido y política anti-falso-gap."
                ),
                "defined": True,
                "executed": True,
                "passed": passed,
            }
        )
        check["fixture_plan"] = plan
        notes = check.get("notes") or ""
        tag = f"Fixtures ejecutados {TODAY} (harness sintético; no es certificación)."
        if tag not in notes:
            check["notes"] = f"{notes} {tag}".strip()
        if cid == "CL-XFER-001":
            check["finding_policy"] = (
                "Destino extranjero / región cloud aislada no es gap legal automático; "
                "solo inventariar egress y dejar requires_review."
            )

    if missing:
        raise SystemExit(f"Checks sin detector/fixture: {missing}")

    coverage_map = reassess_scanner_coverage(data)
    for obl in data["obligations"]:
        obl["technical_coverage_status"] = coverage_map[obl["id"]]
    coverage = dict(Counter(coverage_map.values()))
    pending_ids = sorted(
        oid for oid, status in coverage_map.items() if status == "pending"
    )
    partial_ids = sorted(
        oid for oid, status in coverage_map.items() if status == "partially_verified"
    )
    pending_or_partial = pending_ids + partial_ids

    all_passed = report["passed"] and not report["failed_checks"]
    data["version"] = VERSION
    data["review_status"] = "unverified"
    mp = dict(data.get("mapping_policy") or {})
    mp["inspection_checks"] = (
        "executable after synthetic fixtures; wired into evaluate_obligations "
        "via inspection_runtime (enrichment only); not a product certificate; "
        "dual-track 21.719 remains preparation until 2027-10-15"
    )
    data["mapping_policy"] = mp
    cl = dict(data.get("catalogue_changelog") or {})
    prev = cl.get("decision", "")
    cl["evaluated_at"] = TODAY
    cl["fixtures_at"] = TODAY
    cl["scanner_coverage_at"] = TODAY
    cl["runtime_wiring_at"] = TODAY
    cl["prior_version"] = "research-v10-cl-fixtures-2026-12-17"
    cl["decision"] = (
        f"{prev} | Runtime wiring + escáner {TODAY}: "
        f"CL-* vía inspection_runtime→evaluate_obligations; "
        f"fixtures {report['check_count']} checks / {report['case_count']} casos, "
        f"failed={report['failed_checks']}; coverage={coverage}. "
        "review_status unchanged."
    ).strip(" |")
    cl["priority_next"] = [
        "human_review_status_promotion",
    ]
    cl["notes"] = (
        "Pasada 2026-12-17 v11: cableado de detectores CL-* al runtime de auditoría "
        "(enrichment; sin auto-gap/pass) + reevaluación technical_coverage_status "
        f"({coverage.get('partially_verified', 0)} partial / "
        f"{coverage.get('pending', 0)} pending; 0 verified). "
        "review_status intacto."
    )
    data["catalogue_changelog"] = cl
    cov = dict(data.get("coverage_model") or {})
    cov["gapfill_pass"] = "cl-runtime-scanner-2026-12-17"
    dims = dict(cov.get("semantic_dimensions") or {})
    dims["technical_coverage_status"] = (
        "Cuánto puede ver el escáner por control. Pasada "
        f"{TODAY}: {coverage.get('partially_verified', 0)} partially_verified / "
        f"{coverage.get('pending', 0)} pending. Fixtures/runtime ≠ cobertura verified."
    )
    cov["semantic_dimensions"] = dims
    data["coverage_model"] = cov
    data["disclaimer"] = (
        f"Research scaffold ({VERSION}). Unverified. Not legal advice. "
        "Inspection checks executable against synthetic fixtures and wired into "
        "evaluate_obligations as enrichment only. Scanner coverage is "
        "partially_verified|pending — never verified by fixtures. "
        "Not a product certificate. Dual-track: Ley 19.628 current; "
        "Ley 21.719 from 2027-10-15."
    )
    data["requirements_status_note"] = (
        "Inventario tech-scope dual-track cerrado. Extractos oficiales cotejados. "
        f"Fixtures sintéticos CL-* ejecutados; checks cableados al runtime {TODAY}. "
        f"Escáner: {coverage.get('partially_verified', 0)} partial / "
        f"{coverage.get('pending', 0)} pending. review_status=unverified."
    )
    val = dict(data.get("validation") or {})
    val.update(
        {
            "checked_at": TODAY,
            "citation_spot_check": "v11_cl_runtime_scanner",
            "notes": (
                f"v11 {TODAY}. Fixtures sintéticos: {report['check_count']} CL-* / "
                f"{report['case_count']} casos. failed={report['failed_checks']}. "
                f"Runtime wiring via inspection_runtime. Escáner: {coverage}. "
                "review_status=unverified. No certificación."
            ),
            "stale_risk": "low",
            "catalogue_maturity": "tech_catalogue_closed",
            "coverage_note": (
                "Tech-scope dual-track. Mapeo técnico cerrado, extractos cotejados, "
                "checks executable + cableados a evaluate_obligations (enrichment). "
                "Reevaluación de escáner: ningún control verified; pending donde el "
                "gancho de inventario/evaluate_obligations es débil o de juicio. "
                "Track 21.719 no es ley vigente hoy."
            ),
            "counts_from_technical_coverage_status": coverage,
            "pending_or_partial_obligation_ids": pending_or_partial,
            "inspection_checks_count": len(data.get("inspection_checks") or []),
            "inspection_checks_status": (
                "executable" if all_passed else "specification_only_not_executable"
            ),
            "fixtures_status": "passed" if all_passed else "failed",
            "obligations_with_specified_checks": len(
                {c["control_id"] for c in data.get("inspection_checks") or []}
            ),
        }
    )
    tcp = dict(val.get("technical_coverage_pass") or {})
    tcp.update(
        {
            "version": VERSION,
            "counts": coverage,
            "all_controls_fully_covered": False,
            "pending_or_partial": pending_or_partial,
            "pending_ids": pending_ids,
            "partially_verified_ids": partial_ids,
            "note": (
                "Reevaluación 2026-12-17: fixtures validan el contrato del check; "
                "inspection_runtime enriquece borradores en auditoría real; "
                "technical_coverage_status mide capacidad del motor "
                "(evaluate_obligations / señales). Ningún control verified."
            ),
        }
    )
    val["technical_coverage_pass"] = tcp
    if "normative_evidence_pass" in val and isinstance(val["normative_evidence_pass"], dict):
        val["normative_evidence_pass"]["version"] = VERSION
    data["validation"] = val
    MODULE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write fixture results + scanner coverage into cl-privacy.json",
    )
    args = parser.parse_args()

    module = json.loads(MODULE.read_text(encoding="utf-8"))
    check_ids = [c["check_id"] for c in module.get("inspection_checks") or []]
    missing = [cid for cid in check_ids if cid not in DETECTORS]
    extra = [cid for cid in DETECTORS if cid not in check_ids]
    report = run_all(check_ids)
    report["module_id"] = "cl-privacy"
    report["checked_at"] = TODAY
    report["missing_detectors"] = missing
    report["extra_detectors"] = extra
    report["scanner_reassessment"] = {
        "pending_obligation_ids": sorted(PENDING_AFTER_REASSESSMENT),
        "note": (
            "partially_verified where evaluate_obligations has inventoriable hooks; "
            "pending where the hook is weak/manual; never verified."
        ),
    }
    report["note"] = (
        "Synthetic fixture harness for CL-* inspection checks. "
        "Not legal advice, not certification, not a product audit. "
        "Dual-track Chile: 21.719 remains preparation until 2027-10-15. "
        "Runtime wiring: scripts/inspection_runtime.py → evaluate_obligations."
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
    if args.apply:
        apply_results(report)
        coverage = reassess_scanner_coverage(json.loads(MODULE.read_text(encoding="utf-8")))
        print("applied", MODULE)
        print("scanner", dict(Counter(coverage.values())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
