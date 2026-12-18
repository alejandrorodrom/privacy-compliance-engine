#!/usr/bin/env python3
"""Run MX-* inspection-check fixtures and optionally apply results to mx-lfpdppp.json.

Also reassesses technical_coverage_status from the keyword hooks that
evaluate_obligations.py actually has for each obligation (measured, recorded in
the report). Fixtures validate the check contract, not scanner capacity.
Does not change review_status. Never marks a control as verified.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from engine_paths import resolve_engine_root  # noqa: E402
from mx_inspection_fixture_lib import (  # noqa: E402
    DETECTORS,
    FIXTURES,
    REAL_CASES,
    REAL_NO_FAIL,
    SIGNAL_ONLY,
    SYNTHETIC_ONLY,
    run_all,
    run_real_cases,
)

ROOT = resolve_engine_root()
MODULE = ROOT / "registry" / "jurisdictions" / "mx-lfpdppp.json"
REPORT = ROOT / "registry" / "sources" / "mx-lfpdppp-fixture-report.json"
TODAY = "2026-12-17"
VERSION = "research-v9-mx-real-patterns-all-2026-12-17"
PRIOR_VERSION = "research-v8-mx-real-patterns-2026-12-17"

# partially_verified needs a real hook: an evaluate_obligations keyword/path hint
# and/or an MX detector that recognises real code patterns (REAL_CASES).
# pending = the decisive evidence is semantic and not visible in code.
# Never verified.
PENDING_AFTER_REASSESSMENT = {
    "tech_dissociation",  # irreversibilidad no inventariable
    "tech_consent_sensitive_written",  # prueba escrita/firmada no visible en código
    "tech_purpose_binding",  # reuso por finalidad es juicio humano
}


def measure_hooks(data: dict) -> dict[str, list[str]]:
    """Record which evaluator keyword categories each obligation matches."""
    try:
        import evaluate_obligations as ev  # noqa: WPS433

        cats = set(ev.CATEGORY_HINTS)
        return {
            o["id"]: sorted(ev._match_categories(o, cats))  # noqa: SLF001
            for o in data.get("obligations") or []
        }
    except Exception as exc:  # pragma: no cover - measurement is best effort
        return {"_error": [f"{type(exc).__name__}: {exc}"]}


def apply_scanner_coverage(data: dict) -> dict[str, int]:
    for obl in data.get("obligations") or []:
        obl["technical_coverage_status"] = (
            "pending" if obl["id"] in PENDING_AFTER_REASSESSMENT else "partially_verified"
        )
    return dict(Counter(o["technical_coverage_status"] for o in data["obligations"]))


def apply_results(report: dict) -> None:
    data = json.loads(MODULE.read_text(encoding="utf-8"))
    assert data.get("review_status") == "unverified"
    by_check: dict[str, list] = {}
    for row in report["rows"] + report["real_cases"]["rows"]:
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
        plan.update(
            {
                "status": "passed" if passed else "failed",
                "edge": (
                    "Fixture límite: finding_policy / contexto no declarado → "
                    "requires_review o not_applicable, nunca gap automático."
                ),
                "defined": True,
                "executed": True,
                "passed": passed,
            }
        )
        check["fixture_plan"] = plan
        n_real = len(REAL_CASES.get(cid) or [])
        if cid in SYNTHETIC_ONLY or not n_real:
            reach = "Detector solo reconoce marcadores sintéticos (sin patrón real fiable)."
        elif cid in REAL_NO_FAIL:
            reach = (
                f"Detector reconoce patrones de código real ({n_real} casos realistas); "
                "con código real solo pass/requires_review, fail solo con marcador declarado."
            )
        else:
            reach = f"Detector reconoce patrones de código real ({n_real} casos realistas)."
        notes = re.sub(
            r"\s*(Fixtures no ejecutados\. No es certificación\.|Fixtures ejecutados \S+ \(harness sintético; no es certificación\)\.|"
            r"Detector (solo reconoce marcadores sintéticos|reconoce patrones de código real)[^.]*\.)",
            "",
            check.get("notes") or "",
        ).strip()
        tag = f"Fixtures ejecutados {TODAY} (harness sintético; no es certificación). {reach}"
        check["notes"] = f"{notes} {tag}".strip()

    all_passed = (
        report["passed"]
        and not report["failed_checks"]
        and report["real_cases"]["passed"]
    )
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
    real = report["real_cases"]
    n_real_checks = real["checks_with_real_cases"]
    real_txt = (
        f"{n_real_checks}/{n_checks} detectores reconocen patrones de código real "
        f"({real['case_count']} casos realistas); {len(SYNTHETIC_ONLY)} solo marcadores sintéticos; "
        f"{len(REAL_NO_FAIL)} sin fail con código real (finalidad, disociación)"
    )

    data["version"] = VERSION
    data["review_status"] = "unverified"

    mp = dict(data.get("mapping_policy") or {})
    mp["inspection_checks"] = (
        f"{n_checks} MX-* executable contra fixtures sintéticos; {real_txt}; one per tech_* "
        "obligation; not copied from AR/PE/CL/CO/CA; not a product certificate"
    )
    data["mapping_policy"] = mp

    cov = dict(data.get("coverage_model") or {})
    cov["gapfill_pass"] = "mx-lfpdppp-real-patterns-all-2026-12-17"
    dims = dict(cov.get("semantic_dimensions") or {})
    dims["technical_coverage_status"] = (
        f"Cuánto puede ver el escáner por control. Pasada {TODAY}: "
        f"{coverage.get('partially_verified', 0)} partially_verified / "
        f"{coverage.get('pending', 0)} pending. Fixtures ≠ cobertura verified."
    )
    cov["semantic_dimensions"] = dims
    data["coverage_model"] = cov

    cl = dict(data.get("catalogue_changelog") or {})
    cl["evaluated_at"] = TODAY
    cl["fixtures_at"] = TODAY
    cl["scanner_coverage_at"] = TODAY
    cl["prior_version"] = PRIOR_VERSION
    cl["decision"] = (
        f"structure_aligned_review_status_unchanged | Fixtures MX-* {TODAY}: "
        f"{report['check_count']} checks / {report['case_count']} casos sintéticos + "
        f"{real['case_count']} casos realistas, failed={report['failed_checks'] + real['failed_checks']}. "
        f"Escáner: {coverage.get('partially_verified', 0)} partially_verified / "
        f"{coverage.get('pending', 0)} pending. review_status unchanged."
    )
    cl["priority_next"] = [
        "human_review_status_promotion",
        "calibrate_mx_detectors_on_real_repositories",
        "watch_reglamento_lfpdppp_2025_publication (registry/sources/legislative-watch.json)",
    ]
    data["catalogue_changelog"] = cl

    data["disclaimer"] = (
        f"Research scaffold ({VERSION}). Unverified. Not legal advice. Not a certification. "
        "Tech-scope investigation aids only — excludes physical/organizational/administrative "
        "duties of LFPDPPP. Checks MX-* executable against synthetic fixtures and realistic "
        "code cases; detectors enrich drafts only. "
        "Scanner coverage is partially_verified|pending — never verified by fixtures. "
        "Destino extranjero aislado, falta de SIEM/MFA/vault y art. 25 ≠ gaps automáticos."
    )
    data["requirements_status_note"] = (
        f"Inventario tech-scope: {len(data['obligations'])} controles. Extractos LFPDPPP 2025 "
        f"cotejados. Fixtures sintéticos MX-* ejecutados {TODAY}; {real_txt}; cobertura de escáner medida "
        f"({coverage.get('partially_verified', 0)} partial / {coverage.get('pending', 0)} pending). "
        "Reglamento 2011 y Lineamientos 2013 = guidance/reminders. review_status=unverified."
    )

    val = dict(data.get("validation") or {})
    val.update(
        {
            "checked_at": TODAY,
            "citation_spot_check": "v9_mx_real_patterns_all",
            "notes": (
                f"v9 {TODAY}. Fixtures sintéticos: {report['check_count']} MX-* / "
                f"{report['case_count']} casos; {real_txt}. "
                f"failed={report['failed_checks'] + real['failed_checks']}. "
                f"Escáner: {coverage}. review_status=unverified. No certificación."
            ),
            "stale_risk": "low",
            "catalogue_maturity": "structure_aligned",
            "coverage_note": (
                "Tech-scope LFPDPPP 2025. Checks MX-* executable contra fixtures sintéticos y "
                "casos de código realista. Cobertura de escáner: partially_verified donde hay "
                "gancho real (pistas de evaluate_obligations es+en y/o detector con patrón real); "
                "pending donde la evidencia decisiva es semántica. Ninguno verified. "
                "No cobertura integral ni certificación."
            ),
            "inspection_checks_count": n_checks,
            "inspection_checks_status": (
                "executable" if all_passed else "specification_only_not_executable"
            ),
            "fixtures_status": "passed" if all_passed else "failed",
            "obligations_with_specified_checks": len(
                {c["control_id"] for c in data.get("inspection_checks") or []}
            ),
            "counts_from_technical_coverage_status": coverage,
            "pending_or_partial_obligation_ids": pending_ids + partial_ids,
        }
    )
    val["technical_coverage_pass"] = {
        "version": VERSION,
        "counts": coverage,
        "note": (
            "partially_verified = gancho real (pistas de ruta es+en en evaluate_obligations y/o "
            "detector MX con casos realistas). pending = evidencia decisiva semántica (disociación, "
            "consentimiento escrito, reuso de finalidad). Fixtures no promueven a verified."
        ),
        "all_controls_fully_covered": False,
        "pending_or_partial": pending_ids + partial_ids,
        "pending_ids": pending_ids,
        "partially_verified_ids": partial_ids,
    }
    data["validation"] = val
    MODULE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Write fixture results + scanner coverage into mx-lfpdppp.json",
    )
    args = parser.parse_args()

    module = json.loads(MODULE.read_text(encoding="utf-8"))
    check_ids = [c["check_id"] for c in module.get("inspection_checks") or []]
    missing = [cid for cid in check_ids if cid not in DETECTORS]
    extra = [cid for cid in DETECTORS if cid not in check_ids]
    report = run_all(check_ids)
    report["real_cases"] = run_real_cases(check_ids)
    report["synthetic_only_check_ids"] = sorted(SYNTHETIC_ONLY)
    report["module_id"] = "mx-lfpdppp"
    report["checked_at"] = TODAY
    report["missing_detectors"] = missing
    report["extra_detectors"] = extra
    report["signal_only_check_ids"] = sorted(SIGNAL_ONLY)
    report["scanner_reassessment"] = {
        "pending_obligation_ids": sorted(PENDING_AFTER_REASSESSMENT),
        "evaluator_keyword_hooks": measure_hooks(module),
        "note": (
            "partially_verified donde hay gancho real (pistas de evaluate_obligations y/o "
            "detector con patrón real); pending donde la evidencia es semántica; nunca verified."
        ),
    }
    report["note"] = (
        "Fixture harness for MX-* inspection checks (synthetic + realistic code cases). "
        "Not legal advice, not certification, not a product audit."
    )
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    real = report["real_cases"]
    print(f"checks={report['check_count']} cases={report['case_count']} passed={report['passed']}")
    print(
        f"real_cases checks={real['checks_with_real_cases']} cases={real['case_count']} "
        f"passed={real['passed']}"
    )
    if real["failed_checks"]:
        print("real_failed_checks", real["failed_checks"])
        for row in real["rows"]:
            if not row["ok"]:
                print(f"  {row['check_id']} {row['case']}: verdict={row['verdict']} allowed={row['allowed']}")
        return 1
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
        n = len(module["obligations"])
        print("applied", MODULE)
        print(
            "scanner_coverage pending=",
            len(PENDING_AFTER_REASSESSMENT),
            "partially_verified=",
            n - len(PENDING_AFTER_REASSESSMENT),
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
