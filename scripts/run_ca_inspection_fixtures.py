#!/usr/bin/env python3
"""Run CA-* inspection-check fixtures and optionally apply results + scanner coverage.

Does not change review_status. Does not mark scanner coverage as verified.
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

from ca_inspection_fixture_lib import DETECTORS, FIXTURES, run_all  # noqa: E402
from engine_paths import resolve_engine_root  # noqa: E402

ROOT = resolve_engine_root()
MODULE = ROOT / "registry" / "jurisdictions" / "ca-pipeda.json"
REPORT = ROOT / "registry" / "sources" / "ca-pipeda-fixture-report.json"
TODAY = "2026-12-17"
VERSION = "research-v6-ca-fixtures-coverage-2026-12-17"

# Honest scanner reach: signals weak / judgment-heavy / rare patterns stay pending.
PENDING_SCANNER = frozenset(
    {
        "tech_appropriate_purpose_limits",
        "tech_email_harvesting_controls",
        "tech_rights_alternative_format",
        "tech_challenge_compliance",
        "tech_access_request_hold",
        "tech_anonymize_dissociate",
        "tech_business_transaction_data",
        "tech_children_vulnerable",
        "tech_breach_recordkeeping_signals",
        "tech_privacy_by_design_defaults",
        "tech_secure_disposal",
        "tech_employee_access_controls",
    }
)


def apply_scanner_coverage(data: dict) -> dict[str, int]:
    """Set technical_coverage_status from honest scanner reach (not fixture pass)."""
    for obl in data.get("obligations") or []:
        oid = obl["id"]
        if oid in PENDING_SCANNER:
            obl["technical_coverage_status"] = "pending"
        else:
            obl["technical_coverage_status"] = "partially_verified"
    return dict(Counter(o["technical_coverage_status"] for o in data["obligations"]))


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
                    "según política anti-falso-gap."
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

    if missing:
        raise SystemExit(f"Checks sin detector/fixture: {missing}")

    all_passed = report["passed"] and not report["failed_checks"]
    coverage = apply_scanner_coverage(data)
    pending_ids = sorted(
        o["id"]
        for o in data["obligations"]
        if o["technical_coverage_status"] == "pending"
    )
    partial_ids = sorted(
        o["id"]
        for o in data["obligations"]
        if o["technical_coverage_status"] == "partially_verified"
    )

    data["version"] = VERSION
    data["review_status"] = "unverified"
    mp = dict(data.get("mapping_policy") or {})
    mp["inspection_checks"] = (
        "executable after synthetic fixtures; not a product certificate"
    )
    data["mapping_policy"] = mp

    cov = dict(data.get("coverage_model") or {})
    cov["gapfill_pass"] = "ca-inspection-fixtures-coverage-2026-12-17"
    dims = dict(cov.get("semantic_dimensions") or {})
    dims["technical_coverage_status"] = (
        "Cuánto puede ver el escáner por control. Pasada "
        f"{TODAY}: {coverage.get('partially_verified', 0)} partially_verified / "
        f"{coverage.get('pending', 0)} pending. Fixtures ≠ cobertura verified."
    )
    cov["semantic_dimensions"] = dims
    data["coverage_model"] = cov

    cl = dict(data.get("catalogue_changelog") or {})
    cl["evaluated_at"] = TODAY
    cl["fixtures_at"] = TODAY
    cl["scanner_coverage_at"] = TODAY
    cl["prior_version"] = "research-v5-ca-checks-2026-12-17"
    cl["decision"] = (
        f"structure_aligned_review_status_unchanged | Fixtures CA-* {TODAY}: "
        f"{report['check_count']} checks / {report['case_count']} casos, "
        f"failed={report['failed_checks']}. Escáner: "
        f"{coverage.get('partially_verified', 0)} partially_verified / "
        f"{coverage.get('pending', 0)} pending. review_status unchanged."
    )
    cl["priority_next"] = [
        "human_review_status_promotion",
        "wire_executable_checks_into_audit_runtime_if_needed",
        "watch_division_1_2_coming_into_force",
        "watch_bill_c36",
    ]
    data["catalogue_changelog"] = cl

    data["disclaimer"] = (
        f"Research scaffold ({VERSION}). Unverified. Not legal advice. "
        "Inspection checks executable against synthetic fixtures only. "
        "Scanner coverage is partially_verified|pending — never verified by fixtures. "
        "Not a product certificate. OPC guidance / should / foreign dest ≠ auto gaps."
    )
    data["requirements_status_note"] = (
        "Schema solo admite populated|backlog. Inventario tech-scope poblado; "
        f"fixtures sintéticos ejecutados {TODAY}; cobertura de escáner medida "
        f"({coverage.get('partially_verified', 0)} partial / "
        f"{coverage.get('pending', 0)} pending). review_status=unverified."
    )

    val = dict(data.get("validation") or {})
    val.update(
        {
            "checked_at": TODAY,
            "citation_spot_check": "v6_ca_inspection_fixtures_coverage",
            "notes": (
                f"v6 {TODAY}. Fixtures sintéticos: {report['check_count']} CA-* / "
                f"{report['case_count']} casos. failed={report['failed_checks']}. "
                f"Escáner: {coverage}. review_status=unverified. No certificación."
            ),
            "stale_risk": "low",
            "catalogue_maturity": "structure_aligned",
            "coverage_note": (
                "Tech-scope PIPEDA + SOR/2018-64. Checks executable contra fixtures "
                "sintéticos. Cobertura de escáner parcial/pending (honest reach). "
                "No cobertura integral ni certificación."
            ),
            "inspection_checks_count": len(data.get("inspection_checks") or []),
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
            "Medición honesta de alcance del escáner. Fixtures sintéticos no "
            "promueven a verified. Controles con juicio humano / señal débil "
            f"quedan pending ({len(pending_ids)})."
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
        help="Write fixture results + scanner coverage into ca-pipeda.json",
    )
    args = parser.parse_args()

    module = json.loads(MODULE.read_text(encoding="utf-8"))
    check_ids = [c["check_id"] for c in module.get("inspection_checks") or []]
    missing = [cid for cid in check_ids if cid not in DETECTORS]
    extra = [cid for cid in DETECTORS if cid not in check_ids]
    report = run_all(check_ids)
    report["module_id"] = "ca-pipeda"
    report["checked_at"] = TODAY
    report["missing_detectors"] = missing
    report["extra_detectors"] = extra
    report["pending_scanner_ids"] = sorted(PENDING_SCANNER)
    report["note"] = (
        "Synthetic fixture harness for CA-* inspection checks. "
        "Not legal advice, not certification, not a product audit."
    )
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(
        f"checks={report['check_count']} cases={report['case_count']} "
        f"passed={report['passed']}"
    )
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
        print("applied", MODULE)
        print(
            "scanner_coverage pending=",
            len(PENDING_SCANNER),
            "partially_verified=",
            41 - len(PENDING_SCANNER),
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
