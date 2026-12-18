#!/usr/bin/env python3
"""Run AR-* inspection-check fixtures and optionally apply results to ar-pdpa.json.

Does not change review_status. Does not mark scanner coverage as verified.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from ar_inspection_fixture_lib import DETECTORS, FIXTURES, run_all  # noqa: E402
from engine_paths import resolve_engine_root  # noqa: E402

ROOT = resolve_engine_root()
MODULE = ROOT / "registry" / "jurisdictions" / "ar-pdpa.json"
REPORT = ROOT / "registry" / "sources" / "ar-pdpa-fixture-report.json"
TODAY = "2026-12-17"
VERSION = "research-v10-ar-fixtures-2026-12-17"


def apply_results(report: dict) -> None:
    data = json.loads(MODULE.read_text(encoding="utf-8"))
    assert data.get("review_status") == "unverified"
    by_check = {}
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
                "positive": "Fixture sintético + : el detector cumple expected_result / no dispara failure_conditions indebidas.",
                "negative": "Fixture sintético − : dispara failure_conditions, o (si el check es señal) no emite gap ilegal.",
                "edge": "Fixture sintético límite : requires_review / not_applicable según política anti-falso-gap.",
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
    data["version"] = VERSION
    data["review_status"] = "unverified"
    mp = dict(data.get("mapping_policy") or {})
    mp["inspection_checks"] = (
        "executable after synthetic fixtures; not a product certificate"
    )
    data["mapping_policy"] = mp
    cl = dict(data.get("catalogue_changelog") or {})
    cl["evaluated_at"] = TODAY
    cl["fixtures_at"] = TODAY
    cl["decision"] = (
        f"{cl.get('decision', '')} | Fixtures AR-* {TODAY}: "
        f"{report['check_count']} checks, {report['case_count']} casos, "
        f"failed={report['failed_checks']}. review_status unchanged."
    ).strip(" |")
    cl["priority_next"] = [
        "human_review_status_promotion",
        "optional_marketing_channel_granularity_review",
        "wire_executable_checks_into_audit_runtime_if_needed",
    ]
    data["catalogue_changelog"] = cl
    cov = dict(data.get("coverage_model") or {})
    cov["gapfill_pass"] = "ar-inspection-fixtures-2026-12-17"
    data["coverage_model"] = cov
    data["disclaimer"] = (
        f"Research scaffold ({VERSION}). Unverified. Not legal advice. "
        "Inspection checks executable against synthetic fixtures only. "
        "Not a product certificate. Recommendations ≠ legal breaches."
    )
    data["requirements_status_note"] = (
        "Schema solo admite populated|backlog. Inventario tech-scope poblado; "
        f"fixtures sintéticos ejecutados {TODAY}. review_status=unverified."
    )
    val = dict(data.get("validation") or {})
    val.update(
        {
            "checked_at": TODAY,
            "citation_spot_check": "v10_ar_inspection_fixtures",
            "notes": (
                f"v10 {TODAY}. Fixtures sintéticos: {report['check_count']} AR-* / "
                f"{report['case_count']} casos. failed={report['failed_checks']}. "
                "review_status=unverified. Cobertura de escáner sin cambio. "
                "No certificación."
            ),
            "stale_risk": "medium",
            "catalogue_maturity": "structure_aligned",
            "coverage_note": (
                "Tech-scope Ley 25.326 + Decreto 1558/2001 + AAIP vigentes "
                "(incl. Res. 255/2022 genética). Checks executable contra "
                "fixtures sintéticos. No cobertura integral ni certificación. "
                "Reformas/Guía IA fuera como reminders."
            ),
            "inspection_checks_count": len(data.get("inspection_checks") or []),
            "inspection_checks_status": "executable" if all_passed else "specification_only_not_executable",
            "fixtures_status": "passed" if all_passed else "failed",
            "obligations_with_specified_checks": len(
                {c["control_id"] for c in data.get("inspection_checks") or []}
            ),
        }
    )
    data["validation"] = val
    MODULE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="Write fixture results into ar-pdpa.json")
    args = parser.parse_args()

    module = json.loads(MODULE.read_text(encoding="utf-8"))
    check_ids = [c["check_id"] for c in module.get("inspection_checks") or []]
    missing = [cid for cid in check_ids if cid not in DETECTORS]
    extra = [cid for cid in DETECTORS if cid not in check_ids]
    report = run_all(check_ids)
    report["module_id"] = "ar-pdpa"
    report["checked_at"] = TODAY
    report["missing_detectors"] = missing
    report["extra_detectors"] = extra
    report["note"] = (
        "Synthetic fixture harness for AR-* inspection checks. "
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
    if args.apply:
        apply_results(report)
        print("applied", MODULE)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
