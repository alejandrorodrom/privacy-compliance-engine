#!/usr/bin/env python3
"""Run CO-* inspection-check validation and optionally apply results to co-1581.json.

Two independent validations:
  1. Synthetic +/-/edge fixtures: contract of each check (expected_result,
     failure_conditions, finding_policy).
  2. Realistic trees (co_realistic_trees): detectors must discriminate on natural
     identifiers — good code passes, anti-patterns fail, neutral code never decides.

technical_coverage_status is DERIVED from (2), not hand-listed. It never becomes
`verified`. review_status is never changed.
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

from co_inspection_fixture_lib import DETECTORS, FIXTURES, run_all  # noqa: E402
from co_realistic_trees import (  # noqa: E402
    BAD_MUST_FAIL,
    BAD_TREES,
    GOOD_MUST_PASS,
    GOOD_TREES,
    MIXED_MUST_BE_REVIEW,
    TREES,
)
from engine_paths import resolve_engine_root  # noqa: E402

ROOT = resolve_engine_root()
MODULE = ROOT / "registry" / "jurisdictions" / "co-1581.json"
REPORT = ROOT / "registry" / "sources" / "co-1581-fixture-report.json"
TODAY = "2026-12-17"
VERSION = "research-v9-co-realistic-patterns-2026-12-17"


def realistic_report() -> dict:
    """Run every detector on the realistic trees and judge discrimination.

    Two independent good trees (Python/Flask and TypeScript/Express, different naming
    and infra formats) and two bad trees guard against detectors tuned to one style.
    """
    verdicts = {
        tree: {cid: DETECTORS[cid](files)["verdict"] for cid in sorted(DETECTORS)}
        for tree, files in TREES.items()
    }
    violations: list[str] = []
    discriminating: dict[str, bool] = {}
    for cid in sorted(DETECTORS):
        problems: list[str] = []
        goods = {t: verdicts[t][cid] for t in GOOD_TREES}
        bads = {t: verdicts[t][cid] for t in BAD_TREES}
        for tree, v in goods.items():
            if v == "fail":
                problems.append(f"{tree} tree falsely failed")
            if cid in GOOD_MUST_PASS and v != "pass":
                problems.append(f"{tree} tree expected pass, got {v}")
        for tree, v in bads.items():
            if v == "pass":
                problems.append(f"{tree} tree falsely passed")
            if cid in BAD_MUST_FAIL and v != "fail":
                problems.append(f"{tree} tree expected fail, got {v}")
        neutral, mixed = verdicts["neutral"][cid], verdicts["mixed"][cid]
        if neutral not in {"requires_review", "not_applicable"}:
            problems.append(f"neutral tree decided ({neutral})")
        if cid in MIXED_MUST_BE_REVIEW and mixed != "requires_review":
            problems.append(f"mixed tree expected requires_review, got {mixed}")
        violations.extend(f"{cid}: {p}" for p in problems)
        discriminating[cid] = not problems and (
            all(v == "pass" for v in goods.values()) or all(v == "fail" for v in bads.values())
        )
    return {
        "verdicts": verdicts,
        "discriminating": discriminating,
        "violations": violations,
        "passed": not violations,
        "tree_files": {name: sorted(files) for name, files in TREES.items()},
    }


def reassess_scanner_coverage(data: dict, realistic: dict | None = None) -> dict[str, str]:
    """obligation_id -> technical_coverage_status, derived from realistic validation.

    partially_verified: the obligation's CO check(s) pass on EVERY good tree
    (independent conventions) or fail on every bad tree, with no false pass/fail and
    no verdict on the neutral tree.
    pending: otherwise (no check, or detector only conclusive on its own markers).
    Never verified.
    """
    realistic = realistic or realistic_report()
    disc = realistic["discriminating"]
    check_by_control: dict[str, list[str]] = {}
    for check in data.get("inspection_checks") or []:
        check_by_control.setdefault(check["control_id"], []).append(check["check_id"])
    out: dict[str, str] = {}
    for obl in data.get("obligations") or []:
        ids = check_by_control.get(obl["id"], [])
        out[obl["id"]] = (
            "partially_verified" if ids and all(disc.get(c, False) for c in ids) else "pending"
        )
    return out


def pending_obligation_ids(data: dict, realistic: dict | None = None) -> set[str]:
    return {
        oid
        for oid, status in reassess_scanner_coverage(data, realistic).items()
        if status == "pending"
    }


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
                    "según dominio inactivo y política anti-falso-gap."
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

    realistic = report["realistic"]
    coverage_map = reassess_scanner_coverage(data, realistic)
    for obl in data["obligations"]:
        obl["technical_coverage_status"] = coverage_map[obl["id"]]
    coverage = dict(Counter(coverage_map.values()))
    pending_ids = sorted(oid for oid, status in coverage_map.items() if status == "pending")
    pending_or_partial = [oid for oid, status in coverage_map.items() if status != "verified"]

    all_passed = report["passed"] and not report["failed_checks"] and realistic["passed"]
    data["version"] = VERSION
    data["review_status"] = "unverified"
    mp = dict(data.get("mapping_policy") or {})
    mp["inspection_checks"] = (
        "executable after synthetic fixtures + realistic-tree validation; not a product "
        "certificate; scanner coverage is derived from demonstrated detection and never verified"
    )
    data["mapping_policy"] = mp
    cl = dict(data.get("catalogue_changelog") or {})
    prev = str(cl.get("decision", "")).split(" | Fixtures CO-*")[0]
    cl["evaluated_at"] = TODAY
    cl["fixtures_at"] = TODAY
    cl["decision"] = (
        f"{prev} | Fixtures CO-* + detectores realistas + cobertura derivada {TODAY}: "
        f"{report['check_count']} checks, {report['case_count']} casos sintéticos, "
        f"failed={report['failed_checks']}; árboles realistas ok={realistic['passed']}; "
        f"coverage={coverage}. review_status unchanged."
    ).strip(" |")
    cl["priority_next"] = ["human_review_status_promotion"]
    cl["notes"] = (
        "Pasada 2026-12-17: forma + corpus + profundidad + 34 CO-* specification_only. "
        "Cuarta pasada del mismo día: harness sintético CO-* executable, checks cableados "
        "al runtime de auditoría (scripts/inspection_runtime.py → evaluate_obligations, con "
        "drift entre runs) y detectores con patrones reales validados contra árboles "
        "realistas (dos buenas con convenciones distintas / dos malas / neutra / mixta). technical_coverage_status se deriva de "
        "esa detección demostrada, sin verified. Sin nuevas obligaciones. review_status intacto."
    )
    data["catalogue_changelog"] = cl
    cov = dict(data.get("coverage_model") or {})
    cov["gapfill_pass"] = "co-1581-realistic-detectors-2026-12-17"
    data["coverage_model"] = cov
    data["disclaimer"] = (
        f"Research stub ({VERSION}). Unverified. Not legal advice. Not a certification. "
        "Tech-scope investigation aids only — excludes physical/organizational/administrative "
        "duties of Ley 1581 / DUR 1074. Checks CO-* executable against synthetic fixtures and "
        "realistic sample trees only."
    )
    data["requirements_status_note"] = (
        "Inventario tech-scope de 34 controles con evidencia normativa cotejada. "
        f"34 checks CO-* executable; fixtures sintéticos y árboles realistas ejecutados {TODAY}. "
        "Cobertura de escáner derivada de detección demostrada, sin controles verified. "
        "review_status=unverified."
    )
    val = dict(data.get("validation") or {})
    val.update(
        {
            "checked_at": TODAY,
            "citation_spot_check": "v9_co_realistic_patterns_two_independent_trees",
            "notes": (
                f"v9 {TODAY}. Fixtures sintéticos: {report['check_count']} CO-* / "
                f"{report['case_count']} casos. failed={report['failed_checks']}. "
                f"Árboles realistas ok={realistic['passed']}. Cobertura derivada: {coverage}. "
                "review_status=unverified. No certificación."
            ),
            "stale_risk": "low",
            "catalogue_maturity": "structure_aligned",
            "coverage_note": (
                "Tech-scope Ley 1581 + DUR 1074 cap. 25. Checks CO-* executable contra "
                "fixtures sintéticos y árboles realistas. technical_coverage_status se deriva: "
                "partially_verified solo si el detector pasa en dos árboles buenos "
                "independientes (Python/Flask y TypeScript/Express) o falla en los malos; pending en el resto. Ningún control verified. No certificación."
            ),
            "counts_from_technical_coverage_status": coverage,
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
            "note": (
                "Cobertura derivada 2026-12-17: partially_verified = el detector CO-* "
                "pasa en los dos árboles buenos independientes y/o falla en los dos "
                "malos, sin falsos pass/fail; los árboles son sintéticos de autor, no repos reales. Pendientes: "
                f"{', '.join(pending_ids) or 'ninguno'}. Ningún control verified."
            ),
        }
    )
    val["technical_coverage_pass"] = tcp
    if "normative_evidence_pass" in val and isinstance(val["normative_evidence_pass"], dict):
        val["normative_evidence_pass"]["version"] = VERSION
    data["validation"] = val
    MODULE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def build_report(module: dict) -> dict:
    check_ids = [c["check_id"] for c in module.get("inspection_checks") or []]
    report = run_all(check_ids)
    realistic = realistic_report()
    report["module_id"] = "co-1581"
    report["checked_at"] = TODAY
    report["missing_detectors"] = [cid for cid in check_ids if cid not in DETECTORS]
    report["extra_detectors"] = [cid for cid in DETECTORS if cid not in check_ids]
    report["realistic"] = realistic
    report["scanner_reassessment"] = {
        "pending_obligation_ids": sorted(pending_obligation_ids(module, realistic)),
        "note": (
            "Derived: partially_verified only where the detector discriminates on "
            "realistic trees; pending otherwise; never verified."
        ),
    }
    report["note"] = (
        "Synthetic fixtures validate each check's contract; realistic trees validate "
        "detection on natural identifiers. Not legal advice, not certification, not a "
        "product audit. Scanner coverage is separate from fixture pass/fail."
    )
    return report


def write_report(report: dict) -> None:
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _problems(report: dict) -> list[str]:
    out = [f"synthetic {cid}" for cid in report["failed_checks"]]
    out += [f"missing detector {cid}" for cid in report["missing_detectors"]]
    out += [f"realistic {v}" for v in report["realistic"]["violations"]]
    return out


def finalize_module() -> dict:
    """Run the harness on the module on disk and apply results.

    Generator scripts (align/tech-coverage/inspection-checks) rebuild co-1581 as
    `specification_only`; they must end with this call so a regeneration never
    leaves the module below the executable/fixtures-passed state.
    """
    module = json.loads(MODULE.read_text(encoding="utf-8"))
    report = build_report(module)
    write_report(report)
    problems = _problems(report)
    if problems:
        raise SystemExit("CO validation failed; module left as generated: " + "; ".join(problems))
    apply_results(report)
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="Write results into co-1581.json")
    args = parser.parse_args()

    module = json.loads(MODULE.read_text(encoding="utf-8"))
    report = build_report(module)
    write_report(report)

    realistic = report["realistic"]
    coverage = dict(Counter(reassess_scanner_coverage(module, realistic).values()))
    print(f"checks={report['check_count']} cases={report['case_count']} passed={report['passed']}")
    print(f"realistic_trees passed={realistic['passed']} derived_coverage={coverage}")
    problems = _problems(report)
    for problem in problems:
        print("  PROBLEM", problem)
    for row in report["rows"]:
        if not row["ok"]:
            print(
                f"  {row['check_id']} {row['case']}: verdict={row['verdict']} "
                f"allowed={row['allowed']} reason={row['reason']}"
            )
    if problems:
        return 1
    if args.apply:
        apply_results(report)
        print("applied", MODULE)
        data = json.loads(MODULE.read_text(encoding="utf-8"))
        print("coverage", data["validation"]["counts_from_technical_coverage_status"])
        print("fixtures_status", data["validation"]["fixtures_status"])
        print("inspection_checks_status", data["validation"]["inspection_checks_status"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
