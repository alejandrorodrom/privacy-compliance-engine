#!/usr/bin/env python3
"""Run EC-* inspection-check validation and optionally apply results to ec-lopdp.json.

Two independent validations:
  1. Synthetic +/-/edge fixtures: contract of each check (expected_result,
     failure_conditions, finding_policy, fixture_plan scenario).
  2. Realistic trees (ec_realistic_trees): detectors must discriminate on natural
     identifiers — good code passes, anti-patterns fail, neutral code never decides.

technical_coverage_status is DERIVED from (2), not hand-listed. It never becomes
`verified`. review_status, stale_risk and catalogue_maturity are never raised.
"""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from collections import Counter
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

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
from engine_paths import resolve_engine_root  # noqa: E402

ROOT = resolve_engine_root()
MODULE = ROOT / "registry" / "jurisdictions" / "ec-lopdp.json"
REPORT = ROOT / "registry" / "sources" / "ec-lopdp-fixture-report.json"
TODAY = "2026-12-17"
VERSION = "research-v7-ec-realistic-detectors-2026-12-17"
NOTE_TAG = f"Harness EC-* {TODAY}"


FOREIGN_TREE_LIBS = ("co_realistic_trees", "mx_realistic_trees")


def foreign_trees() -> dict[str, dict[str, str]]:
    """Realistic trees written for other countries' harnesses (read-only)."""
    out: dict[str, dict[str, str]] = {}
    for lib in FOREIGN_TREE_LIBS:
        try:
            mod = importlib.import_module(lib)
        except ImportError:
            continue
        for attr in ("GOOD", "GOOD_ALT", "BAD", "BAD_ALT", "NEUTRAL", "MIXED"):
            tree = getattr(mod, attr, None)
            if isinstance(tree, dict) and tree:
                out[f"{lib.split('_')[0]}:{attr.lower()}"] = tree
    return out


def cross_check_report() -> dict:
    """EC detectors on independently written trees.

    Demotes a detector only on robust invariants: `fail` on a foreign good tree,
    or any decision on a foreign neutral tree. A `pass` on a foreign bad tree is
    reported, not demoted: those trees were not built against EC controls.
    """
    trees = foreign_trees()
    verdicts = {
        name: {cid: DETECTORS[cid](files)["verdict"] for cid in sorted(DETECTORS)}
        for name, files in trees.items()
    }
    demoted: dict[str, list[str]] = {}
    notes: list[str] = []
    for name, row in verdicts.items():
        kind = name.split(":")[1]
        for cid, verdict in row.items():
            if kind.startswith("good") and verdict == "fail":
                demoted.setdefault(cid, []).append(f"{name} fail")
            elif kind == "neutral" and verdict in {"pass", "fail"}:
                demoted.setdefault(cid, []).append(f"{name} {verdict}")
            elif kind.startswith("bad") and verdict == "pass":
                notes.append(f"{cid}: {name} pass")
    return {
        "trees": {name: sorted(files) for name, files in trees.items()},
        "verdicts": verdicts,
        "demoted": demoted,
        "bad_tree_passes": notes,
    }


def realistic_report() -> dict:
    """Run every detector on the realistic trees and judge discrimination."""
    cross = cross_check_report()
    verdicts = {
        tree: {cid: DETECTORS[cid](files)["verdict"] for cid in sorted(DETECTORS)}
        for tree, files in TREES.items()
    }
    violations: list[str] = []
    discriminating: dict[str, bool] = {}
    for cid in sorted(DETECTORS):
        good, bad = verdicts["good"][cid], verdicts["bad"][cid]
        neutral, mixed = verdicts["neutral"][cid], verdicts["mixed"][cid]
        problems: list[str] = []
        if good == "fail":
            problems.append("good tree falsely failed")
        if bad == "pass":
            problems.append("bad tree falsely passed")
        if neutral not in {"requires_review", "not_applicable"}:
            problems.append(f"neutral tree decided ({neutral})")
        if cid in SIGNAL_ONLY and "fail" in {good, bad, neutral, mixed}:
            problems.append("non-failing check emitted fail")
        if cid in GOOD_MUST_PASS and good != "pass":
            problems.append(f"good tree expected pass, got {good}")
        if cid in BAD_MUST_FAIL and bad != "fail":
            problems.append(f"bad tree expected fail, got {bad}")
        if cid in MIXED_MUST_BE_REVIEW and mixed != "requires_review":
            problems.append(f"mixed tree expected requires_review, got {mixed}")
        violations.extend(f"{cid}: {p}" for p in problems)
        discriminating[cid] = (
            not problems and (good == "pass" or bad == "fail") and cid not in cross["demoted"]
        )
    return {
        "verdicts": verdicts,
        "discriminating": discriminating,
        "violations": violations,
        "passed": not violations,
        "tree_files": {name: sorted(files) for name, files in TREES.items()},
        "cross_check": cross,
    }


def reassess_scanner_coverage(data: dict, realistic: dict | None = None) -> dict[str, str]:
    """obligation_id -> technical_coverage_status, derived from realistic validation.

    partially_verified: the obligation's EC check demonstrably discriminates on
    realistic code (pass on the good tree and/or fail on the bad tree, with no
    false pass/fail and no verdict on the neutral tree).
    pending: otherwise (no check, or detector never conclusive on realistic code).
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


def _check_note(cid: str, discriminating: bool) -> str:
    if cid in REVIEW_CEILING:
        mode = "techo requires_review (nunca pass/fail)"
    elif cid in SIGNAL_ONLY:
        mode = "señal: nunca emite fail"
    else:
        mode = "decisivo: fail solo ante antipatrón explícito, nunca por ausencia"
    parts = [f"{NOTE_TAG}: fixtures sintéticos +/−/límite ejecutados y en verde; modo {mode}."]
    if cid in NON_FAILING_REASON:
        parts.append(f"Motivo: {NON_FAILING_REASON[cid]}.")
        if not NON_FAILING_REASON[cid].startswith("finding_policy"):
            parts.append(
                "El caso − de la plantilla preveía gap, pero es ausencia pura: el detector "
                "devuelve requires_review (política anti-falso-gap del motor)."
            )
    parts.append(
        "Discrimina en árboles realistas."
        if discriminating
        else "No discrimina en árboles realistas: cobertura de escáner pending."
    )
    parts.append("No es certificación.")
    return " ".join(parts)


def apply_results(report: dict) -> None:
    data = json.loads(MODULE.read_text(encoding="utf-8"))
    assert data.get("review_status") == "unverified"
    by_check: dict[str, list] = {}
    for row in report["rows"]:
        by_check.setdefault(row["check_id"], []).append(row)
    realistic = report["realistic"]
    disc = realistic["discriminating"]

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
                "defined": True,
                "executed": True,
                "passed": passed,
            }
        )
        check["fixture_plan"] = plan
        notes = str(check.get("notes") or "").replace("Fixtures definidos y no ejecutados. ", "")
        notes = notes.split(f" {NOTE_TAG}:")[0]
        check["notes"] = f"{notes} {_check_note(cid, disc.get(cid, False))}".strip()

    if missing:
        raise SystemExit(f"Checks sin detector/fixture: {missing}")

    coverage_map = reassess_scanner_coverage(data, realistic)
    for obl in data["obligations"]:
        obl["technical_coverage_status"] = coverage_map[obl["id"]]
    coverage = dict(Counter(coverage_map.values()))
    pending_ids = sorted(oid for oid, status in coverage_map.items() if status == "pending")
    pending_or_partial = [oid for oid, status in coverage_map.items() if status != "verified"]
    n_checks = report["check_count"]
    n_disc = sum(1 for v in disc.values() if v)
    non_disc = sorted(cid for cid, v in disc.items() if not v)
    good_pass = sum(1 for v in realistic["verdicts"]["good"].values() if v == "pass")
    bad_fail = sum(1 for v in realistic["verdicts"]["bad"].values() if v == "fail")
    decisive = n_checks - len(SIGNAL_ONLY)

    all_passed = report["passed"] and not report["failed_checks"] and realistic["passed"]
    data["version"] = VERSION
    data["review_status"] = "unverified"
    data["requirements_status_note"] = (
        f"Inventario tech-scope {TODAY} (41 controles). Extractos oficiales cotejados por "
        "containment contra volcados de fuentes oficiales: 74 verified / 0 pending. "
        f"{n_checks} checks EC-* executable; fixtures sintéticos y árboles realistas ejecutados {TODAY}. "
        "Cobertura de escáner derivada de detección demostrada, sin controles verified. "
        "review_status=unverified."
    )
    mp = dict(data.get("mapping_policy") or {})
    mp["inspection_checks"] = (
        f"{n_checks} EC-* executable after synthetic fixtures + realistic-tree validation, uno por "
        "obligación tech_*; escritos para Ecuador (LOPDP, Reglamento 904, normas SPDP); no copiados "
        "de AR/PE/CL/CO/BR/EU/MX/CA; no es certificado de producto; scanner coverage is derived "
        "from demonstrated detection and never verified"
    )
    data["mapping_policy"] = mp

    cov = dict(data.get("coverage_model") or {})
    cov["gapfill_pass"] = "ec-lopdp-realistic-detectors-2026-12-17"
    dims = dict(cov.get("semantic_dimensions") or {})
    if dims:
        dims["technical_coverage_status"] = (
            "Cuánto puede cubrir el escáner. Pasada 2026-12-17: se deriva de los árboles realistas "
            "(partially_verified solo si el detector EC-* discrimina en código con nombres naturales; "
            "pending en el resto). Nunca verified."
        )
        cov["semantic_dimensions"] = dims
    data["coverage_model"] = cov

    cl = dict(data.get("catalogue_changelog") or {})
    prev = str(cl.get("decision", ""))
    prefix = "ec_realistic_detectors_review_status_unchanged."
    if prev.startswith(prefix):
        prev = prev.split(" | previa: ", 1)[1] if " | previa: " in prev else ""
    cl["evaluated_at"] = TODAY
    cl["decision"] = (
        f"{prefix} Harness EC-* {TODAY}: {n_checks} checks executable "
        f"({report['case_count']} casos sintéticos, failed={report['failed_checks']}); "
        f"árboles realistas ok={realistic['passed']} (violaciones={len(realistic['violations'])}); "
        f"{n_disc}/{n_checks} detectores discriminan (árbol bueno {good_pass} pass, árbol malo "
        f"{bad_fail} fail); {decisive} decisivos, {len(SIGNAL_ONLY) - len(REVIEW_CEILING)} de señal, "
        f"{len(REVIEW_CEILING)} con techo requires_review; control cruzado con árboles CO/MX "
        f"({len(realistic['cross_check']['trees'])} árboles): degradados="
        f"{sorted(realistic['cross_check']['demoted']) or 'ninguno'}; no discriminan: "
        f"{', '.join(non_disc) or 'ninguno'}. Cobertura derivada: {coverage}. Sin obligaciones nuevas. "
        "review_status unchanged."
        + (f" | previa: {prev}" if prev else "")
    )
    cl["priority_next"] = ["human_review_status_promotion"]
    cl["fixtures_at"] = TODAY
    cl["notes"] = (
        f"Pasada {TODAY} (harness): detectores EC-* escritos desde cero (motor declarativo propio "
        "con modos decisivo / señal / techo), fixtures sintéticos por escenario del fixture_plan y "
        "árboles realistas de una farmacia en línea ecuatoriana (buena / mala / neutra / mixta). "
        "Cableados al runtime (scripts/inspection_runtime.py → evaluate_obligations). "
        "technical_coverage_status se deriva de esa detección demostrada, sin verified. Los árboles "
        "los redactó el mismo autor que los detectores: discriminar en ellos es capacidad mínima, "
        "no prueba de cobertura en repos reales. review_status intacto."
    )
    data["catalogue_changelog"] = cl

    data["disclaimer"] = (
        f"Research module ({VERSION}). Unverified. Not legal advice. Not a certification. "
        "Tech-scope investigation aids only — excludes physical/organizational obligations of "
        "Ecuador's LOPDP. LOPDP + Reglamento 904 + conditional SPDP resolution signals. Official "
        "excerpts checked by text containment against official-source dumps, not by human legal "
        "review. Checks EC-* executable against synthetic fixtures and realistic sample trees only. "
        "Verify against official texts and SPDP guidance."
    )

    val = dict(data.get("validation") or {})
    val.update(
        {
            "checked_at": TODAY,
            "citation_spot_check": "v7_ec_realistic_detectors_derived_coverage",
            "notes": (
                f"v7 {TODAY}. 41 obligaciones; 74 evidencias verified por containment (no revisión "
                f"jurídica humana). Fixtures sintéticos: {n_checks} EC-* / {report['case_count']} "
                f"casos, failed={report['failed_checks']}. Árboles realistas ok={realistic['passed']}; "
                f"{n_disc}/{n_checks} detectores discriminan. Cobertura derivada: {coverage}. "
                "review_status=unverified. No certificación."
            ),
            "catalogue_maturity": "structure_aligned",
            "coverage_note": (
                "Tech-scope LOPDP + Reglamento 904 + normas SPDP condicionales. Checks EC-* "
                "executable contra fixtures sintéticos y árboles realistas. technical_coverage_status "
                "se deriva: partially_verified solo si el detector discrimina en código con nombres "
                "reales; pending en el resto. Cotejo oficial: 74 verified / 0 pending. Ningún control "
                "verified; cumplir un check no es cumplimiento legal. No es certificación."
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
            "note": (
                f"Cobertura derivada {TODAY}: partially_verified = el detector EC-* discrimina en "
                "árboles realistas (pasa en código bueno y/o falla en anti-patrones, sin falsos "
                f"pass/fail). Pendientes: {', '.join(pending_ids) or 'ninguno'}. Ningún control verified."
            ),
            "all_controls_fully_covered": False,
            "pending_or_partial": pending_or_partial,
        }
    )
    val["technical_coverage_pass"] = tcp
    val["inspection_harness"] = {
        "version": VERSION,
        "report": "registry/sources/ec-lopdp-fixture-report.json",
        "synthetic_cases": report["case_count"],
        "synthetic_failed_checks": report["failed_checks"],
        "realistic_trees_passed": realistic["passed"],
        "realistic_violations": len(realistic["violations"]),
        "discriminating_count": n_disc,
        "non_discriminating_check_ids": non_disc,
        "cross_check_trees": sorted(realistic["cross_check"]["trees"]),
        "cross_check_demoted": realistic["cross_check"]["demoted"],
        "cross_check_bad_tree_passes": realistic["cross_check"]["bad_tree_passes"],
        "decisive_count": decisive,
        "signal_only_check_ids": sorted(SIGNAL_ONLY - REVIEW_CEILING),
        "review_ceiling_check_ids": sorted(REVIEW_CEILING),
        "note": (
            "Modo señal = nunca fail (finding_policy o fallo demostrable solo por ausencia en una "
            "muestra acotada). Techo = nunca pass/fail. Los árboles realistas son del mismo autor "
            "que los detectores: discriminar en ellos es capacidad mínima del escáner, no prueba de "
            "cumplimiento ni de cobertura en repos reales."
        ),
    }
    for key in ("normative_evidence_pass", "official_excerpts_pass"):
        if isinstance(val.get(key), dict):
            val[key]["version"] = VERSION
    data["validation"] = val
    MODULE.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def build_report(module: dict) -> dict:
    check_ids = [c["check_id"] for c in module.get("inspection_checks") or []]
    report = run_all(check_ids)
    realistic = realistic_report()
    report["module_id"] = "ec-lopdp"
    report["checked_at"] = TODAY
    report["missing_detectors"] = [cid for cid in check_ids if cid not in DETECTORS]
    report["extra_detectors"] = [cid for cid in DETECTORS if cid not in check_ids]
    report["modes"] = {
        "signal_only": sorted(SIGNAL_ONLY - REVIEW_CEILING),
        "review_ceiling": sorted(REVIEW_CEILING),
        "non_failing_reason": dict(sorted(NON_FAILING_REASON.items())),
    }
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
        "detection on natural identifiers. Trees and detectors share an author, so "
        "discrimination is a floor, not proof of coverage on real repositories. Not legal "
        "advice, not certification, not a product audit."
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

    Any future generator that rebuilds ec-lopdp as `specification_only` must end
    with this call so a regeneration never drops below the executable state.
    """
    module = json.loads(MODULE.read_text(encoding="utf-8"))
    report = build_report(module)
    write_report(report)
    problems = _problems(report)
    if problems:
        raise SystemExit("EC validation failed; module left as generated: " + "; ".join(problems))
    apply_results(report)
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="Write results into ec-lopdp.json")
    args = parser.parse_args()

    module = json.loads(MODULE.read_text(encoding="utf-8"))
    report = build_report(module)
    write_report(report)

    realistic = report["realistic"]
    coverage = dict(Counter(reassess_scanner_coverage(module, realistic).values()))
    n_disc = sum(1 for v in realistic["discriminating"].values() if v)
    print(f"checks={report['check_count']} cases={report['case_count']} passed={report['passed']}")
    print(
        f"realistic_trees passed={realistic['passed']} discriminating={n_disc}/"
        f"{report['check_count']} derived_coverage={coverage}"
    )
    cross = realistic["cross_check"]
    print(f"cross_check trees={sorted(cross['trees'])} demoted={cross['demoted']}")
    for note in cross["bad_tree_passes"]:
        print("  info foreign bad-tree pass:", note)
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
