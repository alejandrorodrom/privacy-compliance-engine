#!/usr/bin/env python3
"""Helpers to create audit-run directories and compliance reports."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

_SCRIPTS = Path(__file__).resolve().parent
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))
from engine_paths import resolve_engine_root  # noqa: E402

ROOT = resolve_engine_root()
DEFAULT_RUNS_DIRNAME = "privacy-audit"

DISCLAIMER = (
    "This compliance report is an investigation artifact only. "
    "It is not a legal opinion, certification (ISO/SOC/STAR/etc.), or proof of compliance or non-compliance."
)
DISCLAIMER_ES = (
    "Este informe de cumplimiento es solo un artefacto de investigación. "
    "No es una opinión legal, certificación (ISO/SOC/STAR/etc.) ni prueba de cumplimiento o incumplimiento."
)

# Statuses that are NOT product compliance gaps.
NON_PRODUCT_STATUSES = frozenset(
    {
        "not_collected",
        "tooling_incomplete",
        "needs_manual",
        "skipped_by_user",
        "not_applicable",
        "not_evaluated",
    }
)
PRODUCT_GAP_STATUSES = frozenset({"gap", "fail"})
DEFAULT_FRAMEWORK_TOP_GAPS = 20


def new_run_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{ts}-{uuid.uuid4().hex[:8]}"


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def resolve_run_dir(
    *,
    target: Path | None = None,
    out: Path | None = None,
    run_id: str | None = None,
) -> Path:
    """Place audit artifacts under the audited repo (not the engine install)."""
    rid = run_id or new_run_id()
    if out is not None:
        return Path(out).expanduser().resolve()
    base = Path(target).expanduser().resolve() if target is not None else Path.cwd().resolve()
    return base / DEFAULT_RUNS_DIRNAME / rid


def init_run(
    mode: str,
    modules: list[str],
    frameworks: list[str],
    scope: str,
    environment: str,
    *,
    target: Path | None = None,
    out: Path | None = None,
    framework_report_mode: str = "touched",
    report_locale: str | None = None,
) -> Path:
    run_id = new_run_id()
    run_dir = resolve_run_dir(target=target, out=out, run_id=run_id)
    for sub in [
        "intake",
        "normative",
        "code",
        "code/evaluations",
        "platforms",
        "findings",
        "remediations",
        "changes",
        "frameworks",
        "integrity",
    ]:
        (run_dir / sub).mkdir(parents=True, exist_ok=True)

    mode_fw = framework_report_mode if framework_report_mode in {"touched", "full"} else "touched"
    locale = (report_locale or "").strip() or None
    manifest = {
        "run_id": run_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "modules": modules,
        "frameworks": frameworks,
        "framework_report_mode": mode_fw,
        "work_scope": scope,
        "environment": environment,
        "disclaimer": DISCLAIMER,
        # Chat locale (BCP-47 when practical). Tooling emits en+es MD baselines;
        # agents add compliance-report.<locale>.md for other languages.
        "report_locale": locale,
        "user_facing_report": None,
    }
    write_json(run_dir / "manifest.json", manifest)
    (run_dir / "scope.md").write_text(
        f"# Scope\n\n- mode: {mode}\n- modules: {', '.join(modules) or 'none'}\n"
        f"- frameworks: {', '.join(frameworks) or 'none'}\n"
        f"- framework_report_mode: {mode_fw}\n"
        f"- environment: {environment}\n",
        encoding="utf-8",
    )
    write_json(
        run_dir / "intake" / "module_selection.json",
        {
            "mode": mode,
            "modules": modules,
            "frameworks": frameworks,
            "requested_missing_modules": [],
            "optional_all": False,
            "framework_report_mode": mode_fw,
            "report_locale": locale,
        },
    )
    write_json(run_dir / "changes" / "index.json", {"items": []})
    write_json(run_dir / "findings" / "index.json", {"items": []})
    write_json(run_dir / "remediations" / "index.json", {"items": []})
    return run_dir


def _catalog_path_by_kind(kind: str) -> dict[str, str]:
    catalog_path = ROOT / "registry" / "catalog.json"
    if not catalog_path.is_file():
        return {}
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    return {
        e["id"]: e["module_path"]
        for e in catalog.get("entries", [])
        if e.get("kind") == kind and e.get("module_path")
    }


def load_out_of_scope_reminders(module_ids: list[str], framework_ids: list[str] | None = None) -> list[dict]:
    """Collect out_of_scope_reminders for the run-root landing from jurisdiction modules only.

    Framework reminders stay under ``frameworks/framework-<id>.*`` (see
    ``write_framework_point_by_point_reports``). ``framework_ids`` is accepted for
    call-site compatibility and ignored here.
    """
    del framework_ids  # Framework reminders stay under frameworks/.
    reminders: list[dict] = []
    seen: set[str] = set()
    j_paths = _catalog_path_by_kind("jurisdiction")
    for mid in module_ids:
        rel = j_paths.get(mid)
        if not rel:
            continue
        mod_path = ROOT / rel
        if not mod_path.is_file():
            continue
        mod = json.loads(mod_path.read_text(encoding="utf-8"))
        for item in mod.get("out_of_scope_reminders") or []:
            rid = item.get("id") or item.get("title_es") or ""
            if not rid or rid in seen:
                continue
            seen.add(rid)
            reminders.append({**item, "module_id": mid})
    return reminders


def _finding_status_for_check(check_id: str, control_id: str, findings: list[dict]) -> str:
    """Match findings to a tech_check by explicit check/obligation id; default not_evaluated.

    Do not match solely on shared control_id — one control maps to many tech_checks.
    """
    del control_id  # Kept for call-site signature / future weighted matching.
    matched = []
    for f in findings:
        ids = set(f.get("obligation_ids") or []) | set(f.get("tech_check_ids") or [])
        if check_id in ids:
            matched.append(f)
    if not matched:
        return "not_evaluated"
    priority = [
        "fail",
        "gap",
        "suggested",
        "rejected_by_user",
        "needs_manual",
        "tooling_incomplete",
        "not_collected",
        "skipped_by_user",
        "pass",
        "applied",
    ]
    statuses = [m.get("status") or "gap" for m in matched]
    for p in priority:
        if p in statuses:
            return p
    return statuses[0]


def _touched_check_ids(findings: list[dict], top_gaps: int = DEFAULT_FRAMEWORK_TOP_GAPS) -> set[str]:
    """Check ids explicitly mapped on findings, plus top product fail/gap mappings."""
    touched: set[str] = set()
    for f in findings:
        touched |= set(f.get("obligation_ids") or [])
        touched |= set(f.get("tech_check_ids") or [])
    ranked = sorted(
        (f for f in findings if f.get("status") in PRODUCT_GAP_STATUSES),
        key=lambda f: (0 if f.get("status") == "fail" else 1, f.get("priority") or "P2", f.get("id") or ""),
    )
    for f in ranked[:top_gaps]:
        touched |= set(f.get("obligation_ids") or [])
        touched |= set(f.get("tech_check_ids") or [])
    return touched


def write_framework_point_by_point_reports(
    run_dir: Path,
    framework_ids: list[str],
    findings: list[dict],
    *,
    report_mode: str = "touched",
    top_gaps: int = DEFAULT_FRAMEWORK_TOP_GAPS,
) -> list[dict]:
    """Emit per-framework point-by-point reports for modules with report_mode=point_by_point."""
    f_paths = _catalog_path_by_kind("framework")
    summaries: list[dict] = []
    mode = report_mode if report_mode in {"touched", "full"} else "touched"
    touched_ids = _touched_check_ids(findings, top_gaps=top_gaps) if mode == "touched" else None
    fw_dir = run_dir / "frameworks"
    fw_dir.mkdir(parents=True, exist_ok=True)

    for fid in framework_ids:
        rel = f_paths.get(fid)
        if not rel:
            continue
        mod_path = ROOT / rel
        if not mod_path.is_file():
            continue
        mod = json.loads(mod_path.read_text(encoding="utf-8"))
        if mod.get("report_mode") != "point_by_point":
            continue
        checks = mod.get("tech_checks") or []
        if not checks:
            continue
        rows = []
        counts = {
            "pass": 0,
            "fail": 0,
            "gap": 0,
            "suggested": 0,
            "not_evaluated": 0,
            "needs_manual": 0,
            "tooling_incomplete": 0,
            "other": 0,
            "omitted_untouched": 0,
        }
        for chk in checks:
            status = _finding_status_for_check(chk["id"], chk.get("control_id", ""), findings)
            if touched_ids is not None and chk["id"] not in touched_ids and status == "not_evaluated":
                counts["omitted_untouched"] += 1
                continue
            if status in counts:
                counts[status] += 1
            else:
                counts["other"] += 1
            rows.append(
                {
                    "id": chk["id"],
                    "control_id": chk.get("control_id"),
                    "domain": chk.get("domain"),
                    "title_es": chk.get("title_es"),
                    "title_en": chk.get("title_en"),
                    "summary_es": chk.get("summary_es"),
                    "summary_en": chk.get("summary_en"),
                    "citation": chk.get("citation"),
                    "evidence_kinds": chk.get("evidence_kinds"),
                    "verify_hints": chk.get("verify_hints") or [],
                    "status": status,
                }
            )
        payload = {
            "framework_id": fid,
            "display_name": mod.get("display_name"),
            "report_mode": "point_by_point",
            "framework_report_mode": mode,
            "disclaimer": DISCLAIMER,
            "tech_scope": bool(mod.get("tech_scope")),
            "total_checks_in_module": len(checks),
            "total_checks": len(rows),
            "counts": counts,
            "checks": rows,
            "out_of_scope_reminders": mod.get("out_of_scope_reminders") or [],
        }
        write_json(fw_dir / f"framework-{fid}.json", payload)

        rem = mod.get("out_of_scope_reminders") or []
        en_lines = _framework_md_lines(
            display_name=mod.get("display_name") or fid,
            fid=fid,
            rows=rows,
            counts=counts,
            reminders=rem,
            lang="en",
            selection_mode=mode,
            module_total=len(checks),
        )
        es_lines = _framework_md_lines(
            display_name=mod.get("display_name") or fid,
            fid=fid,
            rows=rows,
            counts=counts,
            reminders=rem,
            lang="es",
            selection_mode=mode,
            module_total=len(checks),
        )
        (fw_dir / f"framework-{fid}.md").write_text("\n".join(en_lines) + "\n", encoding="utf-8")
        (fw_dir / f"framework-{fid}.es.md").write_text("\n".join(es_lines) + "\n", encoding="utf-8")
        summaries.append(
            {
                "framework_id": fid,
                "total_checks": len(rows),
                "total_checks_in_module": len(checks),
                "framework_report_mode": mode,
                "counts": counts,
                "report_md": f"frameworks/framework-{fid}.md",
                "report_json": f"frameworks/framework-{fid}.json",
            }
        )
    return summaries


def _pick_lang(item: dict, field: str, lang: str) -> str:
    """Prefer language-specific field; fall back to the other locale, then empty."""
    primary = f"{field}_{lang}"
    fallback = f"{field}_es" if lang == "en" else f"{field}_en"
    return (item.get(primary) or item.get(fallback) or item.get(field) or "") if item else ""


def _framework_md_lines(
    *,
    display_name: str,
    fid: str,
    rows: list[dict],
    counts: dict,
    reminders: list,
    lang: str,
    selection_mode: str,
    module_total: int,
) -> list[str]:
    disclaimer = DISCLAIMER_ES if lang == "es" else DISCLAIMER
    omitted = counts.get("omitted_untouched", 0)
    if lang == "es":
        lines = [
            f"# Informe punto a punto — {display_name}",
            "",
            f"**Framework:** `{fid}`  ",
            f"**Modo:** `{selection_mode}` — listados {len(rows)} de {module_total} checks del módulo  ",
            "",
            f"> {disclaimer}",
            "",
            "## Conteos",
            f"- pass: {counts['pass']}",
            f"- fail: {counts['fail']}",
            f"- gap: {counts['gap']}",
            f"- suggested: {counts['suggested']}",
            f"- not_evaluated: {counts['not_evaluated']} — aún no hay hallazgo mapeado a este check",
            f"- omitted_untouched: {omitted} — omitidos en modo touched",
            "",
            "## Checks técnicos",
            "",
        ]
        labels = {
            "domain": "dominio",
            "verify": "qué verificar",
            "hints": "pistas",
            "citation": "cita",
            "oos": "## Fuera de alcance (certificación / gestión)",
            "no_rem": "- (sin recordatorios)",
        }
    else:
        lines = [
            f"# Point-by-point report — {display_name}",
            "",
            f"**Framework:** `{fid}`  ",
            f"**Mode:** `{selection_mode}` — listed {len(rows)} of {module_total} module checks  ",
            "",
            f"> {disclaimer}",
            "",
            "## Counts",
            f"- pass: {counts['pass']}",
            f"- fail: {counts['fail']}",
            f"- gap: {counts['gap']}",
            f"- suggested: {counts['suggested']}",
            f"- not_evaluated: {counts['not_evaluated']} — no finding mapped to this check yet",
            f"- omitted_untouched: {omitted} — omitted in touched mode",
            "",
            "## Technical checks",
            "",
        ]
        labels = {
            "domain": "domain",
            "verify": "what to verify",
            "hints": "hints",
            "citation": "citation",
            "oos": "## Out of scope (certification / management)",
            "no_rem": "- (no reminders)",
        }
    if not rows:
        lines.append(
            "- (no touched checks in this run — map `tech_check_ids` on findings or use `framework_report_mode: full`)"
            if lang == "en"
            else "- (sin checks tocados en este run — mapea `tech_check_ids` en findings o usa `framework_report_mode: full`)"
        )
        lines.append("")
    for r in rows:
        title = _pick_lang(r, "title", lang) or r["id"]
        lines.append(f"### [{r['status']}] {title}")
        lines.append(f"- **id:** `{r['id']}`")
        lines.append(f"- **control:** `{r.get('control_id')}`")
        if r.get("domain"):
            lines.append(f"- **{labels['domain']}:** {r['domain']}")
        lines.append(f"- **{labels['verify']}:** {_pick_lang(r, 'summary', lang)}")
        if r.get("verify_hints"):
            lines.append(f"- **{labels['hints']}:** " + "; ".join(r["verify_hints"]))
        lines.append(f"- **{labels['citation']}:** {r.get('citation')}")
        lines.append("")
    lines.append(labels["oos"])
    lines.append("")
    if reminders:
        for item in reminders:
            lines.append(
                f"- **{_pick_lang(item, 'title', lang)}** — "
                f"{_pick_lang(item, 'summary', lang)} "
                f"({item.get('citation', '')})"
            )
    else:
        lines.append(labels["no_rem"])
    lines.append("")
    return lines


def _count_findings(findings: list[dict], changes_count: int) -> dict[str, int]:
    def n(status: str) -> int:
        return sum(1 for f in findings if f.get("status") == status)

    return {
        "evaluated": len(findings),
        "pass": n("pass"),
        "fail": n("fail"),
        "gap": n("gap"),
        "not_collected": n("not_collected"),
        "tooling_incomplete": n("tooling_incomplete"),
        "needs_manual": n("needs_manual"),
        "skipped_by_user": n("skipped_by_user"),
        "not_applicable": n("not_applicable"),
        "suggested": n("suggested"),
        "applied": changes_count,
        "rejected": n("rejected_by_user"),
    }


def _finding_functional_text(f: dict) -> str:
    functional = f.get("functional")
    if isinstance(functional, dict):
        parts = [
            functional.get("implication") or "",
            functional.get("why_it_matters") or "",
            functional.get("risk") or f.get("risk") or "",
            functional.get("decision") or "",
        ]
        return " ".join(p for p in parts if p).strip()
    if isinstance(functional, str) and functional.strip():
        return functional.strip()
    return (f.get("summary") or "").strip()


def _finding_technical_block(f: dict, lang: str) -> list[str]:
    tech = f.get("technical") if isinstance(f.get("technical"), dict) else {}
    lines: list[str] = []
    obl = tech.get("obligation_ids") or f.get("obligation_ids") or []
    tci = tech.get("tech_check_ids") or f.get("tech_check_ids") or []
    ctrl = tech.get("control_ids") or f.get("control_ids") or []
    evid = tech.get("evidence_refs") or f.get("evidence_refs") or []
    rem = tech.get("remediation") or f.get("remediation_id") or ""
    if lang == "es":
        if obl:
            lines.append(f"- **obligaciones:** {', '.join(f'`{x}`' for x in obl)}")
        if tci:
            lines.append(f"- **tech_check_ids:** {', '.join(f'`{x}`' for x in tci)}")
        if ctrl:
            lines.append(f"- **controles:** {', '.join(f'`{x}`' for x in ctrl)}")
        if evid:
            lines.append(f"- **evidencia:** {', '.join(str(x) for x in evid)}")
        if rem:
            lines.append(f"- **remediación técnica:** {rem}")
    else:
        if obl:
            lines.append(f"- **obligations:** {', '.join(f'`{x}`' for x in obl)}")
        if tci:
            lines.append(f"- **tech_check_ids:** {', '.join(f'`{x}`' for x in tci)}")
        if ctrl:
            lines.append(f"- **controls:** {', '.join(f'`{x}`' for x in ctrl)}")
        if evid:
            lines.append(f"- **evidence:** {', '.join(str(x) for x in evid)}")
        if rem:
            lines.append(f"- **technical remediation:** {rem}")
    if not lines:
        lines.append("- (no technical detail recorded)" if lang == "en" else "- (sin detalle técnico registrado)")
    return lines


def _render_priority_findings_md(findings: list[dict], lang: str) -> str:
    """Short landing list: P0/P1 product fail/gap only; full detail lives in findings/ + JSON."""
    priority_ok = {"P0", "P1"}
    selected = [
        f
        for f in _priority_sorted_findings(findings)
        if str(f.get("priority") or "") in priority_ok
    ]
    if not selected:
        if lang == "es":
            return (
                "- (sin hallazgos P0/P1 fail/gap en este run — detalle completo en "
                "`findings/` y `compliance-report.json`)"
            )
        return (
            "- (no P0/P1 fail/gap findings in this run — full detail in "
            "`findings/` and `compliance-report.json`)"
        )
    lines: list[str] = []
    for f in selected:
        status = f.get("status") or "gap"
        title = f.get("title") or f.get("id") or "finding"
        priority = f.get("priority") or "P?"
        fid = f.get("id") or ""
        one = _finding_functional_text(f)
        if one and len(one) > 180:
            one = one[:177] + "…"
        detail = f" — {one}" if one else ""
        link = f" (`findings/` → `{fid}`)" if fid else " (`findings/`)"
        lines.append(f"- **{priority}** [{status}] {title}{detail}{link}")
    if lang == "es":
        lines.append(
            "\nDetalle funcional/técnico de todos los hallazgos: carpeta `findings/` "
            "y `compliance-report.json`."
        )
    else:
        lines.append(
            "\nFull functional/technical detail for all findings: `findings/` "
            "and `compliance-report.json`."
        )
    return "\n".join(lines)


def _priority_sorted_findings(findings: list[dict]) -> list[dict]:
    order = {"P0": 0, "P1": 1, "P2": 2}
    status_rank = {"fail": 0, "gap": 1, "suggested": 2}

    def key(f: dict) -> tuple:
        return (
            order.get(str(f.get("priority") or "P2"), 9),
            status_rank.get(str(f.get("status") or ""), 9),
            f.get("id") or "",
        )

    return sorted(
        (f for f in findings if f.get("status") in {"fail", "gap", "suggested"}),
        key=key,
    )


def catalog_review_status_summary(
    module_ids: list[str], framework_ids: list[str] | None = None
) -> dict:
    """Aggregate review_status for selected catalog entries (visible in reports)."""
    catalog_path = ROOT / "registry" / "catalog.json"
    by_id: dict[str, dict] = {}
    if catalog_path.is_file():
        catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
        for entry in catalog.get("entries") or []:
            eid = entry.get("id")
            if eid:
                by_id[str(eid)] = entry
    selected = list(module_ids or []) + list(framework_ids or [])
    statuses: dict[str, int] = {}
    details: list[dict] = []
    for mid in selected:
        entry = by_id.get(mid) or {}
        st = str(entry.get("review_status") or "unknown")
        statuses[st] = statuses.get(st, 0) + 1
        details.append(
            {
                "id": mid,
                "display_name": entry.get("display_name") or mid,
                "review_status": st,
                "kind": entry.get("kind"),
            }
        )
    unverified = statuses.get("unverified", 0)
    total = len(details)
    return {
        "selected_total": total,
        "by_status": statuses,
        "unverified_count": unverified,
        "all_unverified": total > 0 and unverified == total,
        "entries": details,
        "disclaimer": (
            "Catalog modules are research stubs (review_status=unverified unless marked otherwise). "
            "Not legal advice. Verify cited articles against the official text before publication."
        ),
        "disclaimer_es": (
            "Los módulos del catálogo son stubs de investigación (review_status=unverified salvo marca "
            "en contrario). No es asesoría legal. Cotejar artículos citados con el texto oficial "
            "antes de publicar."
        ),
    }


def finalize_report(run_dir: Path) -> None:
    run_dir = Path(run_dir)
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    findings_idx = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8"))
    rem_idx = json.loads((run_dir / "remediations" / "index.json").read_text(encoding="utf-8"))
    changes_idx = json.loads((run_dir / "changes" / "index.json").read_text(encoding="utf-8"))

    findings = findings_idx.get("items", [])
    changes_items = changes_idx.get("items", [])
    counts = _count_findings(findings, len(changes_items))
    framework_ids = manifest.get("frameworks") or []
    fw_mode = manifest.get("framework_report_mode") or "touched"
    catalog_status = catalog_review_status_summary(manifest.get("modules") or [], framework_ids)
    manifest["catalog_review_status"] = catalog_status
    write_json(run_dir / "manifest.json", manifest)
    reminders = load_out_of_scope_reminders(manifest.get("modules") or [], framework_ids)
    (run_dir / "frameworks").mkdir(parents=True, exist_ok=True)
    framework_reports = write_framework_point_by_point_reports(
        run_dir, framework_ids, findings, report_mode=fw_mode
    )

    tooling_findings = [f for f in findings if f.get("status") in NON_PRODUCT_STATUSES]
    product_findings = [f for f in findings if f.get("status") not in NON_PRODUCT_STATUSES]
    top_priorities = _priority_sorted_findings(product_findings)[:8]

    report = {
        "run_id": manifest["run_id"],
        "mode": manifest["mode"],
        "modules": manifest.get("modules", []),
        "frameworks": framework_ids,
        "framework_report_mode": fw_mode,
        "disclaimer": DISCLAIMER,
        "disclaimer_es": DISCLAIMER_ES,
        "catalog_review_status": catalog_status,
        "report_locale": manifest.get("report_locale"),
        "user_facing_report": manifest.get("user_facing_report"),
        "findings": findings,
        "evidence_summary": [],
        "risks": [
            f.get("risk") or (f.get("functional") or {}).get("risk")
            for f in findings
            if f.get("risk") or (isinstance(f.get("functional"), dict) and f["functional"].get("risk"))
        ],
        "remediations": rem_idx.get("items", []),
        "changes": changes_items,
        "out_of_scope_reminders": reminders,
        "framework_point_by_point": framework_reports,
        "counts": counts,
        "index": {
            "findings": "findings/",
            "frameworks": "frameworks/",
            "code": "code/",
            "platforms": "platforms/",
            "intake": "intake/",
            "manifest": "manifest.json",
            "scope": "scope.md",
        },
    }
    write_json(run_dir / "compliance-report.json", report)

    rem_lines = (
        "\n".join(f"- {r.get('id')}: {r.get('title', '')}" for r in rem_idx.get("items", []))
        or None
    )
    fw_lines = (
        "\n".join(
            f"- **{fr['framework_id']}**: {fr['total_checks']} listed / "
            f"{fr.get('total_checks_in_module', fr['total_checks'])} in module → `{fr['report_md']}` "
            f"(pass={fr['counts'].get('pass', 0)}, fail={fr['counts'].get('fail', 0)}, "
            f"gap={fr['counts'].get('gap', 0)}, omitted={fr['counts'].get('omitted_untouched', 0)})"
            for fr in framework_reports
        )
        or None
    )

    def _exec_summary(lang: str) -> str:
        tops = top_priorities
        if lang == "es":
            if not tops:
                top_block = "- (sin prioridades de producto fail/gap en este run)"
            else:
                top_block = "\n".join(
                    f"- **{f.get('priority') or 'P?'}** [{f.get('status')}] {f.get('title')}"
                    for f in tops
                )
            tooling_n = (
                counts["not_collected"]
                + counts["tooling_incomplete"]
                + counts["needs_manual"]
                + counts["skipped_by_user"]
            )
            return (
                f"- Hallazgos de producto: pass={counts['pass']}, fail={counts['fail']}, gap={counts['gap']}\n"
                f"- Limitaciones / no recolectado: {tooling_n} "
                f"(not_collected={counts['not_collected']}, tooling_incomplete={counts['tooling_incomplete']}, "
                f"needs_manual={counts['needs_manual']}, skipped_by_user={counts['skipped_by_user']})\n"
                f"- Prioridades:\n{top_block}"
            )
        if not tops:
            top_block = "- (no product fail/gap priorities in this run)"
        else:
            top_block = "\n".join(
                f"- **{f.get('priority') or 'P?'}** [{f.get('status')}] {f.get('title')}"
                for f in tops
            )
        tooling_n = (
            counts["not_collected"]
            + counts["tooling_incomplete"]
            + counts["needs_manual"]
            + counts["skipped_by_user"]
        )
        return (
            f"- Product findings: pass={counts['pass']}, fail={counts['fail']}, gap={counts['gap']}\n"
            f"- Tooling / not collected: {tooling_n} "
            f"(not_collected={counts['not_collected']}, tooling_incomplete={counts['tooling_incomplete']}, "
            f"needs_manual={counts['needs_manual']}, skipped_by_user={counts['skipped_by_user']})\n"
            f"- Priorities:\n{top_block}"
        )

    def _index_md(lang: str) -> str:
        if lang == "es":
            return """## Índice del run
- [Hallazgos](findings/)
- [Frameworks](frameworks/)
- [Código / inventario](code/)
- [Plataformas](platforms/)
- [Cuestionario inicial](intake/)
- [Manifest](manifest.json) · [Alcance](scope.md)
"""
        return """## Run index
- [Findings](findings/)
- [Frameworks](frameworks/)
- [Code / inventory](code/)
- [Platforms](platforms/)
- [Initial questionnaire](intake/)
- [Manifest](manifest.json) · [Scope](scope.md)
"""

    def _compliance_md(lang: str) -> str:
        findings_md = _render_priority_findings_md(product_findings, lang)
        risks_raw = report["risks"]
        risks_lines = "\n".join(f"- {r}" for r in risks_raw if r) or None
        disclaimer = DISCLAIMER_ES if lang == "es" else DISCLAIMER
        tooling_short = (
            "\n".join(
                f"- [{f.get('status')}] {f.get('title')}"
                for f in tooling_findings[:25]
            )
            or None
        )
        if lang == "es":
            changes_section = (
                "\n".join(f"- {c.get('id')}: {c.get('summary', '')}" for c in changes_items)
                or "- Ningún cambio aplicado"
            )
            if reminders:
                reminders_section = "\n".join(
                    f"- **{_pick_lang(r, 'title', 'es') or r.get('id')}** — "
                    f"{_pick_lang(r, 'summary', 'es')} "
                    f"({r.get('citation', 'ver módulo')})"
                    for r in reminders
                )
            else:
                reminders_section = (
                    "- (sin recordatorios de jurisdicción en este run; "
                    "los de frameworks están en `frameworks/`)"
                )
            tooling_section = tooling_short or (
                "- (ninguna limitación de tooling / skip registrada como finding)"
            )
            if len(tooling_findings) > 25:
                tooling_section += f"\n- … y {len(tooling_findings) - 25} más (ver JSON / findings)"
            cat_line = (
                f"**Catálogo:** {catalog_status['unverified_count']}/{catalog_status['selected_total']} "
                f"módulos seleccionados con `review_status: unverified` — {catalog_status['disclaimer_es']}"
            )
            return f"""# Informe de cumplimiento

**Run:** {manifest['run_id']}  
**Modo:** {manifest['mode']}  
**Frameworks report mode:** `{fw_mode}`

> {disclaimer}

> {cat_line}

## Resumen ejecutivo
{_exec_summary('es')}

{_index_md('es')}
## Hallazgos prioritarios (P0/P1)
{findings_md}

## Limitaciones del tooling / no recolectado
Estos ítems **no son gaps de producto** ({len(tooling_findings)} en total):
{tooling_section}

## Evidencias
- Ver carpetas `code/`, `platforms/` y el cuestionario inicial (`intake/`) de este run.

## Riesgos
{risks_lines or '- (sin riesgos registrados)'}

## Remediaciones
{rem_lines or '- (sin remediaciones)'}

## Cambios aceptados / aplicados
{changes_section}

## Conteos
- evaluados: {counts['evaluated']}
- pass: {counts['pass']} — evidencia razonable del control
- fail: {counts['fail']} — evidencia en contra del control
- gap: {counts['gap']} — falta evidencia de producto (no es sanción)
- not_collected: {counts['not_collected']} — no se recolectó
- tooling_incomplete: {counts['tooling_incomplete']} — limitación del motor
- needs_manual: {counts['needs_manual']} — follow-up humano
- skipped_by_user: {counts['skipped_by_user']} — omitido a propósito
- not_applicable: {counts.get('not_applicable', 0)} — no aplica al stack observado
- suggested: {counts['suggested']} — remediación propuesta, sin aplicar
- applied: {counts['applied']} — cambio ejecutado en este run
- rejected: {counts['rejected']} — cambio rechazado por el usuario

## Recordatorios fuera de alcance (jurisdicción)
Solo módulos de **ley local** en este landing. Recordatorios de frameworks → `frameworks/`. No son hallazgos de código:

{reminders_section}

## Informes punto a punto (frameworks)
{fw_lines or '- (ningún framework con report_mode=point_by_point en este run)'}

## Cómo leer este informe
- Es un artefacto de **investigación técnica**, no asesoría legal ni certificación ISO/SOC/STAR.
- Landing corto: P0/P1 aquí; detalle en `findings/` y `compliance-report.json`; frameworks en `frameworks/`.
- `tooling_incomplete` / `skipped_by_user` / `not_collected` / `not_applicable` no son fallos de producto.
"""
        changes_section = (
            "\n".join(f"- {c.get('id')}: {c.get('summary', '')}" for c in changes_items)
            or "- No changes applied"
        )
        if reminders:
            reminders_section = "\n".join(
                f"- **{_pick_lang(r, 'title', 'en') or r.get('id')}** — "
                f"{_pick_lang(r, 'summary', 'en')} "
                f"({r.get('citation', 'see module')})"
                for r in reminders
            )
        else:
            reminders_section = (
                "- (no jurisdiction out-of-scope reminders in this run; "
                "framework reminders live under `frameworks/`)"
            )
        tooling_section = tooling_short or "- (no tooling / skip findings recorded)"
        if len(tooling_findings) > 25:
            tooling_section += f"\n- … and {len(tooling_findings) - 25} more (see JSON / findings)"
        cat_line = (
            f"**Catalog:** {catalog_status['unverified_count']}/{catalog_status['selected_total']} "
            f"selected modules with `review_status: unverified` — {catalog_status['disclaimer']}"
        )
        return f"""# Compliance report

**Run:** {manifest['run_id']}  
**Mode:** {manifest['mode']}  
**Frameworks report mode:** `{fw_mode}`

> {disclaimer}

> {cat_line}

## Executive summary
{_exec_summary('en')}

{_index_md('en')}
## Priority findings (P0/P1)
{findings_md}

## Tooling limits / not collected
These items are **not product gaps** ({len(tooling_findings)} total):
{tooling_section}

## Evidence
- See this run's `code/`, `platforms/`, and initial questionnaire (`intake/`) folders.

## Risks
{risks_lines or '- (no risks recorded)'}

## Remediations
{rem_lines or '- (no remediations)'}

## Accepted / applied changes
{changes_section}

## Counts
- evaluated: {counts['evaluated']}
- pass: {counts['pass']} — reasonable evidence for the control
- fail: {counts['fail']} — evidence against the control
- gap: {counts['gap']} — missing product evidence (not a sanction)
- not_collected: {counts['not_collected']} — not collected
- tooling_incomplete: {counts['tooling_incomplete']} — engine limitation
- needs_manual: {counts['needs_manual']} — human follow-up
- skipped_by_user: {counts['skipped_by_user']} — intentionally skipped
- not_applicable: {counts.get('not_applicable', 0)} — not applicable to observed stack
- suggested: {counts['suggested']} — proposed remediation, not applied
- applied: {counts['applied']} — change executed in this run
- rejected: {counts['rejected']} — change rejected by the user

## Out-of-scope reminders (jurisdiction)
**Jurisdiction modules only** on this landing. Framework reminders → `frameworks/`. Not code findings:

{reminders_section}

## Point-by-point framework reports
{fw_lines or '- (no framework with report_mode=point_by_point in this run)'}

## How to read this report
- This is a **technical investigation** artifact, not legal advice or ISO/SOC/STAR certification.
- Short landing: P0/P1 here; detail in `findings/` and `compliance-report.json`; frameworks under `frameworks/`.
- `tooling_incomplete` / `skipped_by_user` / `not_collected` / `not_applicable` are not product failures.
"""

    (run_dir / "compliance-report.md").write_text(_compliance_md("en"), encoding="utf-8")
    (run_dir / "compliance-report.es.md").write_text(_compliance_md("es"), encoding="utf-8")

    # Integrity checksums must include the report files written above.
    lines = []
    for path in sorted(run_dir.rglob("*")):
        if path.is_file() and path.name != "checksums.sha256":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            rel = path.relative_to(run_dir).as_posix()
            lines.append(f"{digest}  {rel}")
    (run_dir / "integrity").mkdir(parents=True, exist_ok=True)
    (run_dir / "integrity" / "checksums.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _privacy_inventory_script() -> Path:
    primary = ROOT / "skills" / "global-privacy-compliance-auditor" / "scripts" / "privacy_inventory.py"
    if primary.is_file():
        return primary
    alt = ROOT / "scripts" / "privacy_inventory.py"
    return alt if alt.is_file() else primary


def sample_fixture_root() -> Path:
    """Synthetic fixture used by ``demo`` and the published example audit run."""
    return ROOT / "tests" / "fixtures" / "sample_repo"


def write_demo_platform_stub(run_dir: Path, *, platform_id: str = "cloudflare") -> None:
    """Record platform evidence as not_collected — must never become a product gap."""
    plat = run_dir / "platforms" / platform_id
    plat.mkdir(parents=True, exist_ok=True)
    write_json(
        plat / "summary.json",
        {
            "platform": platform_id,
            "collector_status": "not_collected",
            "note": (
                "Demo / sample run: no live CLI/MCP session. "
                "Statuses not_collected / skipped_by_user are not product gaps."
            ),
            "statuses": {
                "access-review": "not_collected",
                "encryption-at-rest": "not_collected",
            },
            "checks": {
                "access-review": {
                    "status": "not_collected",
                    "note": "CLI/MCP session not present in demo",
                },
                "encryption-at-rest": {
                    "status": "not_collected",
                    "note": "CLI/MCP session not present in demo",
                },
            },
        },
    )
    write_json(
        plat / "mcp-deepen.json",
        {
            "platform": platform_id,
            "status": "connector_missing",
            "reason": "demo_no_session",
            "note": "Access OK is not coverage; deepen only when a session exists.",
        },
    )


def run_demo(
    *,
    target: Path | None = None,
    out: Path | None = None,
    run_id: str | None = None,
    code_root: Path | None = None,
) -> Path:
    """Build a didactic demo run from the synthetic sample fixture via the real pipeline.

    Gaps (if any) come only from deterministic ``control_missing`` rules on fixture
    signals — never from ``not_collected`` platform evidence.
    """
    fixture = (code_root or sample_fixture_root()).expanduser().resolve()
    if not fixture.is_dir():
        raise FileNotFoundError(f"Demo fixture not found: {fixture}")

    if out is not None:
        run_dir = Path(out).expanduser().resolve()
        run_dir.mkdir(parents=True, exist_ok=True)
        for sub in [
            "intake",
            "normative",
            "code",
            "code/evaluations",
            "platforms",
            "findings",
            "remediations",
            "changes",
            "frameworks",
            "integrity",
        ]:
            (run_dir / sub).mkdir(parents=True, exist_ok=True)
        rid = run_id or run_dir.name
        write_json(
            run_dir / "manifest.json",
            {
                "run_id": rid,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "mode": "combined",
                "modules": ["eu-gdpr"],
                "frameworks": ["iso27701", "iso27001", "nist-pf", "asvs"],
                "framework_report_mode": "touched",
                "work_scope": "read_audit",
                "environment": "demo",
                "disclaimer": DISCLAIMER,
                "report_locale": "en",
                "user_facing_report": None,
                "demo": {
                    "fixture": "tests/fixtures/sample_repo",
                    "note": (
                        "Synthetic identifiers only. Catalog modules are unverified "
                        "research aids — not legal advice or official validation."
                    ),
                },
            },
        )
        (run_dir / "scope.md").write_text(
            (
                "# Scope\n\n"
                "- mode: combined\n"
                "- modules: eu-gdpr (European Union — GDPR; catalog review_status=unverified)\n"
                "- frameworks: iso27701, iso27001, nist-pf, asvs\n"
                "- framework_report_mode: touched\n"
                "- environment: demo\n"
                "- code_root: tests/fixtures/sample_repo (synthetic)\n"
                "- platform evidence: not_collected stubs (not product gaps)\n"
            ),
            encoding="utf-8",
        )
        write_json(
            run_dir / "intake" / "module_selection.json",
            {
                "mode": "combined",
                "modules": ["eu-gdpr"],
                "frameworks": ["iso27701", "iso27001", "nist-pf", "asvs"],
                "requested_missing_modules": [],
                "optional_all": False,
                "framework_report_mode": "touched",
                "report_locale": "en",
                "answers": {
                    "processes_personal_data": "unknown",
                    "retention_policy_documented": None,
                    "rights_channel_exists": None,
                    "marketing_tracking": True,
                    "note": "Synthetic demo intake; unknown/None must not inflate product gaps alone.",
                },
            },
        )
        write_json(run_dir / "changes" / "index.json", {"items": []})
        write_json(run_dir / "findings" / "index.json", {"items": []})
        write_json(run_dir / "remediations" / "index.json", {"items": []})
    else:
        run_dir = init_run(
            "combined",
            ["eu-gdpr"],
            ["iso27701", "iso27001", "nist-pf", "asvs"],
            "read_audit",
            "demo",
            target=target,
            out=None,
            framework_report_mode="touched",
            report_locale="en",
        )
        if run_id:
            # init_run already chose an id; keep filesystem name as source of truth.
            pass
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        manifest["demo"] = {
            "fixture": "tests/fixtures/sample_repo",
            "note": (
                "Synthetic identifiers only. Catalog modules are unverified "
                "research aids — not legal advice or official validation."
            ),
        }
        write_json(run_dir / "manifest.json", manifest)
        intake = json.loads((run_dir / "intake" / "module_selection.json").read_text(encoding="utf-8"))
        intake["answers"] = {
            "processes_personal_data": "unknown",
            "retention_policy_documented": None,
            "rights_channel_exists": None,
            "marketing_tracking": True,
            "note": "Synthetic demo intake; unknown/None must not inflate product gaps alone.",
        }
        write_json(run_dir / "intake" / "module_selection.json", intake)
        (run_dir / "scope.md").write_text(
            (
                "# Scope\n\n"
                "- mode: combined\n"
                "- modules: eu-gdpr (European Union — GDPR; catalog review_status=unverified)\n"
                "- frameworks: iso27701, iso27001, nist-pf, asvs\n"
                "- framework_report_mode: touched\n"
                "- environment: demo\n"
                "- code_root: tests/fixtures/sample_repo (synthetic)\n"
                "- platform evidence: not_collected stubs (not product gaps)\n"
            ),
            encoding="utf-8",
        )

    inv_script = _privacy_inventory_script()
    inv_out = run_dir / "code" / "privacy_inventory.json"
    if not inv_script.is_file():
        raise FileNotFoundError(f"privacy_inventory.py not found at {inv_script}")
    inv_proc = subprocess.run(
        [sys.executable, str(inv_script), "--root", str(fixture), "--output", str(inv_out)],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(ROOT),
    )
    if inv_proc.returncode != 0:
        raise RuntimeError(f"privacy_inventory failed: {inv_proc.stderr or inv_proc.stdout}")

    write_demo_platform_stub(run_dir)

    eval_script = ROOT / "scripts" / "evaluate_obligations.py"
    eval_proc = subprocess.run(
        [
            sys.executable,
            str(eval_script),
            "--run-dir",
            str(run_dir),
            "--inventory",
            str(inv_out),
            "--no-merge",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(ROOT),
    )
    if eval_proc.returncode != 0:
        raise RuntimeError(f"evaluate_obligations failed: {eval_proc.stderr or eval_proc.stdout}")

    # Guardrail: never promote not_collected platform stubs into product gaps.
    findings = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8")).get(
        "items"
    ) or []
    for finding in findings:
        status = finding.get("status")
        evid = " ".join(str(x) for x in (finding.get("evidence_refs") or []))
        title = str(finding.get("title") or "")
        summary = str(finding.get("summary") or "")
        if status in PRODUCT_GAP_STATUSES and (
            "not_collected" in evid.lower()
            or "not_collected" in title.lower()
            or "not collected" in summary.lower()
        ):
            raise RuntimeError(
                f"Demo produced product {status} from not_collected evidence: {finding.get('id')}"
            )

    finalize_report(run_dir)
    return run_dir


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Create and finalize privacy-audit runs under the audited repository "
            f"(default <target>/{DEFAULT_RUNS_DIRNAME}/<run_id>/)."
        )
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--mode", required=True, choices=["jurisdiction", "global_standards", "combined"])
    p_init.add_argument(
        "--modules",
        "--jurisdictions",
        dest="modules",
        default="",
        help="Comma-separated jurisdiction module ids (--jurisdictions is an alias)",
    )
    p_init.add_argument("--frameworks", default="")
    p_init.add_argument("--scope", default="read_audit")
    p_init.add_argument("--environment", default="dev")
    p_init.add_argument(
        "--framework-report-mode",
        default="touched",
        choices=["touched", "full"],
        help="touched=only mapped checks (+ top gaps); full=entire tech_checks list",
    )
    p_init.add_argument(
        "--report-locale",
        default=None,
        help=(
            "Chat/user-facing locale (e.g. en, es, pt-BR, fr). "
            "Stored on manifest; MD baselines from finalize remain en+es."
        ),
    )
    p_init.add_argument(
        "--target",
        default=None,
        help="Audited repository root (default: cwd). Ignored when --out is set.",
    )
    p_init.add_argument(
        "--out",
        default=None,
        help=f"Exact run directory. Default: <target>/{DEFAULT_RUNS_DIRNAME}/<run_id>/",
    )

    p_fin = sub.add_parser("finalize")
    p_fin.add_argument("--run-dir", required=True)

    p_demo = sub.add_parser(
        "demo",
        help=(
            "Run the real inventory+evaluate pipeline on tests/fixtures/sample_repo. "
            "Platform stubs stay not_collected (never promoted to product gap)."
        ),
    )
    p_demo.add_argument(
        "--target",
        default=None,
        help="Where to write the demo run (default: cwd/privacy-audit/<run_id>/).",
    )
    p_demo.add_argument("--out", default=None, help="Exact demo run directory.")

    args = parser.parse_args()
    if args.cmd == "init":
        target = Path(args.target) if args.target else None
        out = Path(args.out) if args.out else None
        run_dir = init_run(
            args.mode,
            [m for m in args.modules.split(",") if m],
            [f for f in args.frameworks.split(",") if f],
            args.scope,
            args.environment,
            target=target,
            out=out,
            framework_report_mode=args.framework_report_mode,
            report_locale=args.report_locale,
        )
        print(run_dir)
        return 0
    if args.cmd == "finalize":
        finalize_report(Path(args.run_dir))
        print(Path(args.run_dir) / "compliance-report.md")
        return 0
    if args.cmd == "demo":
        target = Path(args.target) if args.target else None
        out = Path(args.out) if args.out else None
        run_dir = run_demo(target=target, out=out)
        print(run_dir)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
