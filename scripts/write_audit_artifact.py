#!/usr/bin/env python3
"""Helpers to create audit-run directories and compliance reports."""

from __future__ import annotations

import argparse
import hashlib
import json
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
        "report",
        "integrity",
    ]:
        (run_dir / sub).mkdir(parents=True, exist_ok=True)

    manifest = {
        "run_id": run_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "modules": modules,
        "frameworks": frameworks,
        "work_scope": scope,
        "environment": environment,
        "disclaimer": DISCLAIMER,
    }
    write_json(run_dir / "manifest.json", manifest)
    (run_dir / "scope.md").write_text(
        f"# Scope\n\n- mode: {mode}\n- modules: {', '.join(modules) or 'none'}\n"
        f"- frameworks: {', '.join(frameworks) or 'none'}\n- environment: {environment}\n",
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
    """Collect out_of_scope_reminders from jurisdiction and framework modules in the run."""
    reminders: list[dict] = []
    seen: set[str] = set()
    sources: list[tuple[str, str, str]] = []
    j_paths = _catalog_path_by_kind("jurisdiction")
    f_paths = _catalog_path_by_kind("framework")
    for mid in module_ids:
        if mid in j_paths:
            sources.append((mid, "jurisdiction", j_paths[mid]))
    for fid in framework_ids or []:
        if fid in f_paths:
            sources.append((fid, "framework", f_paths[fid]))
    for mid, _kind, rel in sources:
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
    del control_id  # kept for call-site clarity / future weighted matching
    matched = []
    for f in findings:
        ids = set(f.get("obligation_ids") or []) | set(f.get("tech_check_ids") or [])
        if check_id in ids:
            matched.append(f)
    if not matched:
        return "not_evaluated"
    # Prefer fail > gap > suggested > pass
    priority = ["fail", "gap", "not_collected", "suggested", "rejected_by_user", "pass", "applied"]
    statuses = [m.get("status") or "gap" for m in matched]
    for p in priority:
        if p in statuses:
            return "gap" if p == "not_collected" else p
    return statuses[0]


def write_framework_point_by_point_reports(run_dir: Path, framework_ids: list[str], findings: list[dict]) -> list[dict]:
    """Emit per-framework point-by-point reports for modules with report_mode=point_by_point."""
    f_paths = _catalog_path_by_kind("framework")
    summaries: list[dict] = []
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
        counts = {"pass": 0, "fail": 0, "gap": 0, "suggested": 0, "not_evaluated": 0, "other": 0}
        for chk in checks:
            status = _finding_status_for_check(chk["id"], chk.get("control_id", ""), findings)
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
            "disclaimer": DISCLAIMER,
            "tech_scope": bool(mod.get("tech_scope")),
            "total_checks": len(rows),
            "counts": counts,
            "checks": rows,
            "out_of_scope_reminders": mod.get("out_of_scope_reminders") or [],
        }
        write_json(run_dir / "report" / f"framework-{fid}.json", payload)

        rem = mod.get("out_of_scope_reminders") or []
        en_lines = _framework_md_lines(
            display_name=mod.get("display_name") or fid,
            fid=fid,
            rows=rows,
            counts=counts,
            reminders=rem,
            lang="en",
        )
        es_lines = _framework_md_lines(
            display_name=mod.get("display_name") or fid,
            fid=fid,
            rows=rows,
            counts=counts,
            reminders=rem,
            lang="es",
        )
        (run_dir / "report" / f"framework-{fid}.md").write_text("\n".join(en_lines) + "\n", encoding="utf-8")
        (run_dir / "report" / f"framework-{fid}.es.md").write_text("\n".join(es_lines) + "\n", encoding="utf-8")
        summaries.append(
            {
                "framework_id": fid,
                "total_checks": len(rows),
                "counts": counts,
                "report_md": f"report/framework-{fid}.md",
                "report_json": f"report/framework-{fid}.json",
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
) -> list[str]:
    if lang == "es":
        lines = [
            f"# Informe punto a punto — {display_name}",
            "",
            f"**Framework:** `{fid}`  ",
            f"**Checks:** {len(rows)}  ",
            "",
            f"> {DISCLAIMER}",
            "",
            "## Conteos",
            f"- pass: {counts['pass']}",
            f"- fail: {counts['fail']}",
            f"- gap: {counts['gap']}",
            f"- suggested: {counts['suggested']}",
            f"- not_evaluated: {counts['not_evaluated']} — aún no hay hallazgo mapeado a este check",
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
            f"**Checks:** {len(rows)}  ",
            "",
            f"> {DISCLAIMER}",
            "",
            "## Counts",
            f"- pass: {counts['pass']}",
            f"- fail: {counts['fail']}",
            f"- gap: {counts['gap']}",
            f"- suggested: {counts['suggested']}",
            f"- not_evaluated: {counts['not_evaluated']} — no finding mapped to this check yet",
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


def finalize_report(run_dir: Path) -> None:
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    findings_idx = json.loads((run_dir / "findings" / "index.json").read_text(encoding="utf-8"))
    rem_idx = json.loads((run_dir / "remediations" / "index.json").read_text(encoding="utf-8"))
    changes_idx = json.loads((run_dir / "changes" / "index.json").read_text(encoding="utf-8"))

    findings = findings_idx.get("items", [])
    counts = {
        "evaluated": len(findings),
        "pass": sum(1 for f in findings if f.get("status") == "pass"),
        "fail": sum(1 for f in findings if f.get("status") == "fail"),
        "gap": sum(1 for f in findings if f.get("status") in {"gap", "not_collected"}),
        "suggested": sum(1 for f in findings if f.get("status") == "suggested"),
        "applied": len(changes_idx.get("items", [])),
        "rejected": sum(1 for f in findings if f.get("status") == "rejected_by_user"),
    }
    framework_ids = manifest.get("frameworks") or []
    reminders = load_out_of_scope_reminders(manifest.get("modules") or [], framework_ids)
    framework_reports = write_framework_point_by_point_reports(run_dir, framework_ids, findings)
    report = {
        "run_id": manifest["run_id"],
        "mode": manifest["mode"],
        "modules": manifest.get("modules", []),
        "frameworks": framework_ids,
        "disclaimer": DISCLAIMER,
        "findings": findings,
        "evidence_summary": [],
        "risks": [f.get("risk") for f in findings if f.get("risk")],
        "remediations": rem_idx.get("items", []),
        "changes": changes_idx.get("items", []),
        "out_of_scope_reminders": reminders,
        "framework_point_by_point": framework_reports,
        "counts": counts,
    }
    write_json(run_dir / "report" / "compliance-report.json", report)

    findings_lines = (
        "\n".join(f"- [{f.get('status')}] {f.get('title')}" for f in findings)
        or None
    )
    risks_lines = "\n".join(f"- {r}" for r in report["risks"]) or None
    rem_lines = (
        "\n".join(f"- {r.get('id')}: {r.get('title', '')}" for r in rem_idx.get("items", []))
        or None
    )
    fw_lines = (
        "\n".join(
            f"- **{fr['framework_id']}**: {fr['total_checks']} checks → `{fr['report_md']}` "
            f"(pass={fr['counts'].get('pass', 0)}, fail={fr['counts'].get('fail', 0)}, "
            f"gap={fr['counts'].get('gap', 0)}, not_evaluated={fr['counts'].get('not_evaluated', 0)})"
            for fr in framework_reports
        )
        or None
    )
    changes_items = changes_idx.get("items", [])

    def _compliance_md(lang: str) -> str:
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
                    "- (sin recordatorios fuera de alcance en los módulos cargados; "
                    "si el módulo es solo técnico, confirma temas de gestión/físico con legal/compliance)"
                )
            return f"""# Informe de cumplimiento

**Run:** {manifest['run_id']}  
**Modo:** {manifest['mode']}

> {DISCLAIMER}

## Hallazgos
{findings_lines or '- (sin hallazgos registrados)'}

## Evidencias
- Ver carpetas `code/`, `platforms/`, `intake/` de este run.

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
- gap/not_collected: {counts['gap']} — falta evidencia o no se recolectó (no es sanción)
- suggested: {counts['suggested']} — remediación propuesta, sin aplicar
- applied: {counts['applied']} — cambio ejecutado en este run
- rejected: {counts['rejected']} — cambio rechazado por el usuario

## Recordatorios fuera de alcance (no olvidar)
Estos temas **no se evaluaron** en este run técnico. Son recomendaciones de seguimiento (gestión / físico / trámites / certificación formal), no hallazgos de código:

{reminders_section}

## Informes punto a punto (frameworks / certificaciones-guidance)
{fw_lines or '- (ningún framework con report_mode=point_by_point en este run)'}

## Cómo leer este informe
- Es un artefacto de **investigación técnica**, no asesoría legal ni certificación ISO/SOC/STAR.
- Los hallazgos cubren las obligaciones/checks del módulo cargado y la evidencia disponible; un conteo bajo no implica “norma completa revisada” si el módulo o el alcance del run son parciales.
- Los informes `framework-*.md` detallan **cada check técnico** del estándar seleccionado (readiness), no un certificado.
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
                "- (no out-of-scope reminders in loaded modules; "
                "if the module is tech-only, confirm management/physical topics with legal/compliance)"
            )
        return f"""# Compliance report

**Run:** {manifest['run_id']}  
**Mode:** {manifest['mode']}

> {DISCLAIMER}

## Findings
{findings_lines or '- (no findings recorded)'}

## Evidence
- See this run's `code/`, `platforms/`, and `intake/` folders.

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
- gap/not_collected: {counts['gap']} — missing or not collected evidence (not a sanction)
- suggested: {counts['suggested']} — proposed remediation, not applied
- applied: {counts['applied']} — change executed in this run
- rejected: {counts['rejected']} — change rejected by the user

## Out-of-scope reminders (do not forget)
These topics were **not evaluated** in this technical run. They are follow-up recommendations (management / physical / filings / formal certification), not code findings:

{reminders_section}

## Point-by-point framework reports
{fw_lines or '- (no framework with report_mode=point_by_point in this run)'}

## How to read this report
- This is a **technical investigation** artifact, not legal advice or ISO/SOC/STAR certification.
- Findings cover loaded module obligations/checks and available evidence; a low count does not mean “full standard reviewed” if the module or run scope is partial.
- `framework-*.md` reports list **every technical check** for the selected standard (readiness), not a certificate.
"""

    (run_dir / "report" / "compliance-report.md").write_text(_compliance_md("en"), encoding="utf-8")
    (run_dir / "report" / "compliance-report.es.md").write_text(_compliance_md("es"), encoding="utf-8")

    # checksums
    lines = []
    for path in sorted(run_dir.rglob("*")):
        if path.is_file() and path.name != "checksums.sha256":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            rel = path.relative_to(run_dir).as_posix()
            lines.append(f"{digest}  {rel}")
    (run_dir / "integrity" / "checksums.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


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
    p_init.add_argument("--modules", default="")
    p_init.add_argument("--frameworks", default="")
    p_init.add_argument("--scope", default="read_audit")
    p_init.add_argument("--environment", default="dev")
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

    p_demo = sub.add_parser("demo")
    p_demo.add_argument(
        "--target",
        default=None,
        help="Where to write the demo run (default: cwd).",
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
        )
        print(run_dir)
        return 0
    if args.cmd == "finalize":
        finalize_report(Path(args.run_dir))
        print(Path(args.run_dir) / "report" / "compliance-report.md")
        return 0
    if args.cmd == "demo":
        target = Path(args.target) if args.target else None
        out = Path(args.out) if args.out else None
        run_dir = init_run(
            "combined",
            ["eu-gdpr"],
            ["iso27701", "iso27001", "nist-pf", "asvs"],
            "read_audit",
            "dev",
            target=target,
            out=out,
        )
        finding = {
            "id": "finding-demo-1",
            "status": "gap",
            "title": "Platform evidence not collected",
            "summary": "Demo finding: infrastructure evidence marked not_collected.",
            "risk": "Unknown residual risk until collectors run with user session access.",
            "jurisdiction_ids": ["eu-gdpr"],
            "obligation_ids": ["security"],
            "control_ids": ["iso27001:access-control"],
            "evidence_refs": [],
        }
        write_json(run_dir / "findings" / "finding-demo-1.json", finding)
        write_json(run_dir / "findings" / "index.json", {"items": [finding]})
        rem = {
            "id": "rem-demo-1",
            "title": "Authenticate AWS/Cloudflare CLI and re-run collectors",
            "finding_id": "finding-demo-1",
            "steps": ["User renews CLI session", "Re-run platform collectors", "Update artifacts"],
        }
        write_json(run_dir / "remediations" / "rem-demo-1.json", rem)
        write_json(run_dir / "remediations" / "index.json", {"items": [rem]})
        finalize_report(run_dir)
        print(run_dir)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
