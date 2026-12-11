#!/usr/bin/env python3
"""Helpers to create audit-run directories and compliance reports."""

from __future__ import annotations

import argparse
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "audit-runs"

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


def init_run(mode: str, modules: list[str], frameworks: list[str], scope: str, environment: str) -> Path:
    run_id = new_run_id()
    run_dir = RUNS / run_id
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


def load_out_of_scope_reminders(module_ids: list[str]) -> list[dict]:
    """Collect out_of_scope_reminders from jurisdiction modules listed in the run."""
    catalog_path = ROOT / "registry" / "catalog.json"
    if not catalog_path.is_file():
        return []
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    path_by_id = {
        e["id"]: e.get("module_path")
        for e in catalog.get("entries", [])
        if e.get("kind") == "jurisdiction" and e.get("module_path")
    }
    reminders: list[dict] = []
    seen: set[str] = set()
    for mid in module_ids:
        rel = path_by_id.get(mid)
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
    reminders = load_out_of_scope_reminders(manifest.get("modules") or [])
    report = {
        "run_id": manifest["run_id"],
        "mode": manifest["mode"],
        "modules": manifest.get("modules", []),
        "frameworks": manifest.get("frameworks", []),
        "disclaimer": DISCLAIMER,
        "findings": findings,
        "evidence_summary": [],
        "risks": [f.get("risk") for f in findings if f.get("risk")],
        "remediations": rem_idx.get("items", []),
        "changes": changes_idx.get("items", []),
        "out_of_scope_reminders": reminders,
        "counts": counts,
    }
    write_json(run_dir / "report" / "compliance-report.json", report)

    changes_section = (
        "\n".join(f"- {c.get('id')}: {c.get('summary', '')}" for c in changes_idx.get("items", []))
        or "- Ningún cambio aplicado"
    )
    if reminders:
        reminders_section = "\n".join(
            f"- **{r.get('title_es') or r.get('title_en') or r.get('id')}** — "
            f"{r.get('summary_es') or r.get('summary_en') or ''} "
            f"({r.get('citation', 'ver módulo')})"
            for r in reminders
        )
    else:
        reminders_section = (
            "- (sin recordatorios fuera de alcance en los módulos cargados; "
            "si el módulo es solo técnico, confirma temas de gestión/físico con legal/compliance)"
        )
    md = f"""# Informe de cumplimiento

**Run:** {manifest['run_id']}  
**Modo:** {manifest['mode']}

> {DISCLAIMER}

## Hallazgos
{chr(10).join(f"- [{f.get('status')}] {f.get('title')}" for f in findings) or '- (sin hallazgos registrados)'}

## Evidencias
- Ver carpetas `code/`, `platforms/`, `intake/` de este run.

## Riesgos
{chr(10).join(f"- {r}" for r in report['risks']) or '- (sin riesgos registrados)'}

## Remediaciones
{chr(10).join(f"- {r.get('id')}: {r.get('title', '')}" for r in rem_idx.get('items', [])) or '- (sin remediaciones)'}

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
Estos temas **no se evaluaron** en este run técnico. Son recomendaciones de seguimiento (gestión / físico / trámites), no hallazgos de código:

{reminders_section}

## Cómo leer este informe
- Es un artefacto de **investigación técnica**, no asesoría legal ni certificación.
- Los hallazgos cubren las obligaciones del módulo cargado y la evidencia disponible; un conteo bajo no implica “ley completa revisada” si el módulo o el alcance del run son parciales.
"""
    (run_dir / "report" / "compliance-report.md").write_text(md, encoding="utf-8")
    (run_dir / "report" / "compliance-report.es.md").write_text(md, encoding="utf-8")

    # checksums
    lines = []
    for path in sorted(run_dir.rglob("*")):
        if path.is_file() and path.name != "checksums.sha256":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            rel = path.relative_to(run_dir).as_posix()
            lines.append(f"{digest}  {rel}")
    (run_dir / "integrity" / "checksums.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--mode", required=True, choices=["jurisdiction", "global_standards", "combined"])
    p_init.add_argument("--modules", default="")
    p_init.add_argument("--frameworks", default="")
    p_init.add_argument("--scope", default="read_audit")
    p_init.add_argument("--environment", default="dev")

    p_fin = sub.add_parser("finalize")
    p_fin.add_argument("--run-dir", required=True)

    p_demo = sub.add_parser("demo")

    args = parser.parse_args()
    if args.cmd == "init":
        run_dir = init_run(
            args.mode,
            [m for m in args.modules.split(",") if m],
            [f for f in args.frameworks.split(",") if f],
            args.scope,
            args.environment,
        )
        print(run_dir)
        return 0
    if args.cmd == "finalize":
        finalize_report(Path(args.run_dir))
        print(Path(args.run_dir) / "report" / "compliance-report.md")
        return 0
    if args.cmd == "demo":
        run_dir = init_run("combined", ["eu-gdpr"], ["iso27701", "iso27001", "nist-pf", "asvs"], "read_audit", "dev")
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
