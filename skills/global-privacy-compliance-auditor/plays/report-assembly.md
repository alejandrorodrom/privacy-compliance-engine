# Play: report assembly

1. Ensure findings/remediations/changes indexes exist under the run dir in the **audited repo** (`privacy-audit/<id>/`).
2. **Required** when inventory exists: run `python3 <engine>/scripts/evaluate_obligations.py --run-dir <dir> --root <audited-repo>` first (deterministic drafts). The chat only enriches functional prose afterward — do not hand-author the full draft set that this script should produce.
3. Run `python3 <engine>/scripts/write_audit_artifact.py finalize --run-dir <dir>`.
4. Confirm presence of:
   - `compliance-report.md` (canonical English) at the **run root** (same level as `manifest.json` / `scope.md`)
   - `compliance-report.json` (full findings detail)
   - `compliance-report.es.md` (Spanish localization)
   - For each selected framework with `report_mode: point_by_point`: `frameworks/framework-<id>.md` + `.json` (+ `.es.md`) — default **touched** mode unless manifest sets `framework_report_mode: full`
   - `integrity/checksums.sha256`
5. Summarize counts to the user in their chat language with the investigation disclaimer. Point them to the **run root** report (`privacy-audit/.../compliance-report.md`).
6. Closing chat summary (didactic — always include):
   - Scope line: module id + human name, obligation count evaluated vs module total, note if module is `research-stub` / partial coverage.
   - Counts with **one-line gloss** (do not dump jargon alone):
     - **pass** = hay evidencia razonable del control
     - **fail** = evidencia en contra del control esperado
     - **gap** = falta evidencia de producto tras recolectar (no es sanción)
     - **not_collected** / **skipped_by_user** / **tooling_incomplete** / **needs_manual** / **not_applicable** = no son gaps de producto; seccionados aparte
     - **suggested** = remediación propuesta, aún no aplicada
     - **applied** / **rejected** = cambio ejecutado o rechazado por el usuario
   - Priority gaps in plain language; expand acronyms once (ARCO, DSAR, RNPDP, ANPD, EIPD, etc.).
   - **Fuera de alcance (jurisdicción)** en el informe raíz: solo `out_of_scope_reminders` de módulos de ley local. Los de frameworks viven en `frameworks/framework-*.md` — recomendaciones de seguimiento, no findings.
   - Landing MD es **corto** (ejecutivo + P0/P1 + links); detalle funcional/técnico en `findings/` + JSON.
   - If frameworks with point-by-point reports were selected: point to `frameworks/framework-<id>.md`. Emphasize readiness ≠ certificate.
   - If the audited repo does not ignore `privacy-audit/`, suggest adding it to `.gitignore` (ask before writing).
   - Reminder: investigation only — not legal advice / not certification.
