# Play: report assembly

1. Ensure findings/remediations/changes indexes exist under the run dir in the **audited repo** (`privacy-audit/<id>/`).
2. Run `python3 <engine>/scripts/write_audit_artifact.py finalize --run-dir <dir>`.
3. Confirm presence of:
   - `report/compliance-report.md` (canonical English)
   - `report/compliance-report.json`
   - `report/compliance-report.es.md` (Spanish localization)
   - For each selected framework with `report_mode: point_by_point`: `report/framework-<id>.md` + `.json` (+ `.es.md`)
   - `integrity/checksums.sha256`
4. Summarize counts to the user in their chat language with the investigation disclaimer (chat may be Spanish; artifacts stay English-first). Point them to the path under their repo (`privacy-audit/...`).
5. Closing chat summary (didactic — always include):
   - Scope line: module id + human name, obligation count evaluated vs module total, note if module is `research-stub` / partial coverage.
   - Counts with **one-line gloss** (do not dump jargon alone):
     - **pass** = hay evidencia razonable del control
     - **gap** / **not_collected** = falta evidencia o no se recolectó (no es sanción)
     - **fail** = evidencia en contra del control esperado
     - **suggested** = remediación propuesta, aún no aplicada
     - **applied** / **rejected** = cambio ejecutado o rechazado por el usuario
   - Priority gaps in plain language; expand acronyms once (ARCO, DSAR, RNPDP, ANPD, EIPD, etc.).
   - **Fuera de alcance (obligatorio si el módulo trae `out_of_scope_reminders`)**: listar al final como *recomendaciones de seguimiento*, no como findings. Dejar claro que no se evaluaron (gestión, físico, trámites ante la Autoridad, etc.) para que no se olviden.
   - If frameworks with point-by-point reports were selected: point the user to `report/framework-<id>.md` (every tech check listed). Emphasize readiness ≠ certificate.
   - Reminder: investigation only — not legal advice / not certification.
