# Play: report assembly

1. Ensure findings/remediations/changes indexes exist under the run dir in the **audited repo** (`privacy-audit/<id>/`).
2. **Required** when inventory exists: run `python3 <engine>/scripts/evaluate_obligations.py --run-dir <dir> --root <audited-repo>` first (deterministic drafts). The chat only enriches functional prose afterward — do not hand-author the full draft set that this script should produce. Write **functional** finding prose in the **chat language**.
3. Run `python3 <engine>/scripts/write_audit_artifact.py finalize --run-dir <dir>` (or MCP `write_audit_artifact` action `finalize`).
   - Tooling always emits English + Spanish baselines: `compliance-report.md` (en) and `compliance-report.es.md` (es), plus `compliance-report.json`.
4. **Locale for the user (hard rule)** — match the chat language (any language, not only es/en):
   - Detect/confirm `report_locale` (BCP-47 when practical: `en`, `es`, `pt-BR`, `fr`, …). Persist it on `manifest.json`.
   - **en** → point the user to `compliance-report.md`.
   - **es** → point the user to `compliance-report.es.md` (or ensure the Spanish landing is the one you summarize).
   - **Any other locale** → after finalize, write a short landing `compliance-report.<locale>.md` at run root (same structure as the English landing: executive + P0/P1 + links + gloss), translated into the chat language. Set `user_facing_report` on the manifest to that path. Point the user there.
   - Framework point-by-point: finalize may emit `.md` + `.es.md`. For other chat languages, add `frameworks/framework-<id>.<locale>.md` when you already emit a framework report for that id (same readiness ≠ certificate rule).
5. Confirm presence of at least:
   - `compliance-report.md` + `compliance-report.json` at the **run root** (beside `manifest.json` / `scope.md`)
   - `compliance-report.es.md` (Spanish baseline from tooling)
   - user-facing landing for the chat locale (one of the above, or `compliance-report.<locale>.md`)
   - For each selected framework with `report_mode: point_by_point`: `frameworks/framework-<id>.md` + `.json` (+ locale variants as above) — default **touched** unless manifest sets `framework_report_mode: full`
   - `integrity/checksums.sha256` (re-run finalize or refresh checksums if you add locale files after finalize)
6. Summarize counts to the user **in the chat language** with the investigation disclaimer. Link the **user-facing** landing path from step 4.
7. Closing chat summary (didactic — always include, localized):
   - Scope line: module id + human name (country/region + law), obligation count evaluated vs module total, note if module is `research-stub` / partial coverage.
   - Counts with **one-line gloss** in the chat language (status tokens stay English; see `references/user-prompts.md`).
   - Priority gaps in plain language; expand acronyms once (ARCO, DSAR, RNPDP, ANPD, EIPD, etc.).
   - Out-of-scope **jurisdiction** reminders on the root report only; framework reminders under `frameworks/framework-*.md`.
   - Landing MD is **short** (executive + P0/P1 + links); detail in `findings/` + JSON.
   - If point-by-point frameworks were selected: point to the locale-appropriate `frameworks/framework-<id>.*`. Emphasize readiness ≠ certificate.
   - If the audited repo does not ignore `privacy-audit/`, suggest adding it to `.gitignore` (ask before writing).
   - Reminder: investigation only — not legal advice / not certification.
