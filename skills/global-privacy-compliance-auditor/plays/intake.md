# Play: initial questionnaire (intake)

Agent-facing play. User-facing name = natural equivalent of **initial questionnaire** in the **chat language** (ES: *cuestionario inicial*, EN: *initial questionnaire*, …). Never say “Intake” to the user.

Internal paths stay under the run’s `intake/` folder (compatibility). Templates / meaning: `references/user-prompts.md`.

## Preconditions

- Run directory already created (`plays/audit-run.md` step 1 / `write_audit_artifact.py init --target <audited-repo>`).
- If chat language is already clear, pass `--report-locale <tag>` on init when practical; otherwise set `report_locale` on `manifest.json` and `intake/module_selection.json` as soon as you detect it.

## Steps

1. **Language** — Detect chat language (any locale). All questions, options, and confirmations in that language. Do not default to Spanish or English because the templates show those examples.

2. **Mode (mandatory)** — Ask evaluation mode with the didactic copy from `user-prompts.md` (meaning + structure; render in chat language):
   - **1** jurisdiction — local law only  
   - **2** global_standards — baseline frameworks only (ISO 27701 / 27001, NIST PF, ASVS); not country-law compliance  
   - **3** combined (recommended) — local law + baseline  
   Confirm the choice before continuing. If the user’s country is missing from the catalog, give `contribution.suggest_module_url` from `registry/catalog.json` and offer standards mode; **do not invent** jurisdiction modules.

3. **Jurisdictions (modes 1 and 3 only)** — Numbered list from catalog `kind: jurisdiction` using **`display_name`** (country/region — law). Localize country/region wording to the chat language; keep official law short names (GDPR, LGPD, LPDP, …). Never show bare ids (`pe-lpdp`, `PE-LPDP`, …) as the only label. Allow multi-select when the product covers several markets. Skip this step for mode 2.

4. **Optional frameworks (modes 2 and 3 only)** — Baseline four are implied; ask only for **optional extras**. Default **None**. Warn hard before **All** (~1.5k checks / large `frameworks/`). Skip this step for mode 1 (jurisdiction-only) unless the user explicitly asks to add standards (then treat as moving toward combined).

5. **Questionnaire** — Union `intake_prompts` / `intake_questions` from the **selected** jurisdiction and framework modules. Ask didactically in the chat language; allow `unknown`. One topic at a time when the list is long; confirm before the next block.

6. **Persist** (under the run dir, audited repo):
   - `intake/module_selection.json` — `mode`, `modules`, `frameworks`, `report_locale`, `requested_missing_modules`, `optional_all`, `framework_report_mode`
   - `intake/questionnaire.json` — prompts asked  
   - `intake/answers.json` — answers (including `unknown`)  
   - `intake/intake.md` — short human summary in the chat language (title it as initial questionnaire, not “Intake”)  
   - Update `manifest.json` `report_locale` (and modules/frameworks if init ran before selection was final)

7. **Hand off** — Continue `plays/audit-run.md` (access-prep). Do not start collectors until mode + modules are confirmed and persisted.
