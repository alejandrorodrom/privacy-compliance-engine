# Play: intake

1. Ask mode (see `references/user-prompts.md`).
2. If jurisdiction/combined: list human-readable jurisdiction modules from catalog.
3. If missing module requested: provide `registry/catalog.json` → `contribution.suggest_module_url`; offer standards mode.
4. Ask optional frameworks (default **Ninguno**; warn hard before **Todos** — volume ~1.5k checks).
5. Union `intake_prompts` from selected modules; ask didactically; allow `unknown`.
6. Persist `intake/module_selection.json`, `questionnaire.json`, `answers.json`, `intake.md`.
