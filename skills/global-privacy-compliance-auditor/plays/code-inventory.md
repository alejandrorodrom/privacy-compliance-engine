# Play: code inventory

1. Run `privacy_inventory.py --root <audited-repo> --output <run>/code/privacy_inventory.json` (underscore — preferred; evaluator also accepts `privacy-inventory.json`) or MCP `scan_repository_privacy_signals` with `run_dir=<run>` (writes the same path).
   Default skips include `privacy-audit/`, `security-audit/`, `.cursor/`, `.agents/`, and usual vendor/build noise — do not rescind those to “find more signals”.
2. Treat output as **investigation leads**, not proof of personal-data processing.
3. Prefer the `by_category` summary (counts + top paths) for triage; drill into individual `signals` only when a category matters for an obligation.
4. Apply the **derived / vendor / build noise policy** in `references/signal-categories.md`.
5. Persist the inventory under `code/`; never store source snippets or secret values.
6. Optionally run `evaluate_obligations.py --run-dir <dir>` to draft findings for every tech-scope obligation (signal matches + `module_coverage`); then enrich functional prose.

## Noise vs owned code

Default scanner skips dependency trees, build outputs, and generated stubs. Decide per repo:

| Situation | Action |
|---|---|
| Spec/schema + maintained app code exist beside stubs/deps | Keep default skips; cite owned/spec paths. |
| Contract or behavior only under derived/build/dependency paths | Do not treat empty inventory as clean; inspect those paths or upstream spec; `needs_manual` / lead if unsure. |
| Generated first-party SDK package (any naming) | Treat as derived if it only mirrors a contract; still inventory the owning service and public schema. |
| Unknown layout | Ask where the team maintains API/schema/app code. Do not invent coverage. |

Never conclude “no PII / compliant” only because noise paths were skipped.
