---
name: global-privacy-compliance-auditor
description: >
  Investigate privacy compliance for a repository and declared platforms using
  jurisdictional modules and/or international standards (ISO 27701/27001, NIST
  Privacy Framework, OWASP ASVS). Use when the user asks for a privacy audit,
  GDPR/LGPD/CCPA review, standards baseline, evidence gaps, or compliance report
  artifacts. Read-only by default; never a legal opinion or certification.
---

# Global Privacy Compliance Auditor

Engineering investigation skill. **Not legal advice. Not ISO/SOC/STAR certification.**

## Critical rules (inline — never skip)

1. Authority order: **binding law modules** → **guidance frameworks** → **platform checks** (plus only).
2. Default **read-only**. Suggest remediations without write permission. In **production**, confirm **each** change before apply; otherwise suggest only. Do **not** install or copy this skill into the audit target. Skill + runtime live in the agent environment (user skill install / plugin). Scan the target with `--root` / `--target` / MCP only. Persist audit artifacts under the **audited repo** at `privacy-audit/run-<id>/`.
3. **Never** read, echo, store, alter, or renew secret **values**. Env/secret **usage** (names, exposure) is auditable. If collectors emit `unrecognized_env_candidates` / `agent_followup`, investigate per `plays/env-usage-agent.md` and record names only. Access is user-side only. If access/CLI missing: **ask** 1=env already loaded · 2=CLI login · 3=skip; on skip record `skipped_by_user` — never silent skip into product `gap`.
4. Do not invent jurisdiction modules. Offer GitHub suggest link + optional standards mode. Do not invent collectors for unmapped platforms — use ad-hoc MCP/CLI evidence under `platforms/adhoc-<slug>/`.
5. Code signals ≠ processing proof. Missing evidence ≠ automatic non-compliance. Never promote `tooling_incomplete` / `needs_manual` / `not_applicable` / `not_collected` / `skipped_by_user` to product gaps. Access OK ≠ coverage — deepen via MCP/CLI (optional `--allow-api-token-reads` for inherited API tokens). **Hard gate (heuristic, any vendor):** after `access_ok` on mapped **or** ad-hoc platforms, match session MCP/plugin/CLI by vendor name or search official connectors; deepen and write `mcp-deepen.json` (or explicit `connector_missing`). Do not invent collectors for unmapped vendors. Leaving a block semi-blind while a matching connector is authenticated is an orchestration failure. See `references/mcp-deepen.md`.
6. Persist every evaluation under `privacy-audit/run-<id>/` in the target repo. Close with **short** run-root `compliance-report.md` + full `.json` (beside `manifest.json`); P0/P1 in MD; framework depth under `frameworks/`.
7. Progressive disclosure: `list_catalog` / catalog stubs first; `retrieve_module` / platform checks on demand.
8. User-facing prompts **and report prose**: didactic, numbered, human labels; always match the **chat language** (any language — not only es/en). Templates in `references/user-prompts.md` are meaning/structure; render them in that language. Jurisdiction labels = country/region + law (localize region wording; keep law acronyms). Never say “Intake” — use a natural “initial questionnaire” equivalent.

## Runtime location

Prefer scripts from the installed skill runtime:

- Plugin install: `${PLUGIN_ROOT}` / `${CLAUDE_PLUGIN_ROOT}` / repo root with `registry/catalog.json`
- User skill install: `<skill>/engine/` (registry, collectors, `scripts/write_audit_artifact.py`)
- Override: `PRIVACY_ENGINE_ROOT`

## Workflow

Follow `plays/audit-run.md`. Summary:

1. Detect chat language. Ask evaluation mode (jurisdiction / global_standards / combined) using didactic copy localized from `references/user-prompts.md`. Jurisdiction options = catalog **`display_name`** (country/region — law); never bare module ids alone.
2. Select modules / optional frameworks (default **None** extras; warn hard on **All**).
3. Run the **initial questionnaire** in the chat language (internal: intake prompts); allow `unknown`. Do not say “Intake” to the user.
4. **Access prep** (`plays/access-prep.md`): suggest platforms from the repo; silent read-only probe (CLI/MCP already present); ask to connect **only if missing**; same flow for unmapped vendors (search MCP/plugin/CLI). After `access_ok` on **any** platform, deepen with that connector — do not stop at whoami. Require `mcp-deepen.json` per platform (`deepened` / `connector_missing` / `skipped_by_user`).
5. Scan code per `plays/code-inventory.md` and `references/signal-categories.md` (skip derived/vendor/build noise only when owned code/spec still covers the contract). Prefer `--output …/privacy_inventory.json` (underscore); evaluator also accepts `privacy-inventory.json`.
6. Run collectors for mapped platforms; enrich with MCP evidence (`references/mcp-deepen.md`); on missing access follow numbered retry/skip for every platform (including ad-hoc).
7. **Required:** run `evaluate_obligations.py` for deterministic drafts — **one per tech-scope obligation** (`signal_lead` when inventory matches, else `module_coverage`). Strong rules may set `pass` / `gap` / `not_applicable`; otherwise `needs_manual`. Then enrich functional prose per finding only. Map obligations ↔ controls ↔ evidence with `tech_check_ids` when a framework mapping exists; write findings with **functional** + **technical** layers + priority.
8. Emit **compliance report** at run root: tooling baselines `compliance-report.md` (en) + `.es.md` (es) + `.json`; then ensure a **user-facing landing in the chat language** (`plays/report-assembly.md` — write `compliance-report.<locale>.md` when not en/es). Persist `report_locale` on the manifest. Root MD is short (executive + P0/P1 + links). Jurisdiction `out_of_scope_reminders` at root close; framework reminders only under `frameworks/`. Prefer tech-scope obligations when the module declares that scope. For frameworks with `report_mode: point_by_point`, emit `frameworks/framework-<id>.md` (default **touched**; `full` only if manifest asks) — readiness only, never a certificate. Localize framework landings the same way when the chat is not en/es.

## Tools

Prefer **Python scripts from the engine install** (always available after skill/plugin install). The optional **privacy-compliance MCP** (`mcp-server/`) is a stdio facade over the **same** scripts — use it when registered; otherwise call Python directly. Do **not** confuse it with **vendor** MCPs (Cloudflare, DigitalOcean, …) used only for live platform deepen (`references/mcp-deepen.md`).

| Step | Python (engine) | privacy-compliance MCP tool |
|---|---|---|
| Catalog stubs | read `registry/catalog.json` | `list_catalog` |
| Full module | read `registry/jurisdictions\|frameworks/…` | `retrieve_module` |
| Platform profile | read `registry/platforms/<id>.json` | `retrieve_platform_checks` |
| Init / finalize run | `scripts/write_audit_artifact.py` | `write_audit_artifact` |
| Code inventory | `scripts/privacy_inventory.py` (skill) / play path | `scan_repository_privacy_signals` (`run_dir` → `code/privacy_inventory.json`) |
| Suggest platforms | `scripts/suggest_platforms.py` | `suggest_platforms` |
| Collectors | `collectors/runner.py` | `run_platform_collector` |
| Draft findings | `scripts/evaluate_obligations.py` | `evaluate_obligations` |
| Layout debug | — | `engine_info` |
| Live cloud depth | vendor CLI | **vendor** MCP/plugin (not this server) |

- Play: `plays/code-inventory.md`, `plays/access-prep.md`
- Artifact writer flags: `init --target <repo> …` (landing report at run root; `--framework-report-mode touched|full`)
- Collectors flags: `--platform <id> --out <run>/platforms/<id> --root <repo> [--user-decision skipped_by_user] [--allow-api-token-reads]`
- Registry: `registry/catalog.json`, `registry/jurisdictions/`, `registry/frameworks/`, `registry/platforms/`
- MCP registration: plugin installs ship `mcp.json` / `.mcp.json`; `install_skill.py` installs `mcp-server/run.mjs` under the engine/plugin root and merges into user MCP configs where applicable. Set `PRIVACY_ENGINE_ROOT` only for manual setups.

## References

- `references/user-prompts.md`
- `references/access-connectors.md`
- `references/mcp-deepen.md`
- `references/signal-categories.md`
- `plays/code-inventory.md`
- `plays/access-prep.md`
- `plays/audit-run.md`
- `plays/intake.md`
- `plays/platform-collect.md`
- `plays/env-usage-agent.md`
- `plays/report-assembly.md`
