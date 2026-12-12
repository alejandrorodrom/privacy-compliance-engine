# Play: platform collect

Prerequisite: `plays/access-prep.md` already ran (silent probe; ask only if missing).

## Mapped platforms

1. For each mapped platform with access (or after skip decision), load `registry/platforms/<id>.json` from the engine/runtime root (plugin root or `<skill>/engine/`).
2. Access setup belongs in access-prep. Here: if probe binary missing from PATH, try `node_modules/.bin` / `npx` fallbacks before declaring no access (engine does this when `--root` is set).
3. Run  
   `python3 <engine>/collectors/runner.py --platform <id> --out <audited-repo>/privacy-audit/<run>/platforms/<id> --root <audited-repo>`  
   Add `--allow-api-token-reads` only when the user already has API tokens in their environment / project `.env` and opted into deeper API reads (tokens inherit into child CLIs; **never** echo values).
4. Collectors run **read-only** CLI probes. **Then deepen** with the user’s MCP/CLI connector for **every** platform: use MCP tools for TLS/logging/surfaces/etc. Thin collector `whoami` is not enough when MCP is connected. Access OK ≠ coverage.
5. Apply **stack heuristics** from live resource counts / intake (e.g. App Platform vs droplets): prefer `not_applicable` / `needs_manual` over product `gap` when a control does not fit the observed stack.
6. **Env/secret hygiene:** audit *usage* (names, client exposure, `.gitignore` / `.env.example`) and names-only inventories. **Never read values** (no process env dumps, no `GetSecretValue`, no `env:list` / `variables`).
7. If the check has `agent_followup.required` or `unrecognized_env_candidates`, follow `plays/env-usage-agent.md` — investigate catalog misses and record names only.
8. If `access_available=false` mid-collect for **any** platform (mapped or ad-hoc MCP):
   - Explain what is missing and which human-titled checks need it.
   - Ask with numbered options from `references/user-prompts.md` (**1** env already loaded · **2** CLI login · **3** skip). **Do not continue silently.**
   - On **1**/**2**: wait for the user, re-run the collector.
   - On **3**: re-run with `--user-decision skipped_by_user`. Statuses are `skipped_by_user`, **not** product `gap`.
9. Never promote `tooling_incomplete`, `needs_manual`, `not_collected`, `not_applicable`, or `skipped_by_user` into product `gap` findings. Prefer MCP evidence over leaving thin-collector placeholders when the connector can answer.
10. For `vps`, pass `--inventory path.json` (explicit flag). Default SSH probes are skipped.
11. Never write tokens into artifacts; stdout is redacted before persistence.

## Ad-hoc / unmapped platforms

1. **Do not** invent `collectors/<vendor>.py` or fake registry checks.
2. Follow `references/access-connectors.md` for connector discovery; same access prompt as mapped vendors.
3. Persist evidence under `platforms/adhoc-<slug>/` (redacted). Record `mapped_id: null` in `access-prep.json`.
4. After `access_ok`, deepen with that MCP/CLI; map evidence into findings with honest statuses.
5. No usable connector → `skipped_by_user` or `tooling_incomplete` — **never** product `gap` for “not in registry”.
