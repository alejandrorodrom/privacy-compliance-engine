# Play: platform collect

Prerequisite: `plays/access-prep.md` already ran (silent probe; ask only if missing).

## Mapped platforms

1. For each mapped platform with access (or after skip decision), load `registry/platforms/<id>.json` from the engine/runtime root (plugin root or `<skill>/engine/`).
2. Access setup belongs in access-prep. Here: if probe binary missing from PATH, try `node_modules/.bin` / `npx` fallbacks before declaring no access (engine does this when `--root` is set).
3. Run  
   `python3 <engine>/collectors/runner.py --platform <id> --out <audited-repo>/privacy-audit/<run>/platforms/<id> --root <audited-repo>`  
   Add `--allow-api-token-reads` only when the user already has API tokens in their environment / project `.env` and opted into deeper API reads (tokens inherit into child CLIs; **never** echo values).  
   If `access.json` says `api_token_reads: enabled`, handlers must also see enabled (engine mirrors flat/`collectors.base` context).
4. Collectors run **read-only** CLI probes. **Then deepen** with the user’s MCP/CLI connector for **every** platform: use MCP tools for TLS/logging/surfaces/etc. Thin collector `whoami` is not enough when MCP is connected. Access OK ≠ coverage.
5. Apply **stack heuristics** from live resource counts / intake (e.g. App Platform vs droplets): prefer `not_applicable` / `needs_manual` over product `gap` when a control does not fit the observed stack.
6. **Env/secret hygiene:** audit *usage* (names, client exposure, `.gitignore` / `.env.example`) and names-only inventories. **Never read values** (no process env dumps, no `GetSecretValue`, no `env:list` / `variables`).
7. If the check has `agent_followup.required` or `unrecognized_env_candidates`, follow `plays/env-usage-agent.md` — investigate catalog misses and record names only. For `agent_followup.kind == mcp_deepen`, follow the gate below.
8. If `access_available=false` mid-collect for **any** platform (mapped or ad-hoc MCP):
   - Explain what is missing and which human-titled checks need it.
   - Ask with numbered options from `references/user-prompts.md` (**1** env already loaded · **2** CLI login · **3** skip). **Do not continue silently.**
   - On **1**/**2**: wait for the user, re-run the collector.
   - On **3**: re-run with `--user-decision skipped_by_user`. Statuses are `skipped_by_user`, **not** product `gap`.
9. Never promote `tooling_incomplete`, `needs_manual`, `not_collected`, `not_applicable`, or `skipped_by_user` into product `gap` findings. Prefer MCP evidence over leaving thin-collector placeholders when the connector can answer. `evaluate_obligations` may set `pass`/`gap` under strong deterministic rules; remaining drafts stay `needs_manual` for analyst/LLM re-qualification.
10. For `vps`, pass `--inventory path.json` (explicit flag). Default SSH probes are skipped.
11. Never write tokens into artifacts; stdout is redacted before persistence.

## MCP deepen gate {#mcp-deepen-gate}

**Mandatory for every `access_ok` platform** — mapped **or** ad-hoc. Trigger when any of: collector `agent_followup.kind: mcp_deepen`, access-prep `already_present` / `connector_kind: mcp|plugin|cli`, or heuristic session/search match for the vendor name.

1. Read `references/mcp-deepen.md` (heuristic first; CF/DO are examples only).
2. Write `platforms/<id>/mcp-deepen.json` or `platforms/adhoc-<slug>/mcp-deepen.json` with `status: deepened | connector_missing | skipped_by_user` and `discovery` (`registry|session_match|official_search|user_named`).
3. When `deepened` on a mapped platform, **update** affected check JSON (or sibling evidence) so TLS/WAF/logs are not left as `tooling_incomplete` solely for “no API token”.
4. If a matching MCP/plugin is authenticated in this session and you skip deepen → **orchestration failure**. Fix before report assembly (mapped or unmapped).
5. `connector_missing` after heuristic search is honest tooling status — still **not** a product `gap`.

## Ad-hoc / unmapped platforms

1. **Do not** invent `collectors/<vendor>.py` or fake registry checks.
2. Follow `references/access-connectors.md` + `references/mcp-deepen.md` (same heuristic pipeline as mapped vendors).
3. Persist evidence under `platforms/adhoc-<slug>/` (redacted), including `mcp-deepen.json`. Record `mapped_id: null` in `access-prep.json`.
4. After `access_ok`, deepen with that MCP/CLI; map evidence into findings with honest statuses and stack heuristics.
5. No usable connector after search → `connector_missing` / `skipped_by_user` / `tooling_incomplete` — **never** product `gap` for “not in registry”.
