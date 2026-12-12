# Play: platform collect

Prerequisite: `plays/access-prep.md` already ran (silent probe; ask only if missing).

1. For each mapped platform with access (or after skip decision), load `registry/platforms/<id>.json` from the engine/runtime root (plugin root or `<skill>/engine/`).
2. Access setup belongs in access-prep. Here: if probe binary missing from PATH, try `node_modules/.bin` / `npx` fallbacks before declaring no access.
3. Run `python3 <engine>/collectors/runner.py --platform <id> --out <audited-repo>/privacy-audit/<run>/platforms/<id> --root <audited-repo>`.
4. Collectors run **read-only** CLI probes. **Then deepen** with the user’s MCP/CLI connector for **every** platform (not only Cloudflare): use MCP tools for TLS/logging/surfaces/etc. Thin collector `whoami` is not enough when MCP is connected.
5. **Env/secret hygiene:** audit *usage* (names, client exposure, `.gitignore` / `.env.example`) and names-only inventories. **Never read values** (no process env dumps, no `GetSecretValue`, no `env:list` / `variables`).
6. If the check has `agent_followup.required` or `unrecognized_env_candidates`, follow `plays/env-usage-agent.md` — investigate catalog misses and record names only.
7. If `access_available=false` mid-collect for **any** platform (mapped or ad-hoc MCP):
   - Explain what is missing and which human-titled checks need it.
   - Ask with numbered options from `references/user-prompts.md` (**1** retry / **2** skip). **Do not continue silently.**
   - On **1**: wait for the user, re-run the collector.
   - On **2**: re-run with `--user-decision skipped_by_user`. Statuses are `skipped_by_user`, **not** product `gap`.
8. Never promote `tooling_incomplete`, `needs_manual`, `not_collected`, or `skipped_by_user` into product `gap` findings. Prefer MCP evidence over leaving `needs_manual` when the connector can answer.
9. For `vps`, pass `--inventory path.json` (explicit flag). Default SSH probes are skipped.
10. Never write tokens into artifacts; stdout is redacted before persistence.
