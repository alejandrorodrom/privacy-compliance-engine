# Play: platform collect

1. For each declared platform, load `registry/platforms/<id>.json` from the engine/runtime root (plugin root or `<skill>/engine/`).
2. Tell the user how to prepare access using that profile’s hints and `access_profile.probe` (no secret paste). If the probe binary is missing from PATH, try the profile’s documented fallbacks or common package runners for that CLI (e.g. `npx <tool> …`) before declaring no access.
3. Run `python3 <engine>/collectors/runner.py --platform <id> --out <audited-repo>/privacy-audit/<run>/platforms/<id> --root <audited-repo>`.
4. Collectors run **read-only** CLI probes (IAM, encryption, logging, network, data surfaces, residency, backups).
5. **Env/secret hygiene:** audit *usage* (names, client exposure, `.gitignore` / `.env.example`) and names-only inventories. **Never read values** (no process env, no `GetSecretValue`, no `env:list` / `variables` dumps).
6. If the check has `agent_followup.required` or `unrecognized_env_candidates`, follow `plays/env-usage-agent.md` — investigate catalog misses and record names only.
7. If `access_available=false` (or probe notes `binary_missing:*` / session failure) for **any** platform, MCP, or cloud CLI:
   - Explain what is missing and which human-titled checks need it.
   - Ask with numbered options from `references/user-prompts.md` (**1** retry / **2** skip). **Do not continue silently.**
   - On **1**: wait for the user, re-run the collector.
   - On **2**: re-run with `--user-decision skipped_by_user` (persists `user_decision` in `access.json`). Statuses are `skipped_by_user`, **not** product `gap`.
8. Never promote `tooling_incomplete`, `needs_manual`, `not_collected`, or `skipped_by_user` collector results into product `gap` findings.
9. For `vps`, pass `--inventory path.json` (explicit flag). Default SSH probes are skipped.
10. Never write tokens into artifacts; stdout is redacted before persistence.
