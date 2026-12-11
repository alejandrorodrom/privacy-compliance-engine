# Play: platform collect

1. For each declared platform, load `registry/platforms/<id>.json` from the engine/runtime root (plugin root or `<skill>/engine/`).
2. Tell the user how to prepare access (hints only — no secret paste).
3. Run `python3 <engine>/collectors/runner.py --platform <id> --out <audited-repo>/privacy-audit/<run>/platforms/<id> --root <audited-repo>`.
4. Collectors run **read-only** CLI probes (IAM, encryption, logging, network, data surfaces, residency, backups).
5. **Env/secret hygiene:** audit *usage* (names, client exposure, `.gitignore` / `.env.example`) and names-only inventories. **Never read values** (no process env, no `GetSecretValue`, no `env:list` / `variables` dumps).
6. If the check has `agent_followup.required` or `unrecognized_env_candidates`, follow `plays/env-usage-agent.md` — the agent/LLM must investigate catalog misses and record names only.
7. If `access_available=false`: ask renew; on decline keep `not_collected` and continue.
8. For `vps`, pass `--inventory path.json` (explicit flag). Default SSH probes are skipped.
9. Never write tokens into artifacts; stdout is redacted before persistence.
