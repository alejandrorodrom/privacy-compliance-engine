# Play: full audit run

1. Create run via `python3 <engine>/scripts/write_audit_artifact.py init --target <audited-repo> ...` (or MCP `write_audit_artifact`). Default path: `<audited-repo>/privacy-audit/run-<id>/`.
2. Execute `plays/intake.md`.
3. Execute `plays/code-inventory.md` against the audited repo (`--root <audited-repo>`).
4. Execute `plays/platform-collect.md` for each declared platform.
5. Map obligations/controls; write per-check evaluation files under `privacy-audit/<id>/`.
6. Execute `plays/report-assembly.md`.
7. Stop when `compliance-report.md`, `compliance-report.json` (run **root**, beside `manifest.json`), and `integrity/checksums.sha256` exist under that run directory. Framework detail lives under `frameworks/`.
8. Tell the user where the run lives in **their** repo (`privacy-audit/...`). Do not write audit artifacts into the engine/skill install.
