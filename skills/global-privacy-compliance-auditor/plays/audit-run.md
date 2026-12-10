# Play: full audit run

1. Create run via `python3 scripts/write_audit_artifact.py init ...` or MCP `write_audit_artifact`.
2. Execute `plays/intake.md`.
3. Execute code inventory.
4. Execute `plays/platform-collect.md` for each declared platform.
5. Map obligations/controls; write per-check evaluation files under `audit-runs/<id>/`.
6. Execute `plays/report-assembly.md`.
7. Stop when `compliance-report.md`, `compliance-report.json`, and `integrity/checksums.sha256` exist.
