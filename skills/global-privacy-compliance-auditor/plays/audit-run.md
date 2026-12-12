# Play: full audit run

1. Create run via `python3 <engine>/scripts/write_audit_artifact.py init --target <audited-repo> ...` (or MCP `write_audit_artifact`). Default path: `<audited-repo>/privacy-audit/run-<id>/`.
2. Execute `plays/intake.md` — initial questionnaire in the chat language (mode / modules / frameworks as required by SKILL; jurisdiction labels = country/region + law).
3. Execute **`plays/access-prep.md`** (suggest platforms → silent probe → ask only if missing → deepen with MCP/CLI after `access_ok`). Persist `access-prep.json`.
4. Execute `plays/code-inventory.md` against the audited repo (`--root <audited-repo>`).
5. Execute `plays/platform-collect.md` for each mapped platform with access (or `skipped_by_user`). Enrich with MCP evidence for **all** platforms (mapped or ad-hoc) via heuristic connector match — do not stop at whoami; do not invent collectors for unmapped vendors. **Gate:** each `access_ok` platform must have `mcp-deepen.json` under `platforms/<id>/` or `platforms/adhoc-<slug>/` (`deepened` | `connector_missing` | `skipped_by_user`) before report assembly — see `references/mcp-deepen.md`.
6. **Required:** `python3 <engine>/scripts/evaluate_obligations.py --run-dir <dir> --root <audited-repo>` (or MCP `evaluate_obligations`) for deterministic finding drafts (one per tech-scope obligation; `pass`/`gap`/`not_applicable` only under strong rules, else `needs_manual`); then enrich/re-qualify functional prose only (do not invent the draft set by hand).
7. Map obligations/controls; write per-check evaluation files under `privacy-audit/<id>/`.
8. Execute `plays/report-assembly.md`.
9. Stop when `compliance-report.md`, `compliance-report.json` (run **root**, beside `manifest.json`), and `integrity/checksums.sha256` exist under that run directory. Framework detail lives under `frameworks/`.
10. Tell the user where the run lives in **their** repo (`privacy-audit/...`). Do not write audit artifacts into the engine/skill install.
