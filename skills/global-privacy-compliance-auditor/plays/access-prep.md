# Play: access prep (all platforms — mapped or not)

**One pipeline.** The registry is a shortcut, not a gate. Same UX for Cloudflare, Vercel, an unknown PaaS, or anything the user names.

**UX rules:** *probe first, ask only if needed*; after `access_ok`, *deepen with the connector* (MCP/CLI) — never stop at `whoami` / account probe alone. Read-only preferred. Never paste secrets into chat.

Persist results under the run: `access-prep.json` (and optional `platforms/adhoc-<slug>/` notes).

## Steps

1. **Candidates**
   - Run `python3 <engine>/scripts/suggest_platforms.py --root <audited-repo> [--probe]` (signals → mapped ids + `access_options`).
   - Ask openly (user language): any other cloud/PaaS/DB host not listed?
   - Merge user-named vendors even if `mapped_id` is null.

2. **Environment scan (already present)**
   - List MCP namespaces / plugins / skills already loaded in this agent session (e.g. Cursor dynamic tools / marketplace plugins).
   - Cross-match by vendor name, `mcp_endpoint`, or plugin id from `access_options`.
   - Mark matches `already_present` — **do not** ask to reinstall.

3. **Silent read-only probe (before asking)**
   For each candidate:
   - Try CLI `access_profile.probe` (or discovered equivalent) and/or a light MCP `whoami`/list if the connector is loaded.
   - Record in `access-prep.json`:  
     `{ platform_label, mapped_id|null, status: access_ok|access_missing|tooling_missing|skipped_by_user, connector_kind?, setup_url?, validation_note, already_present? }`
   - If `access_ok`: tell the user briefly (“Vercel: sesión OK”) and **do not** request login/token.
   - If missing: continue to step 4.

4. **Only if access missing — resolve options (same format always)**
   - **Mapped:** offer `access_options` (prefer mcp → plugin → cli) with `readonly_hint_*` when present.
   - **Unmapped / thin catalog:** follow `references/access-connectors.md` — search official MCP/plugin/CLI/lib; propose 1–3 options + skip.
   - Didactic numbered prompt from `references/user-prompts.md` (**Access prep**): connect / retry / skip.
   - On skip → `skipped_by_user` (not a product gap).

5. **Re-probe after user says ready**
   - Same silent checks as step 3. Fail → retry/skip again. Never silent-continue into product `gap`.

6. **Depth after access_ok (universal — every platform)**
   - Access probe is the **door**, not the ceiling.
   - For **every** platform with `access_ok` (mapped or ad-hoc), use the connected MCP and/or session CLI to gather evidence for relevant checks (TLS, logging, surfaces, residency, IAM posture, etc.).
   - Do **not** leave checks as `needs_manual` solely because the thin Python collector only ran `whoami`.
   - Use `needs_manual` only when the connector truly cannot expose that control; never invent product `gap` from tooling limits.
   - Write evidence under `platforms/<id>/` or `platforms/adhoc-<slug>/` (redacted). Then run engine collectors where a handler exists.

7. **Hand off**
   - Declared platforms with handlers → `plays/platform-collect.md`.
   - Ad-hoc / MCP-only evidence → keep artifacts; map into findings later with honest statuses.

## access-prep.json shape (minimum)

```json
{
  "platforms": [
    {
      "platform_label": "Cloudflare",
      "mapped_id": "cloudflare",
      "status": "access_ok",
      "already_present": true,
      "connector_kind": "mcp",
      "validation_note": "plugin-cloudflare whoami ok"
    }
  ]
}
```
