# Play: access prep (all platforms — mapped or not)

**One pipeline.** The registry is a shortcut, not a gate. Same UX for Cloudflare, Vercel, an unknown PaaS, or anything the user names.

**UX rules:** *probe first, ask only if needed*; after `access_ok`, *deepen with the connector* (MCP/CLI) — never stop at `whoami` / account probe alone. Access OK ≠ useful coverage. Read-only preferred. Never paste secrets into chat. Heuristic: signals of stack/resources guide which controls apply (`not_applicable` / `needs_manual` when a control does not fit — never invent product `gap`).

Persist results under the run: `access-prep.json` (and optional `platforms/adhoc-<slug>/` notes).

## Steps

1. **Candidates**
   - Run `python3 <engine>/scripts/suggest_platforms.py --root <audited-repo> [--probe]` (signals → mapped ids + `access_options`).
   - Ask openly (user language): any other cloud/PaaS/DB host not listed?
   - Merge user-named vendors even if `mapped_id` is null (**ad-hoc** — do not invent a Python collector).

2. **Environment scan (already present)**
   - List MCP namespaces / plugins / skills already loaded in this agent session (e.g. Cursor dynamic tools / marketplace plugins).
   - Cross-match by vendor name, `mcp_endpoint`, or plugin id from `access_options`.
   - Mark matches `already_present` — **do not** ask to reinstall.

3. **Silent read-only probe (before asking)**
   For each candidate:
   - Try CLI `access_profile.probe` (or discovered equivalent) and/or a light MCP `whoami`/list if the connector is loaded.
   - Prefer local `node_modules/.bin` binaries before `npx`/global PATH (engine collectors do this when `--root` is set).
   - Record in `access-prep.json`:  
     `{ platform_label, mapped_id|null, status: access_ok|access_missing|tooling_missing|skipped_by_user, connector_kind?, setup_url?, validation_note, already_present? }`
   - If `access_ok`: tell the user briefly in the **chat language** (e.g. EN: “Vercel: session OK”) and **do not** request login/token.
   - If missing: continue to step 4.

4. **Only if access missing — resolve options (same format always)**
   - **Mapped:** offer `access_options` (prefer mcp → plugin → cli) with `readonly_hint_*` when present.
   - **Unmapped / thin catalog:** follow `references/access-connectors.md` — search official MCP/plugin/CLI/lib; propose 1–3 options + skip. Persist under `platforms/adhoc-<slug>/`.
   - Didactic numbered prompt from `references/user-prompts.md` (**Access prep**):  
     **1** credential already in env/`.env` (no paste) · **2** CLI login · **3** skip.
   - On skip → `skipped_by_user` (not a product gap). Never `gap` because the vendor is “not in the registry”.

5. **Re-probe after user says ready**
   - Same silent checks as step 3. Fail → retry/skip again. Never silent-continue into product `gap`.

6. **Depth after access_ok (universal — every platform) — hard gate**
   - Access probe is the **door**, not the ceiling.
   - For **every** platform with `access_ok` (mapped or ad-hoc), use the connected MCP and/or session CLI to gather evidence for relevant checks (TLS, logging, surfaces, residency, IAM posture, etc.).
   - Do **not** leave checks as `needs_manual` / `tooling_incomplete` solely because the thin Python collector only ran `whoami`.
   - **Heuristic match** (mapped or unmapped): if any MCP/plugin/CLI in session matches the vendor (name/product/endpoint), deepen **now** per `references/mcp-deepen.md` and write `platforms/<id>/mcp-deepen.json` or `platforms/adhoc-<slug>/mcp-deepen.json`. Skipping while authenticated is an orchestration failure — not “collector did its best”.
   - **No match after session + official search:** write `mcp-deepen.json` with `status: connector_missing` and what you searched. Still not a product `gap`. Never invent a collector just because the vendor is missing from the registry.
   - Prefer MCP deepen. Optional collector flag `--allow-api-token-reads` lets child CLIs inherit API tokens (Python never reads values) when the user already has them in env.
   - Use `tooling_incomplete` when the engine/collector cannot deepen **and** MCP is unavailable/refused; `needs_manual` when a human dashboard review is truly required; `not_applicable` when stack heuristics say the control does not fit.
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
    },
    {
      "platform_label": "SomePaaS",
      "mapped_id": null,
      "status": "access_ok",
      "connector_kind": "cli",
      "validation_note": "adhoc probe ok"
    }
  ]
}
```
