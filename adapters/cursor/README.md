# <img src="../../assets/logo.svg" alt="" width="36" height="36" align="top"> Adapter: Cursor

Install the **Global Privacy Compliance Auditor** plugin in Cursor.

## Happy path (native)

1. In Cursor: **Customize → Plugins → + Add**.
2. Choose **From GitHub Repository**.
3. Paste `alejandrorodrom/privacy-compliance-engine` or `https://github.com/alejandrorodrom/privacy-compliance-engine`.
4. Open the **app** repo and ask for the privacy audit.

Artifacts appear under that app’s `privacy-audit/run-<id>/`.

Also available: **From Marketplace** (when listed) or **From Local Repository** (path to a local clone of this engine).

This repo ships `.cursor-plugin/marketplace.json` + `.cursor-plugin/plugin.json` (and root Agent Plugins `plugin.json`) so Cursor can import it as a plugin.

| Piece | Where |
|---|---|
| Skill / plugin | Cursor plugin install (Customize → Plugins) |
| Registry / collectors | Plugin root (`registry/`, `collectors/`, `scripts/`) |
| Audit **target** | App repo — outputs in `privacy-audit/` |

## Alternative — one command (also installs as plugin)

```bash
# from this engine checkout (fallback / offline)
python3 scripts/install_skill.py --agent cursor
# refresh: python3 scripts/install_skill.py --agent cursor --update
```

Creates the **same kind of local plugin** Cursor uses for GitHub installs:

→ `~/.cursor/plugins/local/global-privacy-compliance-auditor/`  
(with `plugin.json`, `.cursor-plugin/`, `skills/`, `registry/`, `collectors/`, `scripts/`)

Also mirrors the skill + `engine/` under `~/.agents/skills/…` and `~/.cursor/skills/…` for discovery. Reload Window if the plugin does not appear under Customize → Plugins.

Cloud Agents: enable Sync Skills if you need `~/.cursor/skills/` synced.

## Project scope (advanced — not for audit targets)

```bash
python3 scripts/install_skill.py --agent cursor --scope project --project-root .
```

**Do not** use `--scope project --project-root <audited-app>`.

## MCP

Two different MCP roles:

1. **privacy-compliance MCP** (this repo’s `mcp-server/`) — facade over catalog + engine scripts. Shipped with the plugin via root `mcp.json` (`${CURSOR_PLUGIN_ROOT}`). `install_skill.py --agent cursor` also builds `mcp-server/` into the local plugin and merges the entry into `~/.cursor/mcp.json`.
2. **Vendor MCPs** (Cloudflare, DigitalOcean, …) — live platform deepen after `access_ok` (`references/mcp-deepen.md`). Not a substitute for (1).

After install: Reload Window, confirm **privacy-compliance** under Customize → MCPs (toggle off if unused). Call `engine_info` once to verify paths. Artifacts still go under the **audited app** (`privacy-audit/`).

Investigation aid only — not legal advice / not certification.
