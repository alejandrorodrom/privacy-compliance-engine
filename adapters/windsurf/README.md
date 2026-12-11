# Adapter: Windsurf / Devin Local

Devin Desktop / Devin Local (successor surface for Windsurf Cascade). Prefer a **global/user** skill install so audited product repos stay free of skill folders.

Official skill scopes ([Devin Local customizations](https://docs.windsurf.com/windsurf/cascade/skills)):

| Scope | Paths (Devin Local docs) |
|---|---|
| **Global (recommended)** | `~/.config/devin/skills/`, `~/.agents/skills/` |
| Workspace (advanced) | `.devin/skills/`, `.agents/skills/`, legacy `.windsurf/skills/` |

## Happy path (recommended)

```bash
python3 scripts/install_skill.py --agent windsurf
# → ~/.config/devin/skills/… and ~/.agents/skills/… (Devin Local docs)
```

Open any app repo and request the audit. Do **not** copy the skill into the audit target.

| Piece | Where |
|---|---|
| Skill | `~/.config/devin/skills/…` y `~/.agents/skills/…` |
| Registry / collectors / `audit-runs/` | Engine clone |
| Audit target | App repo — read-only for install |

## Project scope (advanced)

```bash
python3 scripts/install_skill.py --agent windsurf --scope project --project-root .
```

→ `./.devin/skills/…`, `./.agents/skills/…` y legacy `./.windsurf/skills/…` (todas en docs). Gitignore salvo `--no-ensure-gitignore`.

## MCP config examples

Build MCP first: `cd mcp-server && npm install && npm run build`.

**Devin Local (user)** — `~/.config/devin/mcp_config.json` (`cwd` = **engine**):

```json
{
  "mcpServers": {
    "privacy-compliance": {
      "command": "node",
      "args": ["/absolute/path/to/privacy-compliance-engine/mcp-server/dist/index.js"],
      "cwd": "/absolute/path/to/privacy-compliance-engine",
      "env": {}
    }
  }
}
```

**Project** — `.devin/mcp_config.json` (or `.devin/mcp_config.local.json` for local-only).

Legacy Windsurf editor path `~/.codeium/windsurf/mcp_config.json` may still work on older builds; prefer `~/.config/devin/mcp_config.json`.

## Manual checklist

1. Skill appears under `~/.config/devin/skills/…` (Customize → Skills).
2. Agent can invoke `list_catalog` / `scan_repository_privacy_signals` via MCP with engine `cwd`.
3. No secrets written into `audit-runs/`; keep runs under the engine root.
4. Close a demo run with `python3 scripts/write_audit_artifact.py demo`.

Investigation aid only — not certification or legal opinion.
