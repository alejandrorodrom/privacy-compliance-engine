# Adapter: Windsurf / Devin Local

First-party paths (skills + MCP). Primary install uses Windsurf workspace skills; Devin Local paths are documented for compatibility.

## Skills paths

| Scope | Path |
|---|---|
| **Primary (project)** | `.windsurf/skills/<name>/SKILL.md` |
| Also read | `.agents/skills/` (compat) |
| Global Windsurf | `~/.codeium/windsurf/skills/` |
| Devin Local (global) | `~/.config/devin/skills/` |
| Devin Local (project) | `.devin/skills/` |

## Install

```bash
python3 scripts/install_skill.py --agent windsurf --scope project --project-root <your-app-repo>
```

→ `<repo>/.windsurf/skills/global-privacy-compliance-auditor/`

User/global Windsurf:

```bash
python3 scripts/install_skill.py --agent windsurf --scope user --force
```

→ `~/.codeium/windsurf/skills/global-privacy-compliance-auditor/`

Optional Devin project mirror (manual copy if needed):

```bash
mkdir -p <repo>/.devin/skills
cp -R skills/global-privacy-compliance-auditor <repo>/.devin/skills/
```

## MCP config examples

Build MCP first: `cd mcp-server && npm install && npm run build`.

**Windsurf editor** — `~/.codeium/windsurf/mcp_config.json`:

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

**Devin / Cortex** — `~/.config/devin/mcp_config.json` and/or project `.devin/mcp_config.json` (same `mcpServers` shape).

## Manual checklist

1. Skill appears under `.windsurf/skills/…` (and optionally `.agents/skills/`).
2. Cascade/MCP can invoke `list_catalog` / `scan_repository_privacy_signals`.
3. No secrets written into `audit-runs/`.
4. Close a demo run with `python3 scripts/write_audit_artifact.py demo`.

Investigation aid only — not certification or legal opinion.
