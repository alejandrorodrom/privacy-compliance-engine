# Adapter: GitHub Copilot (VS Code)

Installs the portable skill into Copilot’s project skill path and wires the local MCP server over stdio.

## Install skill

```bash
python3 scripts/install_skill.py --agent vscode-copilot --scope project --project-root <your-app-repo>
```

Destination: `<your-app-repo>/.github/skills/global-privacy-compliance-auditor/`

User scope (optional):

```bash
python3 scripts/install_skill.py --agent vscode-copilot --scope user --force
```

→ `~/.github/skills/global-privacy-compliance-auditor/`

## MCP (stdio) example for VS Code / Copilot

Build once from the starter repo:

```bash
cd mcp-server && npm install && npm run build
```

Example MCP server entry (adapt paths):

```json
{
  "mcpServers": {
    "privacy-compliance": {
      "command": "node",
      "args": ["/absolute/path/to/privacy-compliance-engine/mcp-server/dist/index.js"],
      "cwd": "/absolute/path/to/privacy-compliance-engine"
    }
  }
}
```

## Skill vs MCP

| Piece | Role |
|---|---|
| Skill (`SKILL.md` + plays) | Intake, didactic prompts, workflow, report rules |
| MCP tools | Progressive disclosure + scan + audit artifact helpers |

## Limits

- Not legal advice; not ISO/SOC/STAR certification.
- Code signals ≠ proof of processing or compliance.
- Never paste secrets into chat; use your local CLI sessions.

## Manual checklist

1. Skill folder visible under `.github/skills/…`.
2. MCP server starts without errors (`node …/dist/index.js`).
3. `list_catalog` returns stubs; `scan_repository_privacy_signals` writes identifiers only.
4. Demo report: `python3 scripts/write_audit_artifact.py demo`.
