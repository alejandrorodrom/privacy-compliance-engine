# Adapter: Claude Code

## Install skill

```bash
python3 scripts/install_skill.py --agent claude-code --scope project --project-root <your-app-repo>
```

→ `<repo>/.claude/skills/global-privacy-compliance-auditor/`

User scope: `~/.claude/skills/…`

## MCP

Build the TypeScript server, then add a stdio MCP entry to Claude Code’s MCP config pointing at `mcp-server/dist/index.js`.

Investigation aid only — not legal advice or certification.
