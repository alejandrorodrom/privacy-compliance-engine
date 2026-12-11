# Adapter: Claude Code

## Happy path (recommended)

```bash
python3 scripts/install_skill.py --agent claude-code
# --scope user (default) → ~/.claude/skills/global-privacy-compliance-auditor/
```

Install once at user level; then audit any repo without copying the skill into it.

| Piece | Where |
|---|---|
| Skill | `~/.claude/skills/…` |
| Registry / collectors / `audit-runs/` | Engine clone |
| Audit target | App repo — read-only for install |

## MCP

Build the TypeScript server, then add a stdio MCP entry pointing at `mcp-server/dist/index.js` with **`cwd` = engine root**.

## Project scope (advanced)

```bash
python3 scripts/install_skill.py --agent claude-code --scope project --project-root .
```

→ `./.claude/skills/…` (gitignore updated unless `--no-ensure-gitignore`). Do not use project scope on an audit-only target.

Investigation aid only — not legal advice or certification.
