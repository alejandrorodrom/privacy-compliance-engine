# Adapter: Codex / ChatGPT desktop skills

## Happy path (recommended)

```bash
python3 scripts/install_skill.py --agent codex
# --scope user → ~/.agents/skills/… and ~/.codex/skills/… (docs + legacy)
```

Install once at user level; open any app repo and request the audit. Do **not** copy the skill into the audited repository.

| Piece | Where |
|---|---|
| Skill | `~/.agents/skills/…` and `~/.codex/skills/…` |
| Registry / collectors / `audit-runs/` | Engine clone |
| Audit target | App repo — read-only for install |

Local marketplace stub: `.agents/plugins/marketplace.json` (see `docs/local-marketplace.md`).

## MCP

```bash
cd mcp-server && npm install && npm run build
```

Stdio: `node mcp-server/dist/index.js` with **engine root** as cwd (not the audit target).

## Project scope (advanced)

Only for this engine monorepo or an explicit local skill checkout:

```bash
python3 scripts/install_skill.py --agent codex --scope project --project-root .
```

→ `./.agents/skills/…` and `./.codex/skills/…`.

Investigation aid only.
