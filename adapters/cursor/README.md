# Adapter: Cursor

## Happy path

```bash
# from this engine checkout
python3 scripts/install_skill.py --agent cursor
# or: python3 scripts/install_skill.py   # pick Cursor from the menu
# refresh: python3 scripts/install_skill.py --agent cursor --update
```

Then open **any** app repo in Cursor and ask for the privacy audit. Artifacts appear under that app’s `privacy-audit/run-<id>/`.

| Piece | Where |
|---|---|
| Skill + `engine/` runtime | `~/.agents/skills/…` and `~/.cursor/skills/…` |
| Cloud Agents | Sync Skills → `~/.cursor/skills/` (Settings → Agents) |
| Audit **target** | App repo — read-only for install; outputs in `privacy-audit/` |

## Project scope (advanced — not for audit targets)

```bash
python3 scripts/install_skill.py --agent cursor --scope project --project-root .
```

**Do not** use `--scope project --project-root <audited-app>`.

## MCP (optional)

Build from this engine and register `mcp-server/dist/index.js`. Prefer writing runs with `--target <app>`.

Investigation aid only — not legal advice / not certification.
