# Adapter: Cursor

## Happy path (recommended)

Install the skill **once at user level**. Do **not** copy it into the repository you are auditing.

```bash
# from the privacy-compliance-engine clone
python3 scripts/install_skill.py --agent cursor
# --scope user → ~/.agents/skills/… and ~/.cursor/skills/… (both per Cursor docs)
```

Then open **any** app repo in Cursor and ask for the privacy audit. The skill is already available; the product repo stays unmodified.

| Piece | Where it lives |
|---|---|
| Skill (user, docs) | `~/.agents/skills/…` and `~/.cursor/skills/…` |
| Cloud Agents | Sync applies to `~/.cursor/skills/` (Settings → Agents → Sync Skills) |
| Registry / collectors / MCP / `audit-runs/` | Engine clone (or MCP `cwd` = engine root) |
| Audit **target** | App repo — **read-only** for install; scan with inventory/`--root` only |

## Run from the engine (no install on target)

If you already have this repo cloned:

1. Keep Cursor / MCP / `audit-runs/` rooted at the engine.
2. Pass the target path in the audit (`privacy_inventory.py --root <target>`, or tell the agent the absolute path).
3. Never run `install_skill.py --project-root <target>`.

## MCP

Build once from the engine:

```bash
cd mcp-server && npm install && npm run build
```

Register a stdio MCP server pointing at `mcp-server/dist/index.js` with **`cwd` = this engine root** (Cursor MCP settings / `mcp.json`). The target app is not the MCP cwd.

Example:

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

## Project scope (advanced — not for audit targets)

Only if you are developing this monorepo or explicitly want a **local** skill checkout:

```bash
python3 scripts/install_skill.py --agent cursor --scope project --project-root .
```

→ `./.agents/skills/…` and `./.cursor/skills/…` (both per docs; gitignore unless `--no-ensure-gitignore`).

Why two folders? `.cursor/skills` is Cursor-native; `.agents/skills` is the portable Agent Skills path (also used by Codex). Cursor loads both; `~/.agents/skills` is the only user path shared by Agents Window and Terminal UI.

**Do not** use `--scope project --project-root <audited-app>` — that pollutes the product repo with tooling folders and PR noise.

## Notes

Follow `SKILL.md` critical rules. Use didactic intake before any scan. Not legal advice / not certification.
