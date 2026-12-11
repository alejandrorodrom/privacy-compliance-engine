# Adapter: GitHub Copilot (VS Code)

Wires the portable skill and the local MCP server over stdio. Prefer a **personal (user) skill** so audit targets stay clean — same UX rule as Cursor.

## Happy path (recommended)

```bash
# from the privacy-compliance-engine clone
python3 scripts/install_skill.py --agent vscode-copilot
# --scope user → ~/.copilot/skills/… and ~/.agents/skills/… (ambos documentados)
```

Then open **any** app repo in VS Code / Copilot and ask for the privacy audit. Do **not** copy the skill into the repository under review.

| Piece | Where it lives |
|---|---|
| Skill (personal) | `~/.copilot/skills/…` y `~/.agents/skills/…` — [VS Code / GitHub docs](https://code.visualstudio.com/docs/agents/reference/agent-skills-reference) |
| Registry / collectors / MCP / `audit-runs/` | Engine clone (`cwd` of MCP = engine root) |
| Audit **target** | App repo — **read-only** for install; scan only |

Cloud sandbox sessions: personal skills may need to live under `.copilot/skills` in your **dotfiles** repo (GitHub docs); local VS Code agent mode uses `~/.copilot/skills/` directly.

Optional via GitHub CLI (same idea: prefer `--scope user`):

```bash
gh skill install --from-local . global-privacy-compliance-auditor --agent github-copilot --scope user
```

(`gh skill` defaults to **project** scope — avoid that on an audit-only target.)

## MCP (stdio)

Build once from the engine:

```bash
cd mcp-server && npm install && npm run build
```

Example MCP entry (`cwd` = **engine**, not the audited app). See also `mcp.example.json`:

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

Register under VS Code MCP / Copilot settings as applicable. The target workspace is not the MCP cwd.

## Skill vs MCP

| Piece | Role |
|---|---|
| Skill (`SKILL.md` + plays) | Intake, didactic prompts, workflow, report rules |
| MCP tools | Progressive disclosure + scan + audit artifact helpers |

## Project scope (advanced — not for audit targets)

Only if you are developing this monorepo or explicitly want a **repo-local** skill shared with contributors:

```bash
python3 scripts/install_skill.py --agent vscode-copilot --scope project --project-root .
```

→ `./.github/skills/global-privacy-compliance-auditor/` (and `.github/skills/` is appended to `.gitignore` unless `--no-ensure-gitignore`).

**Do not** use `--scope project --project-root <audited-app>` — that pollutes the product repo (and PRs) with tooling folders.

## Limits

- Not legal advice; not ISO/SOC/STAR certification.
- Code signals ≠ proof of processing or compliance.
- Never paste secrets into chat; use your local CLI sessions.

## Manual checklist

1. Skill visible under `~/.copilot/skills/…` and/or `~/.agents/skills/…` (Configure Chat → Skills, or `/skills`).
2. MCP starts with engine `cwd` (`node …/dist/index.js`).
3. `list_catalog` returns stubs; `scan_repository_privacy_signals` writes identifiers only.
4. Demo report from the engine: `python3 scripts/write_audit_artifact.py demo`.
