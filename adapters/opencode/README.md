# <img src="../../assets/logo.svg" alt="" width="36" height="36" align="top"> Adapter: OpenCode

Install the **Global Privacy Compliance Auditor** skill (+ engine runtime) for OpenCode.

## Happy path — one command

```bash
python3 scripts/install_skill.py --agent opencode
# refresh: python3 scripts/install_skill.py --agent opencode --update
```

→ `~/.config/opencode/skills/global-privacy-compliance-auditor/` (+ `engine/`)  
→ also mirrors under `~/.agents/skills/` (OpenCode compatibility path)

Start a **new OpenCode session**, open the app repo, and ask for the privacy audit. Artifacts: `privacy-audit/run-<id>/`.

## Project scope (this engine monorepo only)

```bash
python3 scripts/install_skill.py --agent opencode --scope project --project-root .
```

→ `.opencode/skills/…` and `.agents/skills/…` (do **not** use on an audit target).

## MCP

User-scope install merges `privacy-compliance` into `~/.config/opencode/mcp.json` when registration is enabled. Vendor MCPs are separate.

Investigation aid only — not certification or legal opinion.
