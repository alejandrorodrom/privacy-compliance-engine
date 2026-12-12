# <img src="../../assets/logo.svg" alt="" width="36" height="36" align="top"> Adapter: Gemini CLI

Install the **Global Privacy Compliance Auditor** skill (+ engine runtime) for Gemini CLI.

## Happy path — one command

```bash
python3 scripts/install_skill.py --agent gemini
# refresh: python3 scripts/install_skill.py --agent gemini --update
```

→ `~/.gemini/skills/global-privacy-compliance-auditor/` (+ `engine/` with registry, collectors, mcp-server)  
→ also mirrors under `~/.agents/skills/` (Gemini alias)

Then open the **app** repo and ask for the privacy audit. Artifacts: `privacy-audit/run-<id>/`.

## Optional native (skill only)

Gemini’s own installer copies the `SKILL.md` folder but **not** our engine runtime:

```bash
gemini skills install https://github.com/alejandrorodrom/privacy-compliance-engine \
  --path skills/global-privacy-compliance-auditor
```

Prefer `install_skill.py` so collectors/registry/MCP ship under `engine/`.

## MCP

User-scope install merges `privacy-compliance` into `~/.gemini/mcp.json` (disable with `--no-register-mcp`). Vendor cloud MCPs remain separate (live deepen only).

Investigation aid only — not certification or legal opinion.
