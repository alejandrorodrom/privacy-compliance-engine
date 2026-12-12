# <img src="../../assets/logo.svg" alt="" width="36" height="36" align="top"> Adapter: Gemini CLI

Install the **Global Privacy Compliance Auditor** skill (+ engine runtime) for Gemini CLI.

## Happy path — one command (recommended)

```bash
python3 scripts/install_skill.py --agent gemini
# refresh: python3 scripts/install_skill.py --agent gemini --update
```

→ `~/.gemini/skills/global-privacy-compliance-auditor/` (+ `engine/` with registry, collectors, mcp-server)  
→ also mirrors under `~/.agents/skills/` (Gemini alias)

Then open the **app** repo and ask for the privacy audit. Artifacts: `privacy-audit/run-<id>/`.

## Native extension (gallery / whole repo)

Root `gemini-extension.json` enables:

```bash
gemini extensions install https://github.com/alejandrorodrom/privacy-compliance-engine
```

That path loads skills under `skills/` and the bundled `privacy-compliance` MCP (`${extensionPath}`). For gallery indexing, add the GitHub topic `gemini-cli-extension` on the public repo (About). Prefer `install_skill.py` when you want the mirrored `engine/` layout beside the skill.

## Optional — skill folder only

Gemini’s skill installer copies the `SKILL.md` folder but **not** our engine runtime:

```bash
gemini skills install https://github.com/alejandrorodrom/privacy-compliance-engine \
  --path skills/global-privacy-compliance-auditor
```

## MCP

User-scope install merges `privacy-compliance` into `~/.gemini/mcp.json` (disable with `--no-register-mcp`). Vendor cloud MCPs remain separate (live deepen only).

Investigation aid only — not certification or legal opinion.
