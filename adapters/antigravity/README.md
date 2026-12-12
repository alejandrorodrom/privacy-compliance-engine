# <img src="../../assets/logo.svg" alt="" width="36" height="36" align="top"> Adapter: Antigravity

Install the **Global Privacy Compliance Auditor** for Antigravity App / CLI (`agy`).

## Happy path (native plugin)

```bash
agy plugin install https://github.com/alejandrorodrom/privacy-compliance-engine
# or from a local checkout:
agy plugin install ./privacy-compliance-engine
```

This repo ships `.antigravity-plugin/plugin.json` so Antigravity can treat it as a plugin.

Before a Marketplace partner submit, validate locally:

```bash
agy plugin validate --strict .
```

## Alternative — one command

```bash
python3 scripts/install_skill.py --agent antigravity
# refresh: python3 scripts/install_skill.py --agent antigravity --update
```

Creates:

| Piece | Where |
|---|---|
| Local plugin | `~/.gemini/config/plugins/global-privacy-compliance-auditor/` |
| Personal skills | `~/.gemini/config/skills/…` (+ `~/.gemini/skills/`, `~/.agents/skills/`) |
| Runtime + MCP | Plugin root / `engine/` beside skill installs |

Then open the app workspace and ask for the privacy audit. Artifacts: `privacy-audit/run-<id>/`.

## MCP

Ships with the local plugin via `mcp.json`. Vendor MCPs stay separate for live deepen. (`~/.gemini/mcp.json` remains reserved for Gemini CLI.)

Investigation aid only — not certification or legal opinion.
