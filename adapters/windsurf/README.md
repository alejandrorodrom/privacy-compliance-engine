# <img src="../../assets/logo.svg" alt="" width="36" height="36" align="top"> Adapter: Windsurf / Devin Local

Install the **Global Privacy Compliance Auditor** skill/plugin in Devin / Windsurf.

## Happy path (native)

In Devin Desktop / Devin Local: **Customize → Plugins → Add plugin → From repository** → `alejandrorodrom/privacy-compliance-engine` (personal/user scope).

This repo ships `.devin-plugin/plugin.json` (Devin plugin manifest). Optional CLI: `devin plugins install` (see Devin docs). Prefer global/personal scope so audited apps stay clean.

Artifacts: `<app>/privacy-audit/run-<id>/`.

## Alternative — one command

```bash
python3 scripts/install_skill.py --agent windsurf --update
```

→ `~/.config/devin/skills/…` and `~/.agents/skills/…` + `engine/` runtime.

Also installs into documented legacy paths when using `--scope project` on this monorepo only.

## MCP

`install_skill.py --agent windsurf` installs `engine/mcp-server` + `mcp.registration.json` and merges into `~/.config/devin/mcp_config.json` / `~/.codeium/windsurf/mcp_config.json` when present. See `adapters/windsurf/mcp.example.json`. **Vendor** MCPs are only for live deepen. Keep run outputs on the audited repo.

Investigation aid only — not certification or legal opinion.
