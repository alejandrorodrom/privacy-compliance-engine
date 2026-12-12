# <img src="../../assets/logo.svg" alt="" width="36" height="36" align="top"> Adapter: Codex / ChatGPT desktop

Install the **Global Privacy Compliance Auditor** plugin in Codex.

## Happy path (native)

```bash
codex plugin marketplace add alejandrorodrom/privacy-compliance-engine
codex plugin add global-privacy-compliance-auditor@privacy-compliance-engine
```

Restart / new session so skills load. Open the app repo; artifacts go to `privacy-audit/run-<id>/`.

## Alternative — one command

```bash
python3 scripts/install_skill.py --agent codex --update
```

→ `~/.agents/skills/…` and `~/.codex/skills/…` + `engine/` runtime.

Manifests: `.codex-plugin/plugin.json`, `.agents/plugins/marketplace.json`.

MCP: `install_skill.py --agent codex` installs `engine/mcp-server` + `mcp.registration.json` and merges into `~/.codex/mcp.json` when that file is used. Skill Python scripts remain the fallback.

Investigation aid only.
