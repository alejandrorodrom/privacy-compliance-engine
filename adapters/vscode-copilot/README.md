# <img src="../../assets/logo.svg" alt="" width="36" height="36" align="top"> Adapter: GitHub Copilot (VS Code)

Install the **Global Privacy Compliance Auditor** plugin for Copilot / Agent Plugins.

## Happy path (native)

1. Enable agent plugins if needed (`chat.plugins.enabled`).
2. Command Palette → **Chat: Install Plugin from Source**.
3. Paste `https://github.com/alejandrorodrom/privacy-compliance-engine` (User scope).
4. Open the **app** repo and ask for the privacy audit.

Alternative: *Add Marketplace* → `alejandrorodrom/privacy-compliance-engine`, then Install the plugin. Deep link pattern: `vscode://chat-plugin/install?source=alejandrorodrom%2Fprivacy-compliance-engine&plugin=global-privacy-compliance-auditor`.

Artifacts: `<app>/privacy-audit/run-<id>/`.

## Alternative — one command

```bash
python3 scripts/install_skill.py --agent vscode-copilot --update
```

→ `~/.copilot/skills/…` and `~/.agents/skills/…` (+ `engine/` runtime). The script also prints the native Install-from-Source hint.

## MCP

`install_skill.py --agent vscode-copilot` installs `engine/mcp-server` (with `run.mjs`), writes `mcp.registration.json`, and merges into `~/.copilot/mcp.json` / `~/.vscode/mcp.json` when those configs exist. Native “Install Plugin from Source” also ships root `mcp.json` from this repo. See `adapters/vscode-copilot/mcp.example.json`. Keep audit outputs on the target repo.

Investigation aid only — not legal advice or certification.
