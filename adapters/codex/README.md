# Adapter: Codex / ChatGPT desktop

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

Investigation aid only.
