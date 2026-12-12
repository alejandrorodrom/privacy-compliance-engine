# <img src="../../assets/logo.svg" alt="" width="36" height="36" align="top"> Adapter: Claude Code

Install the **Global Privacy Compliance Auditor** plugin in Claude Code.

## Happy path (native)

```text
/plugin install alejandrorodrom/privacy-compliance-engine
```

Or:

```bash
claude plugin marketplace add alejandrorodrom/privacy-compliance-engine
claude plugin install global-privacy-compliance-auditor@privacy-compliance-engine --scope user
```

Open the app repo and request the audit. Artifacts: `privacy-audit/run-<id>/` in that repo.

## Alternative — one command

```bash
python3 scripts/install_skill.py --agent claude-code --update
```

→ `~/.claude/skills/…` + `engine/` runtime.

Manifests in this repo: `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`.

Investigation aid only — not legal advice or certification.
