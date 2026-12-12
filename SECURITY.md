# Security Policy

[Español](./SECURITY.es.md)

## Supported versions

Security fixes are applied to the **latest published** release of this
repository (skill / engine / MCP). Older tags are not patched; please upgrade.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Prefer one of:

1. [GitHub Security Advisories](https://github.com/alejandrorodrom/privacy-compliance-engine/security/advisories/new) (private report) — preferred, or
2. Contact the maintainer via [GitHub profile](https://github.com/alejandrorodrom) if advisories are unavailable.

Include:

- Affected version / commit / install path (plugin vs local skill)
- Steps to reproduce
- Impact assessment (if known)

### Response and disclosure timelines

- You should receive an **acknowledgement within 14 days** of a complete report.
- We aim to publish a fix or mitigation for confirmed medium-or-higher issues
  within **90 days** of acknowledgement, or to agree a coordinated disclosure
  date if more time is needed.
- Please do **not** disclose publicly until a fix is available or 90 days have
  passed after acknowledgement (whichever comes first), unless we agree otherwise.

## Scope

This project is a **read-only-by-default** privacy-compliance audit scaffold
(agent skill + registry + collectors + optional MCP). Report issues that could:

- Cause the engine, collectors, or MCP to **read, log, or transmit secret values**
  (tokens, passwords, API keys) instead of names / exposure patterns only
- Bypass the production / `apply_changes` confirmation gates
- Exfiltrate audited-repo contents or agent session credentials without user consent
- Turn collectors into unauthorized remote access tooling

Out of scope: legal interpretation of jurisdiction modules, certification claims
(ISO/SOC/STAR), and third-party cloud platforms themselves.

## Verifying release artifacts

When GitHub Releases include SLSA provenance attestations, after downloading:

```bash
gh attestation verify --repo alejandrorodrom/privacy-compliance-engine ./privacy-compliance-*.zip
```
