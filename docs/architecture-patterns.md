# Architecture patterns (official large skill repos)

Lessons adopted from agentskills.io, google/skills, AWS Agent Toolkit, MicrosoftDocs/Agent-Skills, OWASP secure-agent-playbook, Cloudflare agent-skills RFC, Supabase agent-skills, and DigitalOcean App Platform skills.

| Pattern | Source | Adoption here |
|---|---|---|
| Progressive disclosure (catalog → SKILL → references) | Spec / AWS / Google / CF | `registry/catalog.json` tier 1; jurisdiction/framework modules tier 2; `sources/` + plays tier 3. Keep `SKILL.md` short. |
| Skills as folders + `references/` shards | Google | Data modules under `registry/jurisdictions|frameworks|platforms/`; not one giant JSON blob. |
| Agents / skills / **plays** + templates + data | OWASP | `plays/` for long procedures; `templates/audit-run/` for artifacts; ASVS/data via registry. |
| MCP `search` + `retrieve` at runtime | AWS | Tools: `list_catalog`, `retrieve_module`, `retrieve_platform_checks`, `scan_repository_privacy_signals`, `write_audit_artifact`. |
| Index with URL + SHA-256 | Cloudflare RFC | `registry/sources/manifest.json` digests for mirrored artifacts. |
| Fresh docs via fetch | Microsoft | `check_normative_versions.py --update`. |
| Critical safety rules **inline** in SKILL.md | Supabase | Permission gates, no-secrets, no-certification, prod confirm live in SKILL body. |
| Router → subdomain packs | DigitalOcean | One auditor skill; route by jurisdiction/platform id. Credentials stay user-side. |
| Read-only + drop huge context after task | AWS security | Collectors read-only; persist artifacts; do not re-inject dumps into chat. |
| Plugin / marketplace | AWS, OWASP, Codex | `plugin.json` + `.agents/plugins/marketplace.json`. |

**Not adopted:** one skill per law. Scale by **data modules** + a single portable skill.

Authority order is fixed: binding law → guidance frameworks → platform plus. Platform checks never replace law or certification.
