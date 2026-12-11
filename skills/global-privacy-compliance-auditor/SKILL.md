---
name: global-privacy-compliance-auditor
description: >
  Investigate privacy compliance for a repository and declared platforms using
  jurisdictional modules and/or international standards (ISO 27701/27001, NIST
  Privacy Framework, OWASP ASVS). Use when the user asks for a privacy audit,
  GDPR/LGPD/CCPA review, standards baseline, evidence gaps, or compliance report
  artifacts. Read-only by default; never a legal opinion or certification.
---

# Global Privacy Compliance Auditor

Engineering investigation skill. **Not legal advice. Not ISO/SOC/STAR certification.**

## Critical rules (inline — never skip)

1. Authority order: **binding law modules** → **guidance frameworks** → **platform checks** (plus only).
2. Default **read-only**. Suggest remediations without write permission. In **production**, confirm **each** change before apply; otherwise suggest only. Do **not** install or copy this skill into the audit target. Skill + runtime live in the agent environment (user skill install / plugin). Scan the target with `--root` / `--target` / MCP only. Persist audit artifacts under the **audited repo** at `privacy-audit/run-<id>/`.
3. **Never** read, echo, store, alter, or renew secret **values**. Env/secret **usage** (names, exposure) is auditable. If collectors emit `unrecognized_env_candidates` / `agent_followup`, investigate per `plays/env-usage-agent.md` and record names only. Access is user-side only. If access missing: ask to renew CLI login; if declined, record `not_collected` and continue.
4. Do not invent jurisdiction modules. Offer GitHub suggest link + optional standards mode.
5. Code signals ≠ processing proof. Missing evidence ≠ automatic non-compliance.
6. Persist every evaluation under `privacy-audit/run-<id>/` in the target repo. Close with `report/compliance-report.md` + `.json`.
7. Progressive disclosure: `list_catalog` / catalog stubs first; `retrieve_module` / platform checks on demand.
8. User-facing prompts: didactic, numbered, human labels; answer in the user's language. Templates: `references/user-prompts.md`.

## Runtime location

Prefer scripts from the installed skill runtime:

- Plugin install: `${PLUGIN_ROOT}` / `${CLAUDE_PLUGIN_ROOT}` / repo root with `registry/catalog.json`
- User skill install: `<skill>/engine/` (registry, collectors, `scripts/write_audit_artifact.py`)
- Override: `PRIVACY_ENGINE_ROOT`

## Workflow

Follow `plays/audit-run.md`. Summary:

1. Ask evaluation mode (jurisdiction / global_standards / combined) using didactic copy.
2. Select modules / optional frameworks (Todos/Ninguno supported).
3. Run intake prompts from selected modules; allow `unknown`.
4. Ask work scope + environment + platforms; probe access without capturing secrets.
5. Scan code (`privacy_inventory.py` / MCP `scan_repository_privacy_signals`).
6. Run collectors for declared platforms.
7. Map obligations ↔ controls ↔ evidence; write findings/remediations/changes artifacts.
8. Emit **compliance report** always (`report/compliance-report.md` + `.json`; `.es.md` when the user is Spanish). If the module has `out_of_scope_reminders`, list them at the end as follow-up recommendations (not findings). Prefer tech-scope obligations (`code` / `application` / `infrastructure`) when the module declares that scope. For frameworks with `report_mode: point_by_point`, also emit `report/framework-<id>.md` (every tech check) — readiness only, never a certificate.

## Tools

- Script: `scripts/privacy_inventory.py --root <path> --output <json>`
- Artifact writer: `python3 <engine>/scripts/write_audit_artifact.py init --target <repo> ...`
- MCP: `list_catalog`, `retrieve_module`, `retrieve_platform_checks`, `scan_repository_privacy_signals`, `write_audit_artifact`
- Registry: `registry/catalog.json`, `registry/jurisdictions/`, `registry/frameworks/`, `registry/platforms/`

## References

- `references/user-prompts.md`
- `references/signal-categories.md`
- `plays/audit-run.md`
- `plays/intake.md`
- `plays/platform-collect.md`
- `plays/env-usage-agent.md`
- `plays/report-assembly.md`
