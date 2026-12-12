# User-facing prompt templates (didactic)

## Language (hard rule)

1. Detect the **chat language** from the user’s messages (any language the LLM can use). Prefer an explicit BCP-47 tag when useful (`es`, `en`, `pt-BR`, `fr`, …).
2. **All** user-facing chat (questions, options, glosses, closings) and **user-facing report prose** must be in that language. Do not default to Spanish or English just because these templates show examples in those languages.
3. Templates below are **meaning + structure**. Render them in the chat language; keep numbered choices **1 / 2 / 3** (and the same option semantics). Technical status tokens (`pass`, `fail`, `gap`, `skipped_by_user`, …) and file paths stay as-is; explain them in the chat language.
4. Law **acronyms / short official names** stay stable (GDPR, LGPD, LPDP, CCPA/CPRA, …). Localize the **country/region** wording (e.g. “Peru”, “Pérou”, “Unión Europea” / “European Union” / “Union européenne”).
5. Never show bare module ids (`pe-lpdp`, `PE-LPDP`) as the only label. Use catalog `display_name`, adapting the country/region part to the chat language when needed.
6. Do **not** say “Intake” to the user. Use a natural phrase for **initial questionnaire** (ES: *cuestionario inicial*, PT: *questionário inicial*, FR: *questionnaire initial*, DE: *Einstiegsfragebogen*, …). Disk folder may stay `intake/`.

Record `report_locale` (and optional `user_facing_report` path) in the run `manifest.json` / intake selection when known.

## Mode selection (first question — mandatory)

**Meaning to convey**

1. By country / local law — binding rules for the country or locality they pick (list available modules with country/region + law).
2. International standards only — ISO/IEC 27701, ISO/IEC 27001, NIST Privacy Framework, OWASP ASVS; does **not** say whether they meet a country’s law.
3. Combined (recommended) — local law + those standards.

Ask for **1**, **2**, or **3**. If their country is missing, offer the GitHub suggest-module link.

**Example (es)**

> Antes de empezar, elige **cómo** quieres la revisión:
>
> **1. Por país (ley local)** — reglas del país o localidad que elijas. Hoy hay módulos para: Perú (LPDP), Colombia (Ley 1581), México (LFPDPPP), Ecuador (LOPDP), Brasil (LGPD), Chile (Ley 19.628 / 21.719), Unión Europea (GDPR), California / EE. UU. (CCPA/CPRA), Reino Unido (UK GDPR), Argentina (Ley 25.326), Uruguay (Ley 18.331), Canadá (PIPEDA).  
> **2. Solo estándares internacionales** — ISO/IEC 27701 (privacidad), ISO/IEC 27001 (seguridad), NIST Privacy Framework (riesgos de privacidad), OWASP ASVS (seguridad de aplicaciones). No dice si cumples la ley de un país.  
> **3. Combinado (recomendado)** — ley local del país/localidad + esos estándares.  
>
> Escribe **1**, **2** o **3**. Si tu país no está, dímelo: te paso el enlace de GitHub para proponerlo.

**Example (en)**

> Before we start, choose **how** you want the review:
>
> **1. By country (local law)** — rules for the country or locality you pick. Modules available today: Peru (LPDP), Colombia (Law 1581), Mexico (LFPDPPP), Ecuador (LOPDP), Brazil (LGPD), Chile (Law 19.628 / 21.719), European Union (GDPR), California / USA (CCPA/CPRA), United Kingdom (UK GDPR), Argentina (Law 25.326), Uruguay (Law 18.331), Canada (PIPEDA).  
> **2. International standards only** — ISO/IEC 27701 (privacy), ISO/IEC 27001 (security), NIST Privacy Framework, OWASP ASVS. Does **not** say whether you meet a country’s law.  
> **3. Combined (recommended)** — local law for that country/locality + those standards.  
>
> Reply with **1**, **2**, or **3**. If your country is missing, tell me and I’ll share the GitHub link to propose it.

For any other chat language: same structure and facts; translate the prose.

## Jurisdiction selection (after mode 1 or 3)

Use catalog `display_name` (country/region + law), localized as in the language rule. Number the options. Allow multi-select when the product covers several markets. Refresh from `registry/catalog.json` (`kind: jurisdiction`); do not invent modules.

**Meaning:** “Which country or locality (and its law) should this audit use?” + numbered list + “reply with the number(s); if missing, say so.”

**Example list labels (adapt country names to chat language)**

1. Peru — LPDP  
2. Colombia — Law 1581  
3. Mexico — LFPDPPP  
4. Ecuador — LOPDP  
5. Brazil — LGPD  
6. Chile — personal data protection (Law 19.628 / 21.719)  
7. European Union — GDPR  
8. United States (California) — CCPA/CPRA  
9. United Kingdom — UK GDPR + DPA 2018  
10. Argentina — Law 25.326 (PDPA)  
11. Uruguay — Law 18.331  
12. Canada — PIPEDA  

## Initial questionnaire (user-facing name)

User label = natural equivalent of **initial questionnaire** in the chat language (never “Intake”). Internal path: `intake/`.

## Optional frameworks

**Meaning:** Beyond the baseline set (ISO 27701 / 27001, NIST PF, ASVS), offer optional frameworks; default **None** (option 10); warn hard before **All** (~1.5k checks); densified frameworks (e.g. ISO/IEC 27701) emit point-by-point readiness reports (`touched` by default) — not a certificate.

Render the numbered list in the chat language (names of standards can stay English).

## Access prep (initial — probe first, ask only if missing)

After repo/environment probe: platforms with `access_ok` need **no** setup prompt (brief status only). For each **missing** platform (mapped or **ad-hoc**), ask in the chat language:

- No usable access yet to **{platform}** ({reason}).
- Prefer read-only session MCP/plugin/CLI; never paste tokens in chat.
- Connector options: {bullets}.
- **1** credential already in env / `.env` (no paste) — retry  
- **2** user will CLI/MCP login and say ready  
- **3** skip block (`skipped_by_user` — not a product gap)

If a connector is loaded but probe failed, say so and still offer 1/2/3.

## Access renew (mandatory — never silent skip)

Same three options during collect when access is missing. Explain which human-titled checks need that access. Never promote a silent skip to product `gap`.

## Production change

Confirm each production change in the chat language before apply; otherwise suggestion only.

## Closing summary gloss

Explain counts in the chat language (keep status tokens in English):

- **pass** — reasonable evidence for the control  
- **fail** — evidence against the control  
- **gap** — missing product evidence after collection (not a legal ruling)  
- **not_collected** / **tooling_incomplete** / **needs_manual** / **not_applicable** / **skipped_by_user** — not product gaps  
- **suggested** / **applied** / **rejected** — remediation proposed / applied / declined  

Also: scope line (evaluated vs module obligations); jurisdiction `out_of_scope_reminders` on the root report; frameworks under `frameworks/`; suggest `.gitignore` for `privacy-audit/` if needed; investigation-only disclaimer.

## Reports and locale

See `plays/report-assembly.md`. Chat language drives which landing MD you point the user to and any extra localized landing you write after `finalize`.
