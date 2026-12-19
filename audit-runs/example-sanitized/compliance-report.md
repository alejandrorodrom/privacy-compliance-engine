# Compliance report

**Run:** example-sanitized  
**Mode:** combined  
**Frameworks report mode:** `touched`

> This compliance report is an investigation artifact only. It is not a legal opinion, certification (ISO/SOC/STAR/etc.), or proof of compliance or non-compliance.

> **Catalog:** 5/5 selected modules with `review_status: unverified` — Catalog modules are research stubs (review_status=unverified unless marked otherwise). Not legal advice. Verify cited articles against the official text before publication.

## Executive summary
- Product findings: pass=0, fail=0, gap=3
- Tooling / not collected: 38 (not_collected=0, tooling_incomplete=0, needs_manual=38, skipped_by_user=0)
- Priorities:
- **P1** [gap] Cuando aplique consentimiento: libre, específico, informado e inequívoco; acción afirmativa clara; granularidad por finalidades; carga de la prueba; persistir prueba (arts. 4(11), 7). El acceso/almace
- **P1** [gap] Retirada del consentimiento tan fácil como darlo; efecto en flags/jobs/downstream; no condicionar el servicio a consentimiento innecesario.
- **P1** [gap] Si el producto almacena o accede a información en el equipo terminal del usuario (cookies, SDK, storage local): consentimiento previo con información clara, salvo transmisión de una comunicación o lo 

## Run index
- [Findings](findings/)
- [Frameworks](frameworks/)
- [Code / inventory](code/)
- [Platforms](platforms/)
- [Initial questionnaire](intake/)
- [Manifest](manifest.json) · [Scope](scope.md)

## Priority findings (P0/P1)
- **P1** [gap] Cuando aplique consentimiento: libre, específico, informado e inequívoco; acción afirmativa clara; granularidad por finalidades; carga de la prueba; persistir prueba (arts. 4(11), 7). El acceso/almace — Strong negative pattern for `tech_consent_capture` (GDPR Arts. 4(11), 7): Cuando aplique consentimiento: libre, específico, informado e inequívoco; acción afirmativa clara; gran… (`findings/` → `finding-auto-eu-gdpr-tech_consent_capture`)
- **P1** [gap] Retirada del consentimiento tan fácil como darlo; efecto en flags/jobs/downstream; no condicionar el servicio a consentimiento innecesario. — Strong negative pattern for `tech_consent_withdraw` (GDPR Art. 7(3)–(4)): Retirada del consentimiento tan fácil como darlo; efecto en flags/jobs/downstream; no condicionar el se… (`findings/` → `finding-auto-eu-gdpr-tech_consent_withdraw`)
- **P1** [gap] Si el producto almacena o accede a información en el equipo terminal del usuario (cookies, SDK, storage local): consentimiento previo con información clara, salvo transmisión de una comunicación o lo  — Strong negative pattern for `tech_device_access_consent` (Directive 2002/58/EC Art. 5(3); GDPR Art. 7 (contexto)): Si el producto almacena o accede a información en el equipo te… (`findings/` → `finding-auto-eu-gdpr-tech_device_access_consent`)

Full functional/technical detail for all findings: `findings/` and `compliance-report.json`.

## Tooling limits / not collected
These items are **not product gaps** (38 total):
- [needs_manual] Inventariar en código/esquemas/config dónde viven datos personales y categorías especiales (tablas, buckets, logs, colas, analytics, backups) y qué sistemas los tratan.
- [needs_manual] Modelar en producto la base jurídica del tratamiento (art. 6: consentimiento, contrato, obligación legal, interés vital, interés público, interés legítimo) y no capturar sin base aplicable.
- [needs_manual] Detectar categorías especiales (art. 9) y datos relativos a condenas/infracciones (art. 10); restringir a excepciones aplicables; acceso/cifrado reforzados.
- [needs_manual] Finalidades determinadas, explícitas y legítimas en código; no tratar de forma incompatible; nueva base/información si cambia la finalidad.
- [needs_manual] Adecuación, pertinencia y limitación a lo necesario; sin PII sobrante en logs/debug/telemetría.
- [needs_manual] Exactitud y actualización; soporte técnico de rectificación de datos inexactos.
- [needs_manual] Información clara y accesible cuando los datos se recogen del interesado (arts. 12–13): identidad del responsable, finalidades, bases, destinatarios, transferencias, plazos, derechos, contacto DPO si 
- [needs_manual] Canal técnico para derecho de acceso (copia de datos y metadatos del art. 15).
- [needs_manual] API/UI de rectificación de datos inexactos o incompletos (art. 16). La comunicación a destinatarios (art. 19) vive en tech_recipient_notice.
- [needs_manual] Supresión («derecho al olvido») cuando procedan las causales del art. 17; borrado en stores/backups/downstream según diseño. Propagación a destinatarios vía tech_recipient_notice.
- [needs_manual] Restricción del tratamiento (art. 18): marcar/bloquear procesamiento mientras se resuelve contestación o reclamación.
- [needs_manual] Portabilidad en formato estructurado, de uso común y lectura mecánica; transmisión directa a otro responsable cuando sea técnicamente posible.
- [needs_manual] Oposición al tratamiento basado en interés legítimo/interés público (art. 21(1)), con efecto en flags/pipelines. La oposición absoluta a marketing directo (art. 21(2)–(3)) y el canal ePrivacy de corre
- [needs_manual] Si hay decisiones automatizadas/perfiles con efectos jurídicos o significativamente similares: salvaguardas, intervención humana, derecho a expresar punto de vista e impugnación.
- [needs_manual] Medios electrónicos para ejercer derechos; facilitar el ejercicio (art. 12); autenticación razonable de identidad.
- [needs_manual] Limitación del plazo de conservación; jobs de TTL/purga en stores, logs y backups digitales alineados a finalidad.
- [needs_manual] Protección de datos desde el diseño y por defecto: medidas técnicas que implementen principios (minimización, seudonimización) por defecto.
- [needs_manual] Autenticación/autorización fuerte; control de acceso; separación de roles admin vs app.
- [needs_manual] Medidas técnicas adecuadas al riesgo: confidencialidad, integridad, disponibilidad y resiliencia; seudonimización/cifrado; capacidad de restauración; evaluación regular de eficacia.
- [needs_manual] Logs de acceso/cambio a PII con retención controlada; sin volcar PII innecesaria; soporte a accountability y detección de incidentes.
- [needs_manual] Controles técnicos contra acceso/revelación no autorizados (egress, secrets, least privilege en APIs y buckets).
- [needs_manual] Cifrado en tránsito y en reposo como medida técnica apropiada al riesgo (art. 32(1)(a) lo enumera como ejemplo, no mandato absoluto de at-rest para todo PII). Especialmente relevante con categorías es
- [needs_manual] Backups digitales con controles de acceso, cifrado y alineación a retención/supresión; restauración de disponibilidad.
- [needs_manual] Encargados (processors) solo tratan bajo instrucciones documentadas; scope de integraciones SaaS/cloud; prohibir usos distintos; sub-encargados controlados.
- [needs_manual] Inventariar plataformas externalizadas que tratan PII; bindings/permisos mínimos; señales de que el encargado ayuda en derechos e incidentes.
- … and 13 more (see JSON / findings)

## Evidence
- See this run's `code/`, `platforms/`, and initial questionnaire (`intake/`) folders.

## Risks
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Elevated residual risk until a control is implemented or evidenced.
- Elevated residual risk until a control is implemented or evidenced.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
- Unknown until control presence is confirmed or ruled out.
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Elevated residual risk until a control is implemented or evidenced.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.

## Remediations
- (no remediations)

## Accepted / applied changes
- No changes applied

## Counts
- evaluated: 41
- pass: 0 — reasonable evidence for the control
- fail: 0 — evidence against the control
- gap: 3 — missing product evidence (not a sanction)
- not_collected: 0 — not collected
- tooling_incomplete: 0 — engine limitation
- needs_manual: 38 — human follow-up
- skipped_by_user: 0 — intentionally skipped
- not_applicable: 0 — not applicable to observed stack
- suggested: 0 — proposed remediation, not applied
- applied: 0 — change executed in this run
- rejected: 0 — change rejected by the user

## Out-of-scope reminders (jurisdiction)
**Jurisdiction modules only** on this landing. Framework reminders → `frameworks/`. Not code findings:

- **Data Protection Officer (DPO)** — Assess mandatory appointment (Art. 37), publish contact details and ensure independence — organizational, not a code scan. (GDPR Arts. 37–39)
- **Data protection impact assessment (DPIA) and prior consultation** — Perform a documented DPIA for high-risk processing (Art. 35); consult the authority if residual risk remains high (Art. 36). (GDPR Arts. 35–36; EDPB guidelines on DPIA)
- **Records of processing activities (RoPA)** — Keep formal Art. 30 records (subject to SME exceptions) — beyond code signals. (GDPR Art. 30)
- **Breach notice to the supervisory authority (≤72 h) and to the data subject** — Beyond detect/escalate and recordkeeping: procedures to notify the supervisory authority without undue delay and, where feasible, within 72 hours (Art. 33); communicate to the data subject if high risk (Art. 34). (GDPR Arts. 33–34)
- **Rights attention SLAs (~1 month) and supervisory authority complaints** — The module requires a technical channel; separately respond within one month (extendable by two with notice) and support supervisory authority complaint paths. (GDPR Arts. 12, 77)
- **International transfer mechanisms (adequacy / SCCs / BCRs)** — This run flags technical egress; formalize a Chapter V mechanism (adequacy, 2021/914 SCCs, BCRs, codes/certification or Art. 49 derogations) with legal; consider TIA per EDPB guidance. A foreign destination alone is never an automatic gap. (GDPR Arts. 44–49; Decision (EU) 2021/914; Commission adequacy decisions (e.g. (EU) 2026/179 Brazil; (EU) 2023/1795 EU-US DPF); EDPB Recommendations 01/2020)
- **Processor contracts / Art. 28 terms** — Formalize an Art. 28 contract (instructions, confidentiality, sub-processors, assistance on rights/breaches, deletion/return) beyond cloud config. If Art. 26 joint control applies, the arrangement between controllers is separate (remind_joint_controller_arrangement). (GDPR Art. 28)
- **EU representative (Art. 27) / one-stop-shop** — If no EU establishment but Art. 3(2) applies: appoint a representative; coordinate lead authority if established (one-stop-shop). (GDPR Arts. 27, 56)
- **Organizational security measures and accountability** — Arts. 5(2) and 32 also require organizational measures and demonstrable compliance; this engine only covered the digital technical layer. (GDPR Arts. 5(2), 24, 32)
- **Supervisory authority / EDPB cooperation** — Prepare for supervisory authority requests, investigations and EDPB guidance — not covered by the technical scan. (GDPR Arts. 31, 51–59; EDPB)
- **This module does not integrally cover the GDPR or ePrivacy** — Covers only controls investigable in the technical stack. Legal, organizational, physical, national ePrivacy and authority-filing duties stay out of scope or as reminders. (GDPR; Directive 2002/58/EC)
- **National transposition of the ePrivacy Directive** — Arts. 5(3) and 13 apply through Member State law. This EU module gives the technical signal; it does not replace analysis of the specific national statute. (Directive 2002/58/EC Arts. 5(3), 13)
- **Digital Omnibus and withdrawn ePrivacy Regulation — not current duties** — The ePrivacy Regulation proposal (2017/0003) was withdrawn in 2025. Digital Omnibus (2025/0360, COM(2025) 837) remains in procedure: Council mandate agreed in Coreper on 21/10/2026; Parliament stage 'Awaiting committee decision' (ITRE-LIBE) as of 17/12/2026; no trilogues and no OJ text. Do not model cookie banners or breach deadlines from unpublished texts. Watched in registry/sources/legislative-watch.json (scripts/check_legislative_watch.py). Distinct from the Digital Omnibus on AI (Regulation (EU) 2026/1744), which is in force. (Procedure 2017/0003/COD (withdrawn); Procedure 2025/0360/COD (pending — OEIL checked 2026-12-17))
- **Joint-controller arrangement (Art. 26)** — Beyond technical signals: a transparent arrangement of roles, essence available to the data subject, and a contact point. The scanner does not draft the contract. (GDPR Art. 26)
- **Art. 32 encryption — risk-based example, not an absolute mandate** — Art. 32(1)(a) lists pseudonymisation and encryption among appropriate measures. Missing universal encryption, SIEM, lockfile or SAST is not an automatic gap. (GDPR Art. 32)
- **Member State specifications (Arts. 6(2)–(3), 8, 9(4), 23, Ch. IX)** — Art. 8 age threshold, extra sensitive categories, restrictions and national sector rules stay outside this generic EU module. (GDPR Arts. 6(2)–(3), 8, 9(4), 23, Chapter IX)

## Point-by-point framework reports
- **iso27701**: 0 listed / 51 in module → `frameworks/framework-iso27701.md` (pass=0, fail=0, gap=0, omitted=51)
- **iso27001**: 0 listed / 93 in module → `frameworks/framework-iso27001.md` (pass=0, fail=0, gap=0, omitted=93)
- **nist-pf**: 0 listed / 100 in module → `frameworks/framework-nist-pf.md` (pass=0, fail=0, gap=0, omitted=100)
- **asvs**: 0 listed / 345 in module → `frameworks/framework-asvs.md` (pass=0, fail=0, gap=0, omitted=345)

## How to read this report
- This is a **technical investigation** artifact, not legal advice or ISO/SOC/STAR certification.
- Short landing: P0/P1 here; detail in `findings/` and `compliance-report.json`; frameworks under `frameworks/`.
- `tooling_incomplete` / `skipped_by_user` / `not_collected` / `not_applicable` are not product failures.
