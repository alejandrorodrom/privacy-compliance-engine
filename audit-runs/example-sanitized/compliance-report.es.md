# Informe de cumplimiento

**Run:** example-sanitized  
**Modo:** combined  
**Frameworks report mode:** `touched`

> Este informe de cumplimiento es solo un artefacto de investigación. No es una opinión legal, certificación (ISO/SOC/STAR/etc.) ni prueba de cumplimiento o incumplimiento.

> **Catálogo:** 5/5 módulos seleccionados con `review_status: unverified` — Los módulos del catálogo son stubs de investigación (review_status=unverified salvo marca en contrario). No es asesoría legal. Cotejar artículos citados con el texto oficial antes de publicar.

## Resumen ejecutivo
- Hallazgos de producto: pass=0, fail=0, gap=3
- Limitaciones / no recolectado: 38 (not_collected=0, tooling_incomplete=0, needs_manual=38, skipped_by_user=0)
- Prioridades:
- **P1** [gap] Where consent applies: freely given, specific, informed, and unambiguous; a clear affirmative action; granularity by purpose; burden of proof; persist proof (Arts. 4(11), 7). Terminal access or storag
- **P1** [gap] Withdrawal of consent as easy as giving it; effect on flags, jobs, and downstream systems; do not condition the service on unnecessary consent.
- **P1** [gap] If the product stores or accesses information on the user's terminal equipment (cookies, SDKs, local storage): prior consent with clear information, except for transmission of a communication or what 

## Índice del run
- [Hallazgos](findings/)
- [Frameworks](frameworks/)
- [Código / inventario](code/)
- [Plataformas](platforms/)
- [Cuestionario inicial](intake/)
- [Manifest](manifest.json) · [Alcance](scope.md)

## Hallazgos prioritarios (P0/P1)
- **P1** [gap] Where consent applies: freely given, specific, informed, and unambiguous; a clear affirmative action; granularity by purpose; burden of proof; persist proof (Arts. 4(11), 7). Terminal access or storag — Strong negative pattern for `tech_consent_capture` (GDPR Arts. 4(11), 7): Where consent applies: freely given, specific, informed, and unambiguous; a clear affirmative action; g… (`findings/` → `finding-auto-eu-gdpr-tech_consent_capture`)
- **P1** [gap] Withdrawal of consent as easy as giving it; effect on flags, jobs, and downstream systems; do not condition the service on unnecessary consent. — Strong negative pattern for `tech_consent_withdraw` (GDPR Art. 7(3)–(4)): Withdrawal of consent as easy as giving it; effect on flags, jobs, and downstream systems; do not condi… (`findings/` → `finding-auto-eu-gdpr-tech_consent_withdraw`)
- **P1** [gap] If the product stores or accesses information on the user's terminal equipment (cookies, SDKs, local storage): prior consent with clear information, except for transmission of a communication or what  — Strong negative pattern for `tech_device_access_consent` (Directive 2002/58/EC Art. 5(3); GDPR Art. 7 (context)): If the product stores or accesses information on the user's ter… (`findings/` → `finding-auto-eu-gdpr-tech_device_access_consent`)

Detalle funcional/técnico de todos los hallazgos: carpeta `findings/` y `compliance-report.json`.

## Limitaciones del tooling / no recolectado
Estos ítems **no son gaps de producto** (38 en total):
- [needs_manual] Inventory in code, schemas, and config where personal data and special categories (sensitive data) live (tables, buckets, logs, queues, analytics, backups) and which systems process them.
- [needs_manual] Model the lawful basis for processing in the product (Art. 6(1): consent, contract, legal obligation, protecting life, a public task, or a legitimate aim of the controller) and do not collect data wit
- [needs_manual] Detect special categories of personal data (Art. 9) and data relating to criminal convictions and offences (Art. 10); restrict processing to applicable exceptions; stronger access control and encrypti
- [needs_manual] Specified, explicit, and legitimate purposes in code; no incompatible further processing; a new basis and fresh information if the purpose changes.
- [needs_manual] Adequate, relevant, and limited to what is necessary; no surplus personal data in logs, debug output, or telemetry.
- [needs_manual] Accuracy and keeping personal data up to date; technical support for rectifying inaccurate data.
- [needs_manual] Clear information when personal data are collected from the data subject (Arts. 12–13): controller identity, purposes, bases, recipients, transfers, time limits, rights, and DPO contact where it appli
- [needs_manual] Technical channel for the right of access (a copy of the personal data and Art. 15 metadata).
- [needs_manual] API/UI to rectify inaccurate or incomplete personal data (Art. 16). Notice to recipients (Art. 19) lives in tech_recipient_notice.
- [needs_manual] Erasure (right to be forgotten) where an Art. 17 ground applies; deletion in stores, backups, and downstream systems as designed. Propagation to recipients via tech_recipient_notice.
- [needs_manual] Restriction of processing (Art. 18): mark or block processing while a challenge or claim is resolved.
- [needs_manual] Portability in a structured, commonly used, machine-readable format; direct transmission to another controller where technically feasible.
- [needs_manual] Right to object to processing based on a public task or a legitimate aim of the controller (Art. 21(1)), with effect on flags and pipelines. The absolute objection to direct marketing (Art. 21(2)–(3))
- [needs_manual] Where automated decisions or profiling produce legal or similarly significant effects: safeguards, human intervention, and the right to express a point of view and to contest the decision.
- [needs_manual] Electronic means to exercise rights; facilitate that exercise (Art. 12); reasonable verification of identity.
- [needs_manual] Storage limitation; TTL/purge jobs on stores, logs, and digital backups aligned to the purpose.
- [needs_manual] Data protection by design and by default: technical measures that implement the principles (minimisation, pseudonymisation) for personal data by default.
- [needs_manual] Strong authentication and authorization; access control; separation of admin roles from application roles.
- [needs_manual] Technical measures appropriate to the risk: confidentiality, integrity, availability, and resilience; pseudonymisation and encryption; ability to restore availability; regular evaluation of effectiven
- [needs_manual] Logs of access to and changes of personal data, kept for a controlled period; do not dump unnecessary personal data; support accountability and incident detection.
- [needs_manual] Technical controls against unauthorized access or disclosure (egress, secrets, least privilege on APIs and buckets).
- [needs_manual] Encryption in transit and at rest as a technical measure appropriate to the risk (Art. 32(1)(a) lists it as an example, not an absolute at-rest mandate for all personal data). Especially relevant for 
- [needs_manual] Digital backups with access controls, encryption, and alignment to how long data are kept and to erasure; restoration of availability.
- [needs_manual] Processors process only on documented instructions; scope of SaaS/cloud integrations; prohibit other uses; controlled sub-processors.
- [needs_manual] Inventory outsourced platforms that process personal data; minimal bindings and permissions; signals that the processor assists with rights requests and incidents.
- … y 13 más (ver JSON / findings)

## Evidencias
- Ver carpetas `code/`, `platforms/` y el cuestionario inicial (`intake/`) de este run.

## Riesgos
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

## Remediaciones
- (sin remediaciones)

## Cambios aceptados / aplicados
- Ningún cambio aplicado

## Conteos
- evaluados: 41
- pass: 0 — evidencia razonable del control
- fail: 0 — evidencia en contra del control
- gap: 3 — falta evidencia de producto (no es sanción)
- not_collected: 0 — no se recolectó
- tooling_incomplete: 0 — limitación del motor
- needs_manual: 38 — follow-up humano
- skipped_by_user: 0 — omitido a propósito
- not_applicable: 0 — no aplica al stack observado
- suggested: 0 — remediación propuesta, sin aplicar
- applied: 0 — cambio ejecutado en este run
- rejected: 0 — cambio rechazado por el usuario

## Recordatorios fuera de alcance (jurisdicción)
Solo módulos de **ley local** en este landing. Recordatorios de frameworks → `frameworks/`. No son hallazgos de código:

- **Delegado de protección de datos (DPO)** — Valorar designación obligatoria (art. 37), publicar contacto y garantizar independencia — gestión, no escaneo de código. (GDPR Arts. 37–39)
- **Evaluación de impacto (DPIA) y consulta previa** — Realizar DPIA documental cuando el tratamiento entrañe alto riesgo (art. 35); consultar a la autoridad si el riesgo residual es alto (art. 36). (GDPR Arts. 35–36; EDPB guidelines on DPIA)
- **Registro de actividades de tratamiento (RoPA)** — Mantener registro formal art. 30 (salvo excepciones de empresa pequeña) — más allá de señales en código. (GDPR Art. 30)
- **Notificación de violación a la autoridad (≤72 h) y al interesado** — Además de detectar/escalar y registrar (tech_incident_detect_escalate / tech_breach_recordkeeping_signals): procedimiento para notificar a la autoridad sin dilación indebida y, a ser posible, ≤72 h (art. 33); comunicar al interesado si hay alto riesgo (art. 34). (GDPR Arts. 33–34)
- **Plazos de atención de derechos (~1 mes) y reclamación ante autoridad** — El módulo pide canal técnico; aparte: responder en un mes (prorrogable dos meses más con aviso) y vías de reclamación ante la autoridad de control. (GDPR Arts. 12, 77)
- **Mecanismos de transferencia internacional (adecuación / SCC / BCR)** — Este run señala egress técnico; formalizar mecanismo Capítulo V (adecuación, SCC 2021/914, BCR, códigos/certificación o excepciones art. 49) con legal; considerar TIA según orientación EDPB. Destino extranjero aislado nunca es gap automático. (GDPR Arts. 44–49; Decision (EU) 2021/914; Commission adequacy decisions (e.g. (EU) 2026/179 Brazil; (EU) 2023/1795 EU-US DPF); EDPB Recommendations 01/2020)
- **Contrato / cláusulas con encargados del tratamiento** — Formalizar contrato art. 28 (instrucciones, confidencialidad, subencargados, asistencia en derechos/brechas, borrado/devolución) más allá de la config cloud. Si hay corresponsabilidad art. 26, el arreglo entre responsables es aparte (remind_joint_controller_arrangement). (GDPR Art. 28)
- **Representante en la UE (art. 27) / ventanilla única** — Si no hay establecimiento en la UE pero aplica art. 3(2): designar representante; coordinar autoridad principal si hay establecimiento (one-stop-shop). (GDPR Arts. 27, 56)
- **Medidas organizativas de seguridad y accountability** — Arts. 5(2) y 32 exigen también medidas organizativas y demostración de cumplimiento; este motor solo cubrió la capa técnica digital. (GDPR Arts. 5(2), 24, 32)
- **Cooperación con autoridad de control / EDPB** — Preparar respuesta a requerimientos, investigaciones y orientación EDPB — no cubierto por el escaneo técnico. (GDPR Arts. 31, 51–59; EDPB)
- **Este módulo no cubre integralmente el GDPR ni la ePrivacy** — Cubre solo controles investigables en stack técnico. Obligaciones jurídicas, organizativas, físicas, nacionales de ePrivacy y trámites ante autoridades quedan fuera o como reminder. (GDPR; Directive 2002/58/EC)
- **Transposición nacional de la Directiva ePrivacy** — El art. 5(3) y el art. 13 se aplican vía ley del Estado miembro. Este módulo UE da la señal técnica; no sustituye el análisis de la ley nacional concreta. (Directive 2002/58/EC Arts. 5(3), 13)
- **Digital Omnibus y Reglamento ePrivacy retirado — no son deber vigente** — La propuesta de Reglamento ePrivacy (2017/0003) se retiró en 2025. El Digital Omnibus (2025/0360, COM(2025) 837) sigue en procedimiento: mandato del Consejo acordado en Coreper el 21/10/2026; en el Parlamento, «Awaiting committee decision» (ITRE-LIBE) a 17/12/2026; sin trílogos ni texto en el DOUE. No modelar banners/cookies ni plazos de brecha según textos no publicados. Vigilancia: registry/sources/legislative-watch.json (scripts/check_legislative_watch.py). No confundir con el Digital Omnibus sobre IA (Reglamento (UE) 2026/1744), que sí está vigente. (Procedure 2017/0003/COD (withdrawn); Procedure 2025/0360/COD (pending — OEIL checked 2026-12-17))
- **Arreglo entre corresponsables (art. 26)** — Además de señales técnicas: arreglo transparente de roles, esencia disponible al interesado y punto de contacto. El escáner no redacta el contrato. (GDPR Art. 26)
- **Cifrado art. 32 — ejemplo según riesgo, no mandato absoluto** — El art. 32(1)(a) cita seudonimización y cifrado entre medidas apropiadas. Falta de cifrado universal, SIEM, lockfile o SAST no es gap automático. (GDPR Art. 32)
- **Especificidades de Estados miembros (arts. 6(2)–(3), 8, 9(4), 23, Cap. IX)** — Umbral de edad art. 8, categorías sensibles adicionales, restricciones y normas sectoriales nacionales quedan fuera de este módulo UE genérico. (GDPR Arts. 6(2)–(3), 8, 9(4), 23, Chapter IX)

## Informes punto a punto (frameworks)
- **iso27701**: 0 listed / 51 in module → `frameworks/framework-iso27701.md` (pass=0, fail=0, gap=0, omitted=51)
- **iso27001**: 0 listed / 93 in module → `frameworks/framework-iso27001.md` (pass=0, fail=0, gap=0, omitted=93)
- **nist-pf**: 0 listed / 100 in module → `frameworks/framework-nist-pf.md` (pass=0, fail=0, gap=0, omitted=100)
- **asvs**: 0 listed / 345 in module → `frameworks/framework-asvs.md` (pass=0, fail=0, gap=0, omitted=345)

## Cómo leer este informe
- Es un artefacto de **investigación técnica**, no asesoría legal ni certificación ISO/SOC/STAR.
- Landing corto: P0/P1 aquí; detalle en `findings/` y `compliance-report.json`; frameworks en `frameworks/`.
- `tooling_incomplete` / `skipped_by_user` / `not_collected` / `not_applicable` no son fallos de producto.
