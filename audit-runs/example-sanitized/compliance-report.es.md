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
- **P1** [gap] Cuando aplique consentimiento: libre, específico, informado e inequívoco; acción afirmativa clara; granularidad por finalidades; carga de la prueba; persistir prueba (arts. 4(11), 7). El acceso/almace
- **P1** [gap] Retirada del consentimiento tan fácil como darlo; efecto en flags/jobs/downstream; no condicionar el servicio a consentimiento innecesario.
- **P1** [gap] Si el producto almacena o accede a información en el equipo terminal del usuario (cookies, SDK, storage local): consentimiento previo con información clara, salvo transmisión de una comunicación o lo 

## Índice del run
- [Hallazgos](findings/)
- [Frameworks](frameworks/)
- [Código / inventario](code/)
- [Plataformas](platforms/)
- [Cuestionario inicial](intake/)
- [Manifest](manifest.json) · [Alcance](scope.md)

## Hallazgos prioritarios (P0/P1)
- **P1** [gap] Cuando aplique consentimiento: libre, específico, informado e inequívoco; acción afirmativa clara; granularidad por finalidades; carga de la prueba; persistir prueba (arts. 4(11), 7). El acceso/almace — Strong negative pattern for `tech_consent_capture` (GDPR Arts. 4(11), 7): Cuando aplique consentimiento: libre, específico, informado e inequívoco; acción afirmativa clara; gran… (`findings/` → `finding-auto-eu-gdpr-tech_consent_capture`)
- **P1** [gap] Retirada del consentimiento tan fácil como darlo; efecto en flags/jobs/downstream; no condicionar el servicio a consentimiento innecesario. — Strong negative pattern for `tech_consent_withdraw` (GDPR Art. 7(3)–(4)): Retirada del consentimiento tan fácil como darlo; efecto en flags/jobs/downstream; no condicionar el se… (`findings/` → `finding-auto-eu-gdpr-tech_consent_withdraw`)
- **P1** [gap] Si el producto almacena o accede a información en el equipo terminal del usuario (cookies, SDK, storage local): consentimiento previo con información clara, salvo transmisión de una comunicación o lo  — Strong negative pattern for `tech_device_access_consent` (Directive 2002/58/EC Art. 5(3); GDPR Art. 7 (contexto)): Si el producto almacena o accede a información en el equipo te… (`findings/` → `finding-auto-eu-gdpr-tech_device_access_consent`)

Detalle funcional/técnico de todos los hallazgos: carpeta `findings/` y `compliance-report.json`.

## Limitaciones del tooling / no recolectado
Estos ítems **no son gaps de producto** (38 en total):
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
