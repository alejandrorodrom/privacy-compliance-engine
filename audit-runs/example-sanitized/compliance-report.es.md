# Informe de cumplimiento

**Run:** example-sanitized  
**Modo:** combined  
**Frameworks report mode:** `touched`

> Este informe de cumplimiento es solo un artefacto de investigación. No es una opinión legal, certificación (ISO/SOC/STAR/etc.) ni prueba de cumplimiento o incumplimiento.

> **Catálogo:** 5/5 módulos seleccionados con `review_status: unverified` — Los módulos del catálogo son stubs de investigación (review_status=unverified salvo marca en contrario). No es asesoría legal. Cotejar artículos citados con el texto oficial antes de publicar.

## Resumen ejecutivo
- Hallazgos de producto: pass=0, fail=0, gap=2
- Limitaciones / no recolectado: 32 (not_collected=0, tooling_incomplete=0, needs_manual=32, skipped_by_user=0)
- Prioridades:
- **P1** [gap] Cuando aplique consentimiento: libre, específico, informado e inequívoco; acción afirmativa clara; granularidad por finalidades; carga de la prueba del responsable; persistir prueba.
- **P1** [gap] Retirada del consentimiento tan fácil como darlo; efecto en flags/jobs/downstream; no condicionar el servicio a consentimiento innecesario.

## Índice del run
- [Hallazgos](findings/)
- [Frameworks](frameworks/)
- [Código / inventario](code/)
- [Plataformas](platforms/)
- [Cuestionario inicial](intake/)
- [Manifest](manifest.json) · [Alcance](scope.md)

## Hallazgos prioritarios (P0/P1)
- **P1** [gap] Cuando aplique consentimiento: libre, específico, informado e inequívoco; acción afirmativa clara; granularidad por finalidades; carga de la prueba del responsable; persistir prueba. — Strong negative pattern for `tech_consent_capture` (GDPR Arts. 4(11), 7): Cuando aplique consentimiento: libre, específico, informado e inequívoco; acción afirmativa clara; gran… (`findings/` → `finding-auto-eu-gdpr-tech_consent_capture`)
- **P1** [gap] Retirada del consentimiento tan fácil como darlo; efecto en flags/jobs/downstream; no condicionar el servicio a consentimiento innecesario. — Strong negative pattern for `tech_consent_withdraw` (GDPR Art. 7(3)–(4)): Retirada del consentimiento tan fácil como darlo; efecto en flags/jobs/downstream; no condicionar el se… (`findings/` → `finding-auto-eu-gdpr-tech_consent_withdraw`)

Detalle funcional/técnico de todos los hallazgos: carpeta `findings/` y `compliance-report.json`.

## Limitaciones del tooling / no recolectado
Estos ítems **no son gaps de producto** (32 en total):
- [needs_manual] Inventariar en código/esquemas/config dónde viven datos personales y categorías especiales (tablas, buckets, logs, colas, analytics, backups) y qué sistemas los tratan.
- [needs_manual] Modelar en producto la base jurídica del tratamiento (art. 6: consentimiento, contrato, obligación legal, interés vital, interés público, interés legítimo) y no capturar sin base aplicable.
- [needs_manual] Detectar categorías especiales (art. 9) y datos relativos a condenas/infracciones (art. 10); restringir a excepciones aplicables; acceso/cifrado reforzados.
- [needs_manual] Finalidades determinadas, explícitas y legítimas en código; no tratar de forma incompatible; nueva base/información si cambia la finalidad.
- [needs_manual] Adecuación, pertinencia y limitación a lo necesario; sin PII sobrante en logs/debug/telemetría.
- [needs_manual] Exactitud y actualización; soporte técnico de rectificación de datos inexactos.
- [needs_manual] Información clara y accesible al interesado (arts. 12–14): identidad del responsable, finalidades, bases, destinatarios, transferencias, plazos, derechos, contacto DPO si aplica.
- [needs_manual] Canal técnico para derecho de acceso (copia de datos y metadatos del art. 15).
- [needs_manual] API/UI de rectificación; propagar correcciones a destinatarios cuando proceda (art. 19).
- [needs_manual] Supresión («derecho al olvido») cuando procedan las causales del art. 17; borrado en stores/backups/downstream según diseño.
- [needs_manual] Restricción del tratamiento (art. 18): marcar/bloquear procesamiento mientras se resuelve contestación o reclamación.
- [needs_manual] Portabilidad en formato estructurado, de uso común y lectura mecánica; transmisión directa a otro responsable cuando sea técnicamente posible.
- [needs_manual] Oposición al tratamiento basado en interés legítimo/interés público y a marketing directo; efecto inmediato en flags/pipelines de marketing.
- [needs_manual] Si hay decisiones automatizadas/perfiles con efectos jurídicos o significativamente similares: salvaguardas, intervención humana, derecho a expresar punto de vista e impugnación.
- [needs_manual] Medios electrónicos para ejercer derechos; facilitar el ejercicio (art. 12); autenticación razonable de identidad.
- [needs_manual] Limitación del plazo de conservación; jobs de TTL/purga en stores, logs y backups digitales alineados a finalidad.
- [needs_manual] Protección de datos desde el diseño y por defecto: medidas técnicas que implementen principios (minimización, seudonimización) por defecto.
- [needs_manual] Autenticación/autorización fuerte; control de acceso; separación de roles admin vs app.
- [needs_manual] Medidas técnicas adecuadas al riesgo: confidencialidad, integridad, disponibilidad y resiliencia; seudonimización/cifrado; capacidad de restauración; evaluación regular de eficacia.
- [needs_manual] Logs de acceso/cambio a PII con retención controlada; sin volcar PII innecesaria; soporte a accountability y detección de incidentes.
- [needs_manual] Controles técnicos contra acceso/revelación no autorizados (egress, secrets, least privilege en APIs y buckets).
- [needs_manual] Cifrado en tránsito y en reposo para almacenes/canales con datos personales, especialmente categorías especiales.
- [needs_manual] Backups digitales con controles de acceso, cifrado y alineación a retención/supresión; restauración de disponibilidad.
- [needs_manual] Encargados (processors) solo tratan bajo instrucciones documentadas; scope de integraciones SaaS/cloud; prohibir usos distintos; sub-encargados controlados.
- [needs_manual] Inventariar plataformas externalizadas que tratan PII; bindings/permisos mínimos; señales de que el encargado ayuda en derechos e incidentes.
- … y 7 más (ver JSON / findings)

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
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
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

## Remediaciones
- (sin remediaciones)

## Cambios aceptados / aplicados
- Ningún cambio aplicado

## Conteos
- evaluados: 34
- pass: 0 — evidencia razonable del control
- fail: 0 — evidencia en contra del control
- gap: 2 — falta evidencia de producto (no es sanción)
- not_collected: 0 — no se recolectó
- tooling_incomplete: 0 — limitación del motor
- needs_manual: 32 — follow-up humano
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
- **Notificación de violación a la autoridad (≤72 h) y al interesado** — Además de detectar/escalar: procedimiento para notificar a la autoridad de control sin dilación indebida y, a ser posible, ≤72 h (art. 33); comunicar al interesado si hay alto riesgo (art. 34). (GDPR Arts. 33–34)
- **Plazos de atención de derechos (~1 mes) y reclamación ante autoridad** — El módulo pide canal técnico; aparte: responder en un mes (prorrogable dos meses más con aviso) y vías de reclamación ante la autoridad de control. (GDPR Arts. 12, 77)
- **Mecanismos de transferencia internacional (adecuación / SCC / BCR)** — Este run señala egress técnico; formalizar mecanismo Capítulo V (decisión de adecuación, SCC, BCR, códigos/certificación o excepciones art. 49) con legal; considerar TIA/transfer risk assessment según orientación EDPB. (GDPR Arts. 44–49; EDPB Recommendations 01/2020)
- **Contrato / cláusulas con encargados del tratamiento** — Formalizar contrato art. 28 (instrucciones, confidencialidad, subencargados, asistencia en derechos/brechas, borrado/devolución) más allá de la config cloud. (GDPR Art. 28)
- **Representante en la UE (art. 27) / ventanilla única** — Si no hay establecimiento en la UE pero aplica art. 3(2): designar representante; coordinar autoridad principal si hay establecimiento (one-stop-shop). (GDPR Arts. 27, 56)
- **Medidas organizativas de seguridad y accountability** — Arts. 5(2) y 32 exigen también medidas organizativas y demostración de cumplimiento; este motor solo cubrió la capa técnica digital. (GDPR Arts. 5(2), 24, 32)
- **Cooperación con autoridad de control / EDPB** — Preparar respuesta a requerimientos, investigaciones y orientación EDPB — no cubierto por el escaneo técnico. (GDPR Arts. 31, 51–59; EDPB)

## Informes punto a punto (frameworks)
- **iso27701**: 0 listed / 51 in module → `frameworks/framework-iso27701.md` (pass=0, fail=0, gap=0, omitted=51)
- **iso27001**: 0 listed / 93 in module → `frameworks/framework-iso27001.md` (pass=0, fail=0, gap=0, omitted=93)
- **nist-pf**: 0 listed / 100 in module → `frameworks/framework-nist-pf.md` (pass=0, fail=0, gap=0, omitted=100)
- **asvs**: 0 listed / 345 in module → `frameworks/framework-asvs.md` (pass=0, fail=0, gap=0, omitted=345)

## Cómo leer este informe
- Es un artefacto de **investigación técnica**, no asesoría legal ni certificación ISO/SOC/STAR.
- Landing corto: P0/P1 aquí; detalle en `findings/` y `compliance-report.json`; frameworks en `frameworks/`.
- `tooling_incomplete` / `skipped_by_user` / `not_collected` / `not_applicable` no son fallos de producto.
