# Estándar estructural del catálogo de jurisdicciones

> Investigación tech-scope. No es asesoría legal, certificación, ni el universo completo de la ley.
> `review_status` de los módulos sigue en `unverified` hasta una promoción humana aparte.

Este documento fija la **forma** del JSON. El único schema de jurisdicción es [`schemas/jurisdiction-module.schema.json`](../schemas/jurisdiction-module.schema.json).

`type: "binding"` es un requisito de ese schema. No afirma que cada instrumento del módulo sea vinculante. Eso vive en `normative_instruments[].source_nature`.

`scripts/validate_normative_catalog.py` carga este schema y los invariantes cruzados de más abajo. Los frameworks siguen con su chequeo operativo. Hace falta `jsonschema` (`python3 -m pip install 'jsonschema>=4.18'`). El informe queda en `registry/sources/validation-report.json`. Los módulos de la cola todavía no conforman, así que el comando sale en error hasta cerrarlos.

## De dónde sale

| Pieza | Fuente | Qué aporta |
|---|---|---|
| Esqueleto | `registry/jurisdictions/ar-pdpa.json` | Instrumentos, `reference_id`, `instrument_id`, `runtime_applicability`, `inspection_checks`, `framework_mappings` canónico |
| Semántica | `registry/jurisdictions/pe-lpdp.json` | Separar cita verificada de cobertura del escáner; dueños de artículos; no dejar `catalogue_action` dentro de la obligación |

Ninguno de los dos cumple hoy este estándar. No los copies campo por campo.

Deuda conocida de las referencias (actualizado 2026-12-15):

- **Argentina.** Forma + extractos + fixtures sintéticos 2026-12-17 (`research-v10-ar-fixtures-2026-12-17`, `catalogue_maturity=structure_aligned`): 60 obligaciones; 63 `AR-*` `executable` (189 casos +/−/límite passed). Schema pass. `review_status=unverified`. Cobertura de escáner sin cambio (39 partial / 21 pending). Pendiente: promoción humana de `review_status`.
- **Perú.** Catálogo técnico cerrado 2026-12-15 (`research-v29-inspection-checks-ola2-full-2026-12-15`, `catalogue_maturity=tech_catalogue_closed`): 50 obligaciones; **50** `inspection_checks` PE-* (`specification_only`, fixtures no ejecutados); DS115 +31.1/28.8/31.4; extractos cotejados; DS115 `in_force_at=2026-01-20`; ODP → `2026-01-01`. Pendiente: promoción humana de `review_status` (`unverified`) y/o harness de fixtures.
- **Chile.** Runtime + escáner 2026-12-17 (`research-v11-cl-runtime-scanner-2026-12-17`, `catalogue_maturity=tech_catalogue_closed`): 78 obligaciones dual-track; 142 extractos cotejados; 78 `CL-*` `executable` (234 casos passed) cableados a `evaluate_obligations` vía `inspection_runtime` (enrichment). Escáner: 52 `partially_verified` / 26 `pending` / 0 `verified`. Schema pass. `review_status=unverified`. Pendiente: promoción humana de `review_status`.
- **Colombia.** Forma + corpus + profundidad + checks + fixtures + detectores realistas 2026-12-17 (`research-v9-co-realistic-patterns-2026-12-17`, `catalogue_maturity=structure_aligned`): 34 obligaciones; 115 evidencias con extracto cotejado; 34 `CO-*` `executable` (102 casos sintéticos + árboles realistas 2 buenas/2 malas/neutra/mixta passed), cableados al runtime; schema pass. `review_status=unverified`. Cobertura de escáner derivada de detección demostrada: 34 partial / 0 pending. Pendiente: promoción humana de `review_status`.
- **Ecuador.** Forma + cotejo + guías SPDP + detectores realistas 2026-12-17 (`research-v7-ec-realistic-detectors-2026-12-17`, `catalogue_maturity=structure_aligned`): 41 obligaciones; 74/74 evidencias verified; 41 `EC-*` `executable` (123 casos sintéticos; árbol bueno 40 pass / malo 22 fail / neutro sin decisiones; 24 decisivos, 16 solo señal, 1 con techo `requires_review`), cableados al runtime. Escáner derivado: 40 partially_verified / 1 pending / 0 verified. Schema pass. `review_status=unverified`. Pendiente: probar los detectores en repositorios reales y promoción humana de `review_status`.
- **UE (GDPR).** Forma + barrido + cotejo + checks + fixtures + ganchos de motor 2026-12-17 (`research-v8-eu-engine-hooks-2026-12-17`, `catalogue_maturity=structure_aligned`): 41 obligaciones; 64/64 evidencias verified (incl. EDPB Rec. 01/2020 v2.0); ePrivacy 5(3)/13 + arts. 11/14/19/26/33(5); SCC/adecuación como instrumentos; 41 checks `EU-*` `executable` (123 fixtures sintéticos en verde; cableados a `inspection_runtime.py`); schema pass. `review_status=unverified`. Ganchos nuevos en el motor (`special_category`, `automated_decision`, `minor_age`, `privacy_notice`, `incident`): escáner 30 partially_verified / 11 pending / 0 verified. Digital Omnibus vigilado en `registry/sources/legislative-watch.json`. Pendiente: remedir otros módulos contra los ganchos nuevos y promoción humana de `review_status`.
- **Uruguay.** Forma + barrido + cotejo + coherencia + actualización normativa + checks + fixtures 2026-12-17 (`research-v8-uy-fixtures-coverage-2026-12-17`, `catalogue_maturity=structure_aligned`): 39 obligaciones (+`tech_minors_digital`, `tech_web_anti_indexing`); 157/157 evidencias verified con extracto literal, las de leyes y decretos cotejadas por artículo (Ley 18.331 incl. arts. 9-BIS, 19 y 34 I, Dec. 414/009, Dec. 64/020, Ley 19.670, Res. URCDP 70/023, 23/026 y 24/026; Ley 20.212 y Dec. 66/025 como `conditional`). Plazo de adecuación de la Res. 24/026 (2027-05-18) como contexto y vigilado como `deadline` en `legislative-watch.json` (el job semanal falla al vencer hasta revisión humana). Proyectos de ley 176221 y 176298 vigilados como `manual_check`, no modelados. 39 checks `UY-*` `executable` (117 casos sintéticos + 6 árboles realistas en verde; 15 solo de señal, sin `fail`; cableados a `inspection_runtime.py`). Escáner con confirmación independiente en árboles CO/EC/MX/BR: 25 partially_verified / 14 pending / 0 verified. Schema pass. `review_status=unverified`. Pendiente: probar detectores en repositorios reales, verificar el Dec. 276/025 y promoción humana de `review_status`.
- **México.** Forma + barrido + cotejo + checks + fixtures + patrones reales 2026-12-17 (`research-v9-mx-real-patterns-all-2026-12-17`, `catalogue_maturity=structure_aligned`): 35 obligaciones; 64 extractos Diputados verified; 35 `MX-*` `executable` (105 casos sintéticos + 94 realistas en los 35 checks; finalidad y disociación sin `fail` con código real); aviso 16.II, oposición ADM 26.II, identidad ARCO, 72 meses art. 10, exclusiones art. 1. Escáner: 32 partially_verified / 3 pending (ninguno verified). Motor: pistas de derechos/retención en español. Schema pass. `review_status=unverified`. Detectores cableados en `inspection_runtime`. Reglamento LFPDPPP 2025 no publicado al 17/12/2026; vigilado en `legislative-watch.json`. Pendiente: promoción humana de `review_status`.
- **EE. UU. (California).** Forma + cotejo + cobertura 2026 2026-12-17 (`research-v4-us-structure-coverage-2026-12-17`, `catalogue_maturity=structure_aligned`): 36 obligaciones; 116 evidencias verified (84 primary / 18 shared / 14 context_only) cotejadas contra Title 1.81.5 completo (LegInfo) y el 11 CCR consolidado vigente 2026-01-01; ADMT §7200 con `applies_from=2027-01-01`; DROP (Delete Act §1798.99.86) con `applies_from=2026-08-01` y ciclo de 30 días desde 2027 (AB 883); GPC §7025(b)/(c)(6). Propuesta OOPS de la CPPA (2026-12-04) solo como recordatorio y vigilada en `legislative-watch.json`. Schema pass. `review_status=unverified`. Pendiente: especificar checks `US-*`, medir escáner (36 pending) y promoción humana de `review_status`.
- **Reino Unido.** Forma + cotejo + actualización legal + checks + fixtures + escáner 2026-12-17 (`research-v8-uk-fixtures-scanner-2026-12-17`, `catalogue_maturity=structure_aligned`): 42 obligaciones (+7: PECR reg. 6/Sch. A1, PECR reg. 22 + art. 21(2)–(3), arts. 11, 14, 19, 26, 33(5)); 114/114 extractos verified contra el texto consolidado de legislation.gov.uk (UK GDPR, DPA 2018, DUAA 2025, PECR, SI 2026/82 y 2026/1015). Citas corregidas al texto vigente: art. 8A (el 6(4) está derogado), arts. 22A–22D, arts. 44A/45A–45B/46(1A); «the Commission» (Information Commission desde 2026-09-30). Adecuación UE→UK (Dec. 2025/2574, hasta 2031-12-27) como `conditional`. `stale_risk` subido a `medium`. 42 checks `GB-*` `executable` (126 casos sintéticos en verde; cableados a `inspection_runtime.py`); reglas propias: Sch. A1 para. 5, SCC de la UE sin Addendum, anexo 1 para 6(1)(ea), soft opt-in y s.164A. Escáner medido: 30 partially_verified / 12 pending / 0 verified (el s.164A sin gancho propio en el motor). Schema pass. `review_status=unverified`. Pendiente: gancho opcional para el s.164A, árboles realistas y promoción humana de `review_status`.

## Cola de revisión

Orden sugerido: alinear primero las dos referencias y después el resto, un módulo por pasada. En cada pasada solo se toca la forma. No se añaden obligaciones ni se reescriben extractos.

| Orden | Módulo | Archivo | Papel en esta cola |
|---|---|---|---|
| 1 | `ar-pdpa` | `registry/jurisdictions/ar-pdpa.json` | Referencia estructural; fixtures sintéticos cerrados; queda promoción humana de `review_status` |
| 2 | `pe-lpdp` | `registry/jurisdictions/pe-lpdp.json` | Referencia semántica; cerrar la deuda de arriba |
| 3 | `co-1581` | `registry/jurisdictions/co-1581.json` | Forma + corpus + profundidad + 34 `CO-*` executable + detectores realistas + cobertura derivada 2026-12-17 (`research-v9-co-realistic-patterns-2026-12-17`, `catalogue_maturity=structure_aligned`): 34 obligaciones; 115 extractos; 102 fixtures + árboles realistas passed; 34 partial / 0 pending; schema pass; `review_status=unverified` |
| 4 | `mx-lfpdppp` | `registry/jurisdictions/mx-lfpdppp.json` | Forma + barrido + cotejo + 35 `MX-*` + fixtures + patrones reales 2026-12-17 (`research-v9-mx-real-patterns-all-2026-12-17`, `catalogue_maturity=structure_aligned`): 35 obligaciones (+ `tech_automated_decisions`); 64 extractos verified; 35 checks `executable` (105 sintéticos + 94 realistas); escáner 32 partially_verified / 3 pending; schema pass; `review_status=unverified` |
| 5 | `ec-lopdp` | `registry/jurisdictions/ec-lopdp.json` | Forma + barrido + cotejo + checks + guías SPDP + detectores realistas 2026-12-17 (`research-v7-ec-realistic-detectors-2026-12-17`, `catalogue_maturity=structure_aligned`): 41 obligaciones; 74 evidencias (74 `verified` por containment contra volcados oficiales / 0 `pending`); 8 correcciones de artículo/numeral; 41 `EC-*` `executable` (123 casos sintéticos + árboles realistas bueno/malo/neutro/mixto + control cruzado con árboles CO/MX passed), cableados al runtime; escáner derivado 40 `partially_verified` / 1 `pending` (`EC-GEOLOC-001`, techo `requires_review`); schema pass; `review_status=unverified` |
| 6 | `br-lgpd` | `registry/jurisdictions/br-lgpd.json` | Cotejo + `BR-*` ejecutables + detectores realistas + cobertura derivada 2026-12-17 (`research-v9-br-realistic-patterns-2026-12-17`, `catalogue_maturity=structure_aligned`): 41 obligaciones; 122 extractos cotejados; 41 `BR-*` `executable` (123 casos sintéticos + 6 árboles realistas + cruce CO/EC/MX `passed`); escáner derivado 41 partial / 0 pending; cero impacto en otros módulos; schema pass; `review_status=unverified` |
| 7 | `cl-privacy` | `registry/jurisdictions/cl-privacy.json` | Runtime+escáner 2026-12-17 (`tech_catalogue_closed`): 78 obligaciones; 142 extractos; 78 `CL-*` executable + wired; escáner 52 partial / 26 pending; `review_status=unverified` |
| 8 | `uy-privacy` | `registry/jurisdictions/uy-privacy.json` | Forma + barrido + cotejo + coherencia + actualización normativa + checks + fixtures 2026-12-17 (`research-v8-uy-fixtures-coverage-2026-12-17`, `catalogue_maturity=structure_aligned`): 39 obligaciones (+5 sobre el stub: EIPD, crédito art. 22, informe de vulneración, menores digitales, anti-indexación); 157 extractos verified (IMPO/gub.uy); 11 instrumentos (Res. URCDP 23/026 y 24/026, Ley 20.212, Dec. 66/025); 39 checks `UY-*` `executable`; escáner 25 partially_verified / 14 pending; plazo Res. 24/026 vigilado (`deadline`); schema pass; `review_status=unverified` |
| 9 | `eu-gdpr` | `registry/jurisdictions/eu-gdpr.json` | Forma + barrido + cotejo + checks + fixtures + ganchos de motor 2026-12-17 (`research-v8-eu-engine-hooks-2026-12-17`, `catalogue_maturity=structure_aligned`): 41 obligaciones; ePrivacy 5(3)/13 + arts. 11/14/19/26/33(5); extractos 64/64 verified; 41 checks `EU-*` `executable` (fixtures passed); escáner 30 partial / 11 pending; Digital Omnibus vigilado; schema pass; `review_status=unverified` |
| 10 | `uk-gdpr` | `registry/jurisdictions/uk-gdpr.json` | Forma + cotejo + actualización legal + checks + fixtures + escáner 2026-12-17 (`research-v8-uk-fixtures-scanner-2026-12-17`, `catalogue_maturity=structure_aligned`): 42 obligaciones (+7: PECR reg. 6/Sch. A1, PECR reg. 22, arts. 11/14/19/26/33(5)); 114 extractos verified (legislation.gov.uk); 10 instrumentos; Information Commission, art. 8A, arts. 22A–22D, 44A/45A–45B; ids ISO 27701 corregidos; schema pass; 42 `GB-*` `executable` (126 fixtures passed); escáner 30 partial / 12 pending; `stale_risk=medium`; `review_status=unverified` |
| 11 | `us-ccpa-cpra` | `registry/jurisdictions/us-ccpa-cpra.json` | Forma + cotejo + cobertura 2026 2026-12-17 (`research-v4-us-structure-coverage-2026-12-17`, `catalogue_maturity=structure_aligned`): 36 obligaciones (+ `tech_automated_decisions`, + `tech_data_broker_drop`); 116 extractos verified; 4 instrumentos; ids ISO 27701 corregidos; schema pass; escáner 36 pending; sin checks `US-*`; `stale_risk=medium`; `review_status=unverified` |
| 12 | `ca-pipeda` | `registry/jurisdictions/ca-pipeda.json` | Forma + barrido + fixtures + cobertura escáner 2026-12-17 (`research-v6-ca-fixtures-coverage-2026-12-17`, `catalogue_maturity=structure_aligned`): 41 obligaciones; 91 extractos verified; 41 `CA-*` `executable` (123 casos passed); escáner 29 partial / 12 pending; schema pass; `review_status=unverified` |

Las etiquetas de cobertura (campos de cobertura en el JSON de cada módulo) miden mapeo normativo, no esta forma.

## Orden de claves de primer nivel

El schema no puede imponer orden. La revisión sí. Al guardar, dejar las claves en este orden:

1. `id`, `display_name`, `jurisdiction`, `type`, `canonical_url`, `citation`
2. `effective_dates`
3. `applicability`
4. `review_status`, `redistribution`, `update_policy`, `source_language`
5. `version`, `version_check_url`
6. `requirements_status`, `requirements_status_note`
7. `normative_instruments`
8. `source_nature_taxonomy`
9. `obligations`
10. `inspection_checks`
11. `intake_prompts`
12. `framework_mappings`
13. `control_mappings`
14. `mapping_policy`
15. `out_of_scope_reminders`
16. `coverage_model`
17. `catalogue_changelog`
18. `disclaimer`
19. `validation`

Prohibido en la raíz: `law_url`, `compendium_url`, `compendium_pdf`, `odp_directive_url`, `odp_directive_pdf` y cualquier URL suelta de instrumento. Esas URLs van en `normative_instruments[].official_url` o `official_text_url`. Un compendio oficial es un instrumento `official_compendium`, no un campo raíz.

`requirements_status` queda en `populated`. Si el inventario es parcial, decirlo en `requirements_status_note` y en `validation.catalogue_maturity` (`partial_under_review`, `structure_aligned` o `tech_catalogue_closed`).

## Instrumentos

Cada norma, reglamento, directiva, tratado o compendio usado como fuente entra en `normative_instruments[]`.

Campos obligatorios: `id`, `name`, `instrument_type`, `source_nature`, `official_url`, `effective_status`, `verified_at`, `notes`.

`source_nature` cerrado, en este orden dentro de `source_nature_taxonomy.allowed`:

`binding` | `recommended` | `guidance` | `conditional` | `contractual_framework` | `not_in_force_internationally`

Sin alias viejos (`conditional_binding`, `binding_contractual_framework`, `ratified_not_internationally_in_force`). Si un anexo tiene otra naturaleza que el instrumento, va en `annex_natures`, no heredada a todo el instrumento.

`instrument_type` también es cerrado (ley, reglamento, decreto, directiva, tratado, resolución de autoridad, compendio oficial, etc.). Si un país necesita un tipo nuevo, se amplía el enum del schema en el mismo cambio. No se inventa un string libre.

Fechas en ISO `YYYY-MM-DD` o `null`. `verified_at` es la fecha de cotejo, no la entrada en vigor. Si la vigencia no está corroborada: `in_force_at: null`, `effective_status: "unknown"` y `in_force_note`. Un instrumento `not_in_force_internationally` no puede tener `effective_status: "in_force"`, y sus artículos nuevos no pueden modelarse como deber actual.

`id` de instrumento estable, con prefijo del módulo (`co-…`, `mx-…`). `domestic_approval_instrument_id` cuando un tratado se cita vía la ley interna que lo aprueba.

## Obligaciones

Orden de claves:

`id`, `topic`, `summary`, `citation`, `evidence_kinds`, `runtime_applicability`, `normative_evidence`, `normative_validation`, `technical_coverage_status`

`notes` solo si el límite no cabe en `summary`.

`catalogue_action` (`AGREGAR` | `MODIFICAR` | `DIVIDIR` | `CONSERVAR`) **no** vive en la obligación. Va en `catalogue_changelog.obligation_actions`. Perú ya está así; Argentina hay que moverlo.

`id` con prefijo `tech_`. El `topic` y los `evidence_kinds` son los del motor. En tech-scope hace falta al menos un kind `code`, `application` o `infrastructure`. Un control solo `process` no pasa.

Dual-track (hoy solo Chile): campos opcionales `regime` (`ley_19628` | `ley_21719` | `both`), `applies_from` y `applies_until` (ISO). El evaluador ya los usa. No sustituyen `runtime_applicability`. Un track diferido no se modela como deber actual.

`runtime_applicability` en todas las obligaciones:

- `classification`: `baseline` si cualquier sistema digital con datos personales ya lo pone en juego; `conditional` si depende de menores, marketing, video, drones, IA, seguridad pública, transferencias u otro contexto declarado.
- `unknown_resolution`: siempre `requires_review`. Lo desconocido no es un gap de producto.
- `runtime_states`: exactamente `applicable`, `not_applicable`, `requires_review`, `not_assessed`.

`technical_coverage_status` mide cuánto puede ver el escáner (`verified`, `partially_verified`, `unsupported`, `not_found`, `pending`, `not_assessed`). Reordenar JSON no sube un `pending` a `verified`.

### Evidencia normativa

Orden de claves:

`reference_id`, `instrument_id`, `instrument`, `article`, `numeral`, `official_source_url`, `official_page`, `official_excerpt`, `normative_requirement`, `technical_mapping`, `requirement_nature`, `applicability_conditions`, `verification_status`, `evidence_role`

`primary_control_id` solo si `evidence_role` es `shared`, y debe ser el `obligations[].id` dueño. En `primary` y `context_only` la clave no está.

`numeral` y `official_page` siempre están, aunque el valor sea `null`.

`reference_id` único en todo el módulo. `instrument_id` debe existir en `normative_instruments[].id`.

`verification_status` solo habla de si URL, artículo y extracto corresponden al texto oficial. No se usa para decir que el motor ve solo la capa técnica. Eso va en `technical_mapping` y en `technical_coverage_status` de la obligación. `context_only` no puntúa cobertura.

`requirement_nature`: `obligacion_expresa`, `requisito_condicionado`, `medida_recomendada`, `medida_tecnica_derivada`, `definicion_normativa`, `regla_de_ambito`.

Si `verification_status` es `verified`, `official_excerpt` es una transcripción corta ya cotejada. Si el extracto falta, queda `null` y el estado pasa a `pending`. No se redacta el párrafo por analogía con otro país. `source_wording_note` solo se conserva cuando ya documenta una transcripción; no es un campo nuevo para parafrasear.

`normative_validation` se recalcula, no se edita a ojo:

`reference_count`, `primary_reference_count`, `shared_reference_count`, `context_only_reference_count`.

## Checks de inspección

Si el módulo todavía no especifica checks, `inspection_checks` es `[]` y `validation.inspection_checks_status` es `not_specified`. No se fabrican checks copiando los de Argentina.

Cuando existan:

- `check_id`: prefijo de dos letras del país (`CO-`, `MX-`, `EU-`, `GB-`, `US-` para California) + dominio + tres dígitos. Ejemplo: `CO-RETENTION-001`.
- `control_id` = `obligations[].id`. Un control puede tener cero, uno o varios checks. Una señal (egress, proveedor de IA) no exige check 1:1.
- `normative_reference_ids` apuntan a `reference_id` existentes. `normative_references` es la cita legible.
- `validation_status: "specification_only"` implica fixture `defined_not_executed`, `executed: false`, `passed: false`.
- `validation_status: "executable"` requiere harness corrido y `fixture_plan.status` `passed` o `failed` según el informe. No promueve `review_status`.
- `finding_policy` solo para una regla anti-falso-gap: no marcar gap por inventario ausente, por falta de índice o PK, por destino extranjero aislado, por falta de SIEM, lockfile o SAST. Una recomendación de autoridad no es una infracción.

## Cuestionario inicial

Los primeros 11 prompts, en este orden, con los mismos `id` en todos los módulos. El texto sí es local (país, artículos, categorías sensibles de esa ley). No se pegan las preguntas de Argentina en otro país.

| # | `id` | `allow_unknown` |
|---|---|---|
| 1 | `project_name` | `false` |
| 2 | `stack` | `true` |
| 3 | `infrastructure` | `true` |
| 4 | `data_stores` | `true` |
| 5 | `data_categories` | `true` |
| 6 | `data_subjects` | `true` |
| 7 | `integrations_egress` | `true` |
| 8 | `rights_tech_channel` | `true` |
| 9 | `retention_jobs` | `true` |
| 10 | `marketing_channels` | `true` |
| 11 | `security_observability` | `true` |

Cada uno lleva `question_en`, `question_es`, `why_en`, `why_es`. Los extras jurisdiccionales van después (Argentina tiene `public_security_systems`; otros pueden tener menores o sector público) y no reutilizan esos once ids.

## Mappings

`framework_mappings` es la relación canónica: `{ "obligation_id", "control_ids" }` hacia ids ya existentes en `registry/frameworks/` (`iso27701:…`, `iso27001:…`, `asvs:…`). Una fila por obligación, y todas las obligaciones aparecen.

`control_mappings` es un alias generado y tiene que ser deep-equal a `framework_mappings`. No se edita aparte.

`mapping_policy.canonical_relation` es `framework_mappings`. `mapping_policy.control_mappings` es exactamente `generated_alias_of_framework_mappings — do not edit independently`. `mapping_policy.semantics` dice, en la frase de ese país, que el mapeo es complementario y no es la base jurídica local.

## Recordatorios y cobertura

`out_of_scope_reminders[]`: `id` con prefijo `remind_`, títulos y resúmenes en es/en, y `citation`. Son follow-ups del informe raíz, no findings y no obligaciones. Aquí van deberes organizativos, físicos, contratos, plazos administrativos, inscripción ante la autoridad, adecuación de países y normas que no están en vigor.

`coverage_model` mínimo:

- `scope`: `tech_only`
- `covers`, `does_not_cover`, `claim_forbidden` (frase de ese país)
- `modality_note`
- `semantic_dimensions` con las siete claves: `requirement_nature`, `applicability_conditions`, `verification_status`, `technical_coverage_status`, `technical_mapping`, `evidence_role`, `anti_pattern`
- `gapfill_pass`: etiqueta de la pasada, no una afirmación de cobertura
- `obligation_ownership` y `evidence_ownership` cuando un artículo lo comparten varios controles
- Recortes artículo por artículo solo con clave `*_tech_scope` (`in_scope` / `in_scope_partial` / `out_of_scope` + `note`). No copiar `art50_tech_scope` ni `art48_1_2_tech_scope` a otro país.

Los conteos (`technical_coverage_pass`, `normative_evidence_pass`, listas de ids) van en `validation`, no en `coverage_model`.

## Changelog, disclaimer, validation

`catalogue_changelog` guarda `evaluated_at`, `decision`, altas/bajas, `merged_into`, `split_from`, `obligation_actions` y `priority_next`. No se borra historial. En una pasada solo estructural, `decision` = `structure_aligned_review_status_unchanged`.

`disclaimer` contiene la palabra `unverified` y deja claro que no es asesoría legal. Sin «100 %» ni «certificado».

`validation` recalcula conteos desde los arrays. Si no cuadran con lo escrito, se corrige el conteo, no el estado de cada evidencia. `stale_risk` no baja por una pasada estructural. `obligation_ids` coincide, en el mismo orden, con `obligations[].id`.

`validation.catalogue_maturity`:

- `partial_under_review` — inventario incompleto o evidencia pendiente
- `structure_aligned` — cumple este estándar; el derecho sigue sin verificar
- `tech_catalogue_closed` — el equipo decidió no ampliar controles; puede coincidir con estructura alineada, pero no es certificación

## Vocabulario compartido, no un solo catálogo

Estos 27 ids aparecen hoy en Argentina y en Perú. Son nombres reutilizables. No son la lista que cada país debe tener, ni una orden de borrar lo que el otro partió o conservó.

`tech_pii_inventory`, `tech_lawful_collection`, `tech_consent_capture`, `tech_consent_revoke`, `tech_sensitive_fields`, `tech_purpose_binding`, `tech_data_minimization`, `tech_validation_accuracy`, `tech_privacy_notice`, `tech_rights_access_export`, `tech_rights_rectify_update`, `tech_rights_delete_erase`, `tech_automated_decisions`, `tech_retention_purge`, `tech_iam_authn_authz`, `tech_audit_logs`, `tech_anti_exfiltration`, `tech_electronic_transfer_integrity`, `tech_digital_backups`, `tech_transfers_integrations`, `tech_cross_border_cloud`, `tech_processor_bindings`, `tech_outsourced_platforms`, `tech_marketing_optout`, `tech_incident_detect_escalate`, `tech_anonymize_dissociate`, `tech_db_storage_hardening`.

Argentina partió cifrado, video, drones e IA, y retiró `tech_encryption_transit_rest`, `tech_rights_api_channel`, `tech_least_privilege_ops`, `tech_secrets_and_admin_separation` y `tech_rights_opposition_flags`. Perú los conserva. Esa diferencia es de contenido local. Esta revisión no la «corrige».

## Qué no hacer en la pasada

1. No unificar controles entre países ni añadir obligaciones para parecerse a Argentina o Perú.
2. No cambiar `official_excerpt`, `citation`, `requirement_nature` ni `verification_status`, salvo para colgar `reference_id` / `instrument_id` o mover una URL a un instrumento. Si falta el dato, `null` + nota. No se completa por analogía.
3. No cambiar `review_status` ni bajar `stale_risk`.
4. No marcar un dominio como cubierto.
5. No tocar `registry/catalog.json`. `schemas/jurisdiction-module.schema.json` solo se amplía en la misma pasada si falta un `instrument_type` real.
6. No tratar una recomendación, una guía o una norma no vigente como obligación actual.

## Invariantes que el schema no comprueba

Hay que mirarlos en cada módulo, porque JSON Schema no cruza arrays:

1. `reference_id` único en todo el archivo.
2. `instrument_id` ∈ `normative_instruments[].id`. `domestic_approval_instrument_id` también, si está.
3. `primary_control_id` ∈ `obligations[].id`.
4. El conjunto de `framework_mappings[].obligation_id` es exactamente el de `obligations[].id`, una fila por obligación.
5. `control_mappings` deep-equal a `framework_mappings`.
6. Cada `control_ids` existe en `registry/frameworks/`.
7. `inspection_checks[].control_id` ∈ obligaciones. `normative_reference_ids` ⊆ `reference_id`.
8. `validation.obligation_ids` igual, y en el mismo orden, que `obligations[].id`.
9. Conteos de `normative_validation`, `validation.*_counts` e `inspection_checks_count` salen de los arrays.
10. `runtime_applicability_defined_count` == número de obligaciones.
11. Claves de primer nivel en el orden de este documento.
12. Ningún extracto nuevo escrito en la pasada estructural.

## Cómo revisar un módulo

1. Leer este documento y validar el JSON contra el schema (comando de abajo). Anotar errores; no editar todavía.
2. Completar la plantilla de informe con claves de más, claves de menos y los invariantes cruzados.
3. Editar solo estructura: instrumentos, ids de evidencia, runtime, orden de claves, alias de mappings, mudanza de conteos y de `catalogue_action`.
4. Recalcular `validation` desde los arrays.
5. Volver a validar. `review_status` intacto.
6. Registrar la pasada en `CHANGELOG.md` (fecha, versión, si el schema pasa, qué quedó fuera). No cambiar las etiquetas de cobertura legal.

Si el módulo no tiene `normative_evidence[]` real, el informe se detiene ahí. No se rellena evidencia en esa pasada.

### Comando

Desde la raíz del repo:

```bash
python3 -m pip install 'jsonschema>=4.18'
python3 scripts/validate_normative_catalog.py
```

Stderr lista los primeros errores de cada módulo. El JSON completo queda en `registry/sources/validation-report.json`. El invariante 12 (no redactar extractos nuevos) no lo puede ver el script.

### Plantilla de informe

```markdown
## Informe estructural — `<id>`

- Fecha:
- `review_status` (sin cambio):
- Errores de schema (n):
- Invariantes cruzados en rojo:
- Claves de más / de menos:
- Conteos antes → después (obligaciones, evidencias, checks): sin cambio de estados
- Derecho no tocado:
- Checks no inventados:
- `catalogue_maturity` resultante:
```

`structure_aligned` en `catalogue_maturity` solo cuando el schema pasa y los doce invariantes están en verde. Eso no sube `review_status` a `verified`.
