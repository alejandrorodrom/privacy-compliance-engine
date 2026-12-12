# User-facing prompt templates (didactic)

Always localize to the chat language. Prefer Spanish templates when the user writes in Spanish.

## Mode selection (first question — mandatory)

> Antes de empezar, elige **cómo** quieres la revisión:
>
> **1. Por país (ley local)** — reglas del país/ley que elijas (lista del catálogo).  
> **2. Solo estándares internacionales** — ISO/IEC 27701 (privacidad), ISO/IEC 27001 (seguridad), NIST Privacy Framework (riesgos de privacidad), OWASP ASVS (seguridad de aplicaciones). No dice si cumples la ley de un país.  
> **3. Combinado (recomendado)** — ley local + esos estándares.  
>
> Escribe **1**, **2** o **3**. Si tu país no está, dímelo: te paso el enlace de GitHub para proponerlo.

## Optional frameworks

> Además del set base (ISO 27701 / 27001, NIST PF, ASVS), ¿sumamos algún framework opcional?
>
> **Default recomendado: 10 Ninguno** (evita informes enormes).  
> 1 CSA CCM · 2 NIST CSF · 3 ISO 29134 · 4 CIS · 5 OECD · 6 ISO 42001 · 7 SOC 2 TSC · 8 CSA CAIQ/STAR ref · **9 Todos** · **10 Ninguno**
>
> Si eliges **9 Todos**: aviso — puede generar ~1.5k checks y varios MB de `frameworks/`. Confirma antes.  
> Nota: los frameworks densificados (p. ej. **ISO/IEC 27701**) generan un informe punto a punto; por defecto solo checks **tocados** por este run (`framework_report_mode: touched`), no la matriz completa. Eso es *readiness* de ingeniería — **no** es un certificado ISO/SOC/STAR.

## Access prep (initial — probe first, ask only if missing)

After repo/environment sondeo: platforms with `access_ok` need **no** setup prompt (brief status only). For each **missing** platform (mapped or **ad-hoc**), use the same template — registry options or searched connectors. Access OK later still requires deepen (MCP/CLI); whoami alone is not coverage.

> Para **{platform}** no tengo acceso usable todavía ({reason}).
>
> Recomendado: **solo lectura** (MCP/plugin/CLI de sesión). No pegues tokens en el chat. “Hazlo tú” = cargar credencial en tu entorno, no pegarla aquí.
>
> Opciones del conector:
> {bullets_from_access_options_or_search}
>
> **1.** La credencial **ya está** en el env / `.env` del proyecto (sin pegar el valor) — reintenta usándola sin eco.  
> **2.** Hago login de sesión CLI (`wrangler login`, `doctl auth`, `vercel login`, …) y digo “listo”.  
> **3.** Saltamos este bloque (`skipped_by_user` — no es un gap de producto).
>
> Escribe **1**, **2** o **3**.

If a connector is **already loaded** in the agent but probe failed: say so (“Ya veo el plugin X pero la sesión no responde”) and still offer 1/2/3.

## Access renew (mandatory — never silent skip)

When CLI/session/permission is missing for a platform block **during collect**, **stop and ask** before continuing. Explain which checks need that access. Do **not** convert a silent skip into product `gap` findings.

> No tengo acceso usable a **{platform}** ({reason}: CLI ausente, sesión caducada, permiso insuficiente, MCP no autenticado, …).
>
> Sirve para revisar: {check_titles_human}.
>
> **1.** Credencial ya en env / `.env` del proyecto (sin pegar valor) — reintenta.  
> **2.** Renuevo login CLI / MCP en mi entorno y digo “listo”.  
> **3.** Saltamos este bloque por ahora (`skipped_by_user` — no es un gap de mi producto).
>
> Escribe **1**, **2** o **3**.

Applies to every declared platform, cloud CLI, MCP surface, and **ad-hoc** vendors (not in `registry/platforms/`).  
On **1**/**2**: wait for the user, re-run probe/collector (`--user-decision retry` optional; `--allow-api-token-reads` only if they already have tokens in env and want API depth).  
On **3**: re-run with `--user-decision skipped_by_user` (or write access.json `user_decision`) and continue. Never promote those checks to product `gap`.

## Production change

> Ambiente **production**. Propongo este cambio: {change}. ¿Confirmas aplicarlo ahora? (sí/no). Sin confirmación solo dejo la recomendación.

## Closing summary gloss (Spanish)

> **Cómo leer los conteos**  
> - **pass** — hay evidencia razonable del control.  
> - **fail** — hay evidencia en contra.  
> - **gap** — falta evidencia de producto tras recolectar (no es un fallo judicial).  
> - **not_collected** — no se pudo recolectar (sesión/CLI aún pendiente).  
> - **tooling_incomplete** — limitación del motor/collector, no de tu API.  
> - **needs_manual** — hace falta revisión humana / dashboard.  
> - **not_applicable** — el control no encaja con el stack observado (heurística).  
> - **skipped_by_user** — omitiste este bloque a propósito.  
> - **suggested** — remediación propuesta, sin aplicar.  
> - **applied** — cambio ejecutado en este run.  
>
> **Alcance** — Se evaluaron obligaciones del módulo cargado ({n_eval} hallazgos / {n_obligations} obligaciones en el módulo). Un módulo de investigación no equivale a “toda la ley cubierta artículo por artículo” hasta que el corpus esté verificado.
>
> **No olvidar (fuera de este run técnico)** — en el informe raíz, solo `out_of_scope_reminders` de la **jurisdicción** (p. ej. RNPDP, Oficial de Datos, EIPD). Los de frameworks están en `frameworks/`. No son gaps de código; son seguimiento con legal/compliance.
>
> Si el repo auditado aún no ignora `privacy-audit/`, conviene añadirlo a `.gitignore` (pídelo antes de escribir).
