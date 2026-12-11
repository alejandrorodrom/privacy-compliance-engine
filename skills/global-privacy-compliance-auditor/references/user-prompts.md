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

> Además del set base, ¿sumamos alguno?  
> 1 CSA CCM · 2 NIST CSF · 3 ISO 29134 · 4 CIS · 5 OECD · 6 ISO 42001 · 7 SOC 2 TSC · 8 CSA CAIQ/STAR ref · **9 Todos** · **10 Ninguno**
>
> Nota: los frameworks densificados (p. ej. **ISO/IEC 27701**) generan un **informe punto a punto** por cada check técnico (`report/framework-<id>.md`). Eso es *readiness* de ingeniería — **no** es un certificado ISO/SOC/STAR.

## Access renew

> No tengo sesión usable en **{platform}**. ¿Puedes iniciar sesión en tu entorno (CLI) y lo reintento, o seguimos y lo dejamos como evidencia no recolectada?

## Production change

> Ambiente **production**. Propongo este cambio: {change}. ¿Confirmas aplicarlo ahora? (sí/no). Sin confirmación solo dejo la recomendación.

## Closing summary gloss (Spanish)

> **Cómo leer los conteos**  
> - **pass** — hay evidencia razonable del control.  
> - **gap** — falta evidencia o el control no aparece (no es un fallo judicial).  
> - **fail** — hay evidencia en contra.  
> - **suggested** — remediación propuesta, sin aplicar.  
> - **applied** — cambio ejecutado en este run.  
>
> **Alcance** — Se evaluaron obligaciones del módulo cargado ({n_eval} hallazgos / {n_obligations} obligaciones en el módulo). Un módulo de investigación no equivale a “toda la ley cubierta artículo por artículo” hasta que el corpus esté verificado.
>
> **No olvidar (fuera de este run técnico)** — lista corta de `out_of_scope_reminders` del módulo (p. ej. RNPDP, Oficial de Datos, EIPD, Documento de Seguridad, notificación ANPD ≤48 h, plazos ARCO de gestión, controles físicos, contratos de encargo). No son gaps de código; son seguimiento con legal/compliance.
