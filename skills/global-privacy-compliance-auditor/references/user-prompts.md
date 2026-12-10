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

## Access renew

> No tengo sesión usable en **{platform}**. ¿Puedes iniciar sesión en tu entorno (CLI) y lo reintento, o seguimos y lo dejamos como evidencia no recolectada?

## Production change

> Ambiente **production**. Propongo este cambio: {change}. ¿Confirmas aplicarlo ahora? (sí/no). Sin confirmación solo dejo la recomendación.
