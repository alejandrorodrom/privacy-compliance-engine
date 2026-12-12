# Contribuir

Gracias por ayudar a mejorar el motor **Global Privacy Compliance Auditor**.

[English](./CONTRIBUTING.md)

Este repositorio es un andamiaje de ingeniería (skill + registro + collectors).
**No** es asesoría legal ni certificación.

## Configuración de desarrollo

```bash
git clone https://github.com/alejandrorodrom/privacy-compliance-engine.git
cd privacy-compliance-engine
python3 -m unittest discover -s tests -v
python3 scripts/validate_normative_catalog.py
```

Requisitos: **Python ≥ 3.10** (el motor usa solo la stdlib). **Node.js ≥ 20**
solo si construyes el MCP opcional en `mcp-server/`.

```bash
cd mcp-server && npm ci && npm run build
```

Instala en el entorno del agente con `python3 scripts/install_skill.py` — **no**
copies el skill dentro del producto auditado.

## Scripts

| Comando | Propósito |
|---------|-----------|
| `python3 -m unittest discover -s tests -v` | Tests unitarios |
| `python3 scripts/validate_normative_catalog.py` | Validar catálogo de jurisdicciones / frameworks |
| `python3 scripts/check_normative_versions.py` | Deriva de versiones normativas |
| `python3 scripts/install_skill.py` | Instalar / actualizar el skill en un agente |
| `python3 scripts/package_release.py` | Empaquetar ZIPs de release |
| `python3 scripts/suggest_platforms.py --root <app>` | Sugerir plataformas desde señales del repo |
| `cd mcp-server && npm run build` | Construir el MCP opcional |

CI ejecuta validación de catálogo, unitarios, build del MCP, npm audit (MCP) y
CodeQL (Python + JavaScript/TypeScript).

## Estándares de código

### Comentarios (Python / TypeScript)

Sigue [PEP 8](https://peps.python.org/pep-0008/) y [PEP 257](https://peps.python.org/pep-0257/). Preferencia estilo Google: explica el **porqué**, no el **qué**.

| Sí | No |
|---|---|
| Documentar restricciones no obvias (p. ej. nunca leer valores secretos) | Narrar código obvio (`# increment i`) |
| Oraciones completas en **inglés** (código compartido) | Mezclar idiomas en comentarios de código |
| Comportamiento público en **docstrings** | Duplicar el docstring como `#` encima de la función |
| Racional de política / seguridad junto a la regla | Dejar `pass` muerto o código comentado |

Los prompts e informes de usuario siguen el **idioma del chat** (`AGENTS.md`).
Esa regla no aplica a comentarios de código fuente.

### JSON del registro

JSON **no** tiene comentarios. No inventes claves `_comment`.

- Texto humano en campos del schema (`display_name`, `summary_*`, etc.).
- Racional de ingeniería en collectors/scripts o `docs/`.

## Pull requests

Usa la plantilla de PR. Comprobaciones locales antes de la revisión:

1. `python3 -m unittest discover -s tests -v`
2. `python3 scripts/validate_normative_catalog.py` si tocas `registry/`
3. Build del MCP si tocas `mcp-server/`
4. Nunca commits con **valores** secretos; los tests solo asertan nombres / patrones

## Comunidad

- [Código de conducta](./CODE_OF_CONDUCT.md)
- [Política de seguridad](./SECURITY.es.md)
- [Sugerir un módulo de jurisdicción](https://github.com/alejandrorodrom/privacy-compliance-engine/issues/new?template=suggest-jurisdiction-module.yml)
