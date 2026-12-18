<p align="center">
  <img src="assets/logo.svg" alt="Global Privacy Compliance Auditor" width="128" height="128">
</p>

# Global Privacy Compliance Auditor

**Investigaciones de privacidad/cumplimiento sobre repositorios y plataformas cloud declaradas — como skill portable de agente.**

Un skill + módulos de datos (leyes, estándares, plataformas). Instálalo en tu agente de código, abre la app a auditar y pide una revisión de privacidad. Los artefactos quedan en ese repo bajo `privacy-audit/`.

> **No es asesoría legal. No es certificación ISO / SOC / STAR.** Los módulos de ley vinculante tienen prioridad sobre los frameworks; los checks de plataforma son un plus, nunca un sustituto.
>
> **Estado del catálogo:** todas las entradas de jurisdicción/framework en `registry/catalog.json` están hoy en `review_status: unverified` (stubs de investigación). Trata las citas como pistas de investigación y coteja el texto oficial antes de publicar.

Página del producto: [rodriguezrom.com/plugins/privacy-compliance-engine](https://rodriguezrom.com/plugins/privacy-compliance-engine) · English: [`README.md`](README.md)

## Tabla de contenidos

- [Cómo funciona](#cómo-funciona)
- [Instalar](#instalar)
- [Después de instalar](#después-de-instalar)
- [Qué incluye](#qué-incluye)
- [Modos de evaluación](#modos-de-evaluación)
- [Límites duros](#límites-duros)
- [Requisitos](#requisitos)
- [Inicio rápido (desarrolladores)](#inicio-rápido-desarrolladores)
- [Docs](#docs)

## Cómo funciona

```
  CUESTIONARIO      SCAN           COLLECT         EVALUAR         INFORME
 ┌──────────┐    ┌──────────┐   ┌──────────┐   ┌──────────┐   ┌──────────┐
 │ Modo +   │───▶│ Inventario│──▶│ Plataforma│──▶│ Ley /    │──▶│ privacy- │
 │ alcance  │    │ señales  │   │ MCP/CLI  │   │ estándares│   │ audit/   │
 └──────────┘    └──────────┘   └──────────┘   └──────────┘   └──────────┘
  idioma chat     solo lectura   sesión usuario   módulos        run-<id>/
```

1. **Cuestionario inicial** — modo de evaluación, jurisdicciones/frameworks, contexto del producto (cualquier idioma del chat).
2. **Inventario de código** — señales de solo lectura (identificadores; nunca valores de secretos).
3. **Evidencia de plataforma** — sondea tu sesión CLI/MCP; pregunta solo si falta acceso; profundiza tras whoami.
4. **Evaluación** — módulos de ley primero, luego frameworks de orientación, luego plus-checks de plataforma.
5. **Informe** — landing corto `compliance-report.*` (P0/P1) + JSON completo en el repo **auditado**.

El skill y el runtime viven en el **entorno del agente**. **No** copies este tooling dentro del producto bajo auditoría.

## Instalar

Instala en el agente y luego abre la app que quieras auditar.

### Camino más rápido (cualquier agente soportado)

```bash
git clone https://github.com/alejandrorodrom/privacy-compliance-engine.git
cd privacy-compliance-engine
python3 scripts/install_skill.py                  # menú didáctico
python3 scripts/install_skill.py --agent cursor   # cursor | vscode-copilot | claude-code | codex | windsurf | gemini | opencode | antigravity | all
python3 scripts/install_skill.py --agent all --update
```

| Flag | Default | Notas |
|---|---|---|
| `--agent` | *(menú si se omite)* | `cursor`, `vscode-copilot`, `claude-code`, `codex`, `windsurf`, `gemini`, `opencode`, `antigravity`, `all` |
| `--scope` | `user` | `user` o `project` (project solo para este monorepo) |
| `--update` | off | Refresca un install existente |
| `--force` | off | Sobrescribe sin el mensaje más suave de update |
| `--register-mcp` | on (scope user) | Fusiona `privacy-compliance` en configs MCP conocidas; `--no-register-mcp` para omitir |
| `--skip-mcp-build` | off | Copia `mcp-server/` sin `npm ci` / build (offline) |

```bash
python3 scripts/install_skill.py --help
```

### Install nativo (por plataforma)

| Plataforma | Install en un paso |
|---|---|
| **Cursor** | Customize → Plugins → **+ Add** → **From GitHub Repository** → `alejandrorodrom/privacy-compliance-engine` · CLI: `--agent cursor` |
| **VS Code + Copilot** | Command Palette → *Chat: Install Plugin from Source* → `https://github.com/alejandrorodrom/privacy-compliance-engine` |
| **Claude Code** | `/plugin install alejandrorodrom/privacy-compliance-engine` |
| **Codex** | `codex plugin marketplace add alejandrorodrom/privacy-compliance-engine` y luego `codex plugin add global-privacy-compliance-auditor@privacy-compliance-engine` |
| **Devin / Windsurf** | Customize → Plugins → *Add plugin* → *From repository* → `alejandrorodrom/privacy-compliance-engine` (incluye `.devin-plugin/plugin.json`) · Windsurf también con `--agent windsurf` |
| **Gemini CLI** | Preferido: `python3 scripts/install_skill.py --agent gemini` (incluye runtime `engine/`). También: `gemini extensions install https://github.com/alejandrorodrom/privacy-compliance-engine` (`gemini-extension.json`) |
| **OpenCode** | `python3 scripts/install_skill.py --agent opencode` |
| **Antigravity** | `agy plugin install https://github.com/alejandrorodrom/privacy-compliance-engine` o `--agent antigravity` |

Hoy la instalación es desde **GitHub / este repo** (o `install_skill.py`). Los listings en tiendas curadas de agentes **aún no están publicados** — ver [`docs/local-marketplace.md`](docs/local-marketplace.md).

Adapters: [`adapters/cursor/`](adapters/cursor/), [`adapters/claude-code/`](adapters/claude-code/), [`adapters/codex/`](adapters/codex/), [`adapters/vscode-copilot/`](adapters/vscode-copilot/), [`adapters/windsurf/`](adapters/windsurf/), [`adapters/gemini/`](adapters/gemini/), [`adapters/opencode/`](adapters/opencode/), [`adapters/antigravity/`](adapters/antigravity/).

| Qué | Dónde |
|---|---|
| Skill + registry + collectors + MCP | Install del agente (plugin con `mcp.json` / `.mcp.json`, o `…/engine/` + `mcp-server/`) |
| Informe / findings / inventario | `<repo-auditado>/privacy-audit/<run_id>/` |

## Después de instalar

En el **repo de la app**, pide en lenguaje natural (cualquier locale), por ejemplo:

- “Haz una auditoría de cumplimiento de privacidad de este repositorio”
- “Revisión GDPR / LGPD / CCPA con informe de cumplimiento”
- “Solo baseline de estándares (ISO 27701 / 27001, NIST Privacy Framework, ASVS)”

El agente debería cargar `global-privacy-compliance-auditor`, correr el cuestionario y escribir `privacy-audit/<run_id>/`.

Salida de ejemplo (fixture sintético): [`audit-runs/example-sanitized/compliance-report.md`](audit-runs/example-sanitized/compliance-report.md).

**MCP del motor vs MCP de vendor:** el install también cablea el MCP stdio **privacy-compliance** (mismos scripts que el skill; se puede apagar en la UI del agente). La **profundidad cloud** sigue usando tu MCP **de vendor** / plugin del marketplace / CLI de sesión tras `access_ok` — acceso OK ≠ cobertura; profundizar tras whoami. Vendors no mapeados usan el mismo flujo ad-hoc (sin inventar collectors). `--allow-api-token-reads` opcional deja que los CLI hijos hereden tokens de API sin que Python lea valores.

## Qué incluye

| Capa | Contenido |
|---|---|
| **Skill** | `skills/global-privacy-compliance-auditor/` — cuestionario → scan → collectors → informe |
| **Jurisdicciones (12)** | Perú LPDP, Colombia 1581, México LFPDPPP, Ecuador LOPDP, Brasil LGPD, Chile, UE GDPR, California CCPA/CPRA, UK GDPR, Argentina 25.326, Uruguay 18.331, Canadá PIPEDA |
| **Frameworks** | Baseline: ISO 27701, ISO 27001, NIST PF, OWASP ASVS · Opcionales: CSA CCM/CAIQ, NIST CSF, ISO 29134/42001, CIS, OECD, SOC 2 TSC, IAPP (informativo) |
| **Plataformas (13)** | AWS, GCP, Azure, Cloudflare, DigitalOcean, Supabase, Firebase, Fly, Render, Railway, Netlify, Vercel, VPS genérico |
| **Collectors** | Probes de solo lectura de **tus** sesiones CLI (nombres/exposición) |
| **MCP** | Fachada stdio incluida en `mcp-server/` (`run.mjs` + `mcp.json` / `.mcp.json` en la raíz); mismos scripts del skill. Los MCP de vendor son aparte (solo profundidad live) |
| **Adapters** | Cursor, Claude Code, Codex, VS Code Copilot, Windsurf/Devin, Gemini CLI, OpenCode, Antigravity |

¿Falta un país? [Sugiere un módulo de jurisdicción](https://github.com/alejandrorodrom/privacy-compliance-engine/issues/new?template=suggest-jurisdiction-module.yml) o usa el modo **global_standards**.

## Modos de evaluación

Pregunta primero (prompts e informes siguen el **idioma del chat**):

1. **jurisdiction** — módulos de ley local (país/región + nombre de la ley, no ids crudos)
2. **global_standards** — solo los cuatro frameworks baseline
3. **combined** — ley + baseline (+ extras opcionales)

## Límites duros

- **Solo lectura por defecto** — en producción hay que confirmar cada cambio; sin permiso de escritura, solo sugerir. Los collectors resuelven CLIs desde PATH (no `node_modules/.bin` del repo auditado / `npx`) salvo opt-in.
- **Valores de secretos:** collectors e inventario reportan **nombres / patrones** — no leen, eco ni guardan tokens/contraseñas a propósito. No pegues secretos en el chat.
- Las señales de código son pistas de investigación, no prueba de tratamiento de datos personales
- Evidencia ausente ≠ incumplimiento automático; `needs_manual` / `not_collected` / `skipped_by_user` / `tooling_incomplete` **no** son gaps de producto
- Esta herramienta **no** emite certificados ISO / SOC / STAR; los módulos del catálogo son stubs `unverified`
- `agents/` es **solo spec** — el runtime es el skill portable + motor determinista conducido por tu agente de código
- Los reportes punto a punto de frameworks (ASVS / NIST PF / ISO) son checklists de readiness, no veredictos de certificación automática

## Requisitos

| Runtime | Versión | Notas |
|---|---|---|
| **Python** | **≥ 3.10** | Scripts, collectors, tests. El runtime de auditoría es **solo stdlib**. Validar el catálogo además pide `pip install 'jsonschema>=4.18'`. |
| **Node.js** | **≥ 20** | Para el MCP incluido (`install_skill` lo construye si hay `npm`; `run.mjs` puede construir en el primer arranque). El skill en Python funciona sin Node. |

## Inicio rápido (desarrolladores)

```bash
# Validar catálogo (hace falta jsonschema)
python3 -m pip install 'jsonschema>=4.18'
python3 scripts/validate_normative_catalog.py

# Demo de run (pipeline real sobre tests/fixtures/sample_repo → privacy-audit/)
python3 scripts/write_audit_artifact.py demo --target /path/to/app

# Ejemplo sanitizado publicado (audit-runs/example-sanitized/)
python3 scripts/rebuild_sample_audit_run.py --clean

# Scan de inventario (solo identificadores)
python3 skills/global-privacy-compliance-auditor/scripts/privacy_inventory.py \
  --root /path/to/app --output /tmp/privacy-inventory.json

# Sugerir plataformas desde señales del repo (+ probes CLI opcionales)
python3 scripts/suggest_platforms.py --root /path/to/app
python3 scripts/suggest_platforms.py --root /path/to/app --probe

# El MCP viene con el plugin / install_skill (mcp.json + mcp-server/run.mjs)
# Rebuild manual si hace falta:
cd mcp-server && npm ci && npm run build

# Empaquetar ZIPs
python3 scripts/package_release.py
```

## Docs

- [`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) — setup, scripts, estándares
- [`SECURITY.md`](SECURITY.md) / [`SECURITY.es.md`](SECURITY.es.md) — reporte de vulnerabilidades
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) — Contributor Covenant
- [`LICENSE`](LICENSE) — MIT
- [`docs/architecture-patterns.md`](docs/architecture-patterns.md)
- [`docs/normative-corpus.md`](docs/normative-corpus.md)
- [`docs/local-marketplace.md`](docs/local-marketplace.md)
- [`audit-runs/example-sanitized/`](audit-runs/example-sanitized/) — ejemplo sanitizado reproducible (módulos del catálogo: `unverified`)
- [`AGENTS.md`](AGENTS.md) — instrucciones de proyecto para agentes que trabajan en este repo
