<p align="center">
  <img src="assets/logo.svg" alt="Global Privacy Compliance Auditor" width="128" height="128">
</p>

# Global Privacy Compliance Auditor

Scaffold de ingeniería para **investigaciones** de privacidad/cumplimiento sobre repositorios y plataformas cloud declaradas. Un skill portable + módulos de datos (leyes, estándares, plataformas). **No es asesoría legal. No es certificación ISO/SOC/STAR.**

English: [`README.md`](README.md)

## Qué incluye

- Skill: `skills/global-privacy-compliance-auditor/` (cuestionario inicial → scan → collectors → informe de cumplimiento)
- Registry: jurisdicciones, frameworks (baseline ISO/NIST/ASVS + opcionales), plataformas
- Scanner de inventario de solo lectura + servidor MCP stdio (opcional)
- Collectors que sondean sesiones CLI **del usuario** sin capturar secretos
- Artefactos de auditoría en el **repo auditado**: `privacy-audit/run-<id>/`
- Adapters: Copilot, Windsurf/Devin, Cursor, Codex, Claude Code

## Orden de autoridad

1. Módulos de ley vinculante  
2. Frameworks de orientación (baseline ISO 27701/27001, NIST PF, ASVS)  
3. Checks plus de plataforma  

## Requisitos

| Runtime | Versión | Notas |
|---|---|---|
| **Python** | **≥ 3.10** | Scripts, collectors, tests. **Solo stdlib** — no hace falta `pip install` para el motor. |
| **Node.js** | **≥ 20** | Solo si compilas/ejecutas el servidor MCP (`mcp-server/`). Ver `mcp-server/package.json`. |

## Instalar (elige una)

Instala el skill/plugin en el **entorno del agente** y luego abre la app que quieras auditar. **No** copies tooling dentro del repo del producto.

### Opción A — Nativo (por plataforma)

| Plataforma | Install en un paso |
|---|---|
| **VS Code + Copilot** | Command Palette → *Chat: Install Plugin from Source* → pega `https://github.com/alejandrorodrom/privacy-compliance-engine` (o Add Marketplace → `alejandrorodrom/privacy-compliance-engine`) |
| **Claude Code** | `/plugin install alejandrorodrom/privacy-compliance-engine` |
| **Codex** | `codex plugin marketplace add alejandrorodrom/privacy-compliance-engine` y luego `codex plugin add global-privacy-compliance-auditor@privacy-compliance-engine` |
| **Devin / Windsurf** | Customize → Plugins → *Add plugin* → *From repository* → `alejandrorodrom/privacy-compliance-engine` |
| **Cursor** | Customize → Plugins → **+ Add** → **From GitHub Repository** → `alejandrorodrom/privacy-compliance-engine` |

Luego: abre el **repo de la app** → pide la auditoría de privacidad → los artefactos aparecen en `privacy-audit/` de ese repo.

### Opción B — Un solo comando (cualquier plataforma)

Desde un checkout de este motor (desarrolladores / fallback si la UI no está disponible):

```bash
python3 scripts/install_skill.py                  # menú didáctico
python3 scripts/install_skill.py --agent cursor   # o: vscode-copilot | claude-code | codex | windsurf | all
python3 scripts/install_skill.py --agent all --update
```

Instala en el entorno del agente. En **Cursor**, el CLI también crea un **plugin local** en `~/.cursor/plugins/local/` (mismo modelo que *From GitHub Repository*). En otros agentes: skill + runtime portable `engine/` en los dirs de skills del usuario. Tras un `git pull` de este repo, vuelve a correr con `--update`.

| Qué | Dónde |
|---|---|
| Skill + registry + collectors | Install del agente (plugin o `~/.…/skills/…/engine/`) |
| Informe / findings / inventario | `<repo-auditado>/privacy-audit/<run_id>/` — landing corto `compliance-report.*` (P0/P1) en la raíz del run; detalle en `findings/` + JSON; frameworks en `frameworks/` |

**Profundidad cloud:** la evidencia live prefiere el **MCP oficial / plugin del marketplace / CLI de sesión** del usuario (access-prep prueba primero y solo pregunta si falta). Acceso OK ≠ cobertura — profundizar tras whoami. El registry lista conectores conocidos como atajo; vendors no mapeados siguen el mismo flujo ad-hoc (sin inventar collectors). Los collectors del motor son solo lectura; `--allow-api-token-reads` opcional deja que los CLI hijos hereden tokens de API sin que Python lea valores. Heurísticas de stack pueden marcar controles `not_applicable` (p. ej. checks de droplet en cuentas tipo App Platform).

### Flags de `install_skill.py`

| Flag | Default | Notas |
|---|---|---|
| `--agent` | *(menú si se omite)* | `cursor`, `vscode-copilot`, `claude-code`, `codex`, `windsurf`, `all` |
| `--scope` | `user` | `user` o `project` (project solo para este monorepo) |
| `--update` | off | Refresca un install existente |
| `--force` | off | Sobrescribe sin el mensaje más suave de update |
| `--project-root` | `.` | Solo con `--scope project` |

```bash
python3 scripts/install_skill.py --help
```

## Inicio rápido (desarrolladores)

```bash
# Validar catálogo
python3 scripts/validate_normative_catalog.py

# Demo de run + informe (escribe bajo cwd/privacy-audit/ por defecto)
python3 scripts/write_audit_artifact.py demo --target /path/to/app

# Scan de inventario (solo identificadores)
python3 skills/global-privacy-compliance-auditor/scripts/privacy_inventory.py \
  --root /path/to/app --output /tmp/privacy-inventory.json

# Sugerir plataformas desde señales del repo (+ probes CLI opcionales)
python3 scripts/suggest_platforms.py --root /path/to/app
python3 scripts/suggest_platforms.py --root /path/to/app --probe

# MCP (opcional)
cd mcp-server && npm install && npm run build

# Empaquetar ZIPs
python3 scripts/package_release.py
```

## Modos de evaluación

Pregunta primero (prompts didácticos e informes siguen el idioma del chat — cualquier locale, no solo español/inglés):

1. **jurisdiction** — módulos de ley local (mostrar país/localidad + ley, no ids crudos)  
2. **global_standards** — solo los cuatro frameworks baseline  
3. **combined** — ley + baseline (+ extras opcionales)

País ausente → plantilla de issue en GitHub + modo estándares opcional. Ver `.github/ISSUE_TEMPLATE/suggest-jurisdiction-module.yml`.

## Límites duros

- Solo lectura por defecto; en producción hace falta confirmar cada cambio  
- Nunca leer/eco/guardar secretos  
- Señales ≠ prueba de tratamiento; huecos ≠ incumplimiento automático  
- El runtime autónomo del orquestador es **solo spec** en este starter  

## Docs

- [`CONTRIBUTING.md`](CONTRIBUTING.md) — convenciones de comentarios / docstrings  
- [`docs/architecture-patterns.md`](docs/architecture-patterns.md)  
- [`docs/normative-corpus.md`](docs/normative-corpus.md)  
- [`docs/local-marketplace.md`](docs/local-marketplace.md)  
- Adapters en `adapters/*/`
