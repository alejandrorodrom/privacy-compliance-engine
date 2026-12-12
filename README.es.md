<p align="center">
  <img src="assets/logo.svg" alt="Global Privacy Compliance Auditor" width="128" height="128">
</p>

# Global Privacy Compliance Auditor

Scaffold de ingeniería para **investigaciones** de privacidad/cumplimiento sobre repositorios y plataformas cloud declaradas. Un skill portable + módulos de datos (leyes, estándares, plataformas). **No es asesoría legal. No es certificación ISO/SOC/STAR.**

English: [`README.md`](README.md)

## Qué incluye

- Skill: `skills/global-privacy-compliance-auditor/`
- Registry: jurisdicciones, frameworks, plataformas
- Scanner de inventario + MCP stdio (opcional)
- Collectors de solo lectura (sesión CLI del usuario; sin secretos)
- Artefactos en el **repo auditado**: `privacy-audit/<run_id>/` (informe global en la raíz del run)
- Adapters: Copilot, Windsurf/Devin, Cursor, Codex, Claude Code

## Instalar (elige una)

El skill/plugin vive en el **entorno del agente**. No copies tooling dentro del producto auditado.

### Opción A — Nativo (por plataforma)

| Plataforma | Install en un paso |
|---|---|
| **VS Code + Copilot** | Command Palette → *Chat: Install Plugin from Source* → `https://github.com/alejandrorodrom/privacy-compliance-engine` |
| **Claude Code** | `/plugin install alejandrorodrom/privacy-compliance-engine` |
| **Codex** | `codex plugin marketplace add alejandrorodrom/privacy-compliance-engine` y luego `codex plugin add global-privacy-compliance-auditor@privacy-compliance-engine` |
| **Devin / Windsurf** | Customize → Plugins → *Add plugin* → *From repository* → `alejandrorodrom/privacy-compliance-engine` |
| **Cursor** | Customize → Plugins → **+ Add** → **From GitHub Repository** → `alejandrorodrom/privacy-compliance-engine` |

Luego: abre el **repo de la app** → pide la auditoría → los artefactos aparecen en `privacy-audit/` de ese repo.

### Opción B — Un solo comando

```bash
python3 scripts/install_skill.py                  # menú didáctico
python3 scripts/install_skill.py --agent cursor   # o: vscode-copilot | claude-code | codex | windsurf | all
python3 scripts/install_skill.py --agent all --update
```

Instala en el entorno del agente. En **Cursor**, el CLI también crea un **plugin local** en `~/.cursor/plugins/local/` (mismo modelo que *From GitHub Repository*). En otros agentes: skill + runtime `engine/`. Tras un `git pull` de este repo, vuelve a correr con `--update`.

| Qué | Dónde |
|---|---|
| Skill + registry + collectors | Install del agente |
| Informe / findings / inventario | `<repo-auditado>/privacy-audit/<run_id>/` — landing corto `compliance-report.*` (P0/P1) en la raíz; detalle en `findings/` + JSON; frameworks en `frameworks/` |

**Profundidad cloud:** la evidencia live prefiere el **MCP / plugin / CLI de sesión** del usuario (access-prep prueba primero y solo pide si falta). Acceso OK ≠ cobertura — profundizar tras whoami. El registry es un atajo; vendors no mapeados usan el mismo flujo ad-hoc (sin inventar collectors). Collectors solo lectura; `--allow-api-token-reads` opcional (el hijo hereda el token; Python no lee valores). Heurísticas de stack pueden marcar `not_applicable` (p. ej. checks de droplet en cuentas tipo App Platform).

## Requisitos

| Runtime | Versión |
|---|---|
| **Python** | **≥ 3.10** (solo stdlib) |
| **Node.js** | **≥ 20** solo si usas MCP |

## Límites

- Solo lectura por defecto; en producción confirmar cada cambio  
- Nunca leer/eco/guardar secretos  
- Señales ≠ prueba de tratamiento; huecos ≠ incumplimiento automático  

## Docs

- [`docs/local-marketplace.md`](docs/local-marketplace.md)  
- Adapters en `adapters/*/`
