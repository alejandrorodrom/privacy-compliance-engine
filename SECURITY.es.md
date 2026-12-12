# Política de seguridad

[English](./SECURITY.md)

## Versiones soportadas

Las correcciones de seguridad se aplican a la **última versión publicada** de
este repositorio (skill / motor / MCP). Las etiquetas anteriores no se
parchean; actualiza.

## Cómo reportar una vulnerabilidad

**No** abras un issue público de GitHub para vulnerabilidades de seguridad.

Prefiere una de estas opciones:

1. [GitHub Security Advisories](https://github.com/alejandrorodrom/privacy-compliance-engine/security/advisories/new) (reporte privado) — preferido, o
2. Contactar al mantenedor vía el [perfil de GitHub](https://github.com/alejandrorodrom) si los advisories no están disponibles.

Incluye:

- Versión / commit / ruta de instalación afectada (plugin vs skill local)
- Pasos para reproducir
- Evaluación de impacto (si la conoces)

### Plazos de respuesta y divulgación

- Deberías recibir un **acuse de recibo en 14 días** tras un reporte completo.
- Nuestro objetivo es publicar un arreglo o mitigación para issues confirmados
  de severidad media o superior en **90 días** desde el acuse, o acordar una
  fecha de divulgación coordinada si hace falta más tiempo.
- **No** divulgues en público hasta que haya un arreglo o hayan pasado 90 días
  desde el acuse (lo que ocurra antes), salvo acuerdo distinto.

## Alcance

Este proyecto es un andamiaje de auditoría de privacidad **solo lectura por
defecto** (skill de agente + registro + collectors + MCP opcional). Reporta
problemas que puedan:

- Hacer que el motor, los collectors o el MCP **lean, registren o transmitan
  valores secretos** (tokens, contraseñas, claves API) en lugar de solo nombres
  / patrones de exposición
- Saltar las confirmaciones de producción / `apply_changes`
- Exfiltrar el repo auditado o credenciales de sesión del agente sin
  consentimiento del usuario
- Convertir collectors en herramientas de acceso remoto no autorizado

Fuera de alcance: interpretación jurídica de módulos, afirmaciones de
certificación (ISO/SOC/STAR) y las plataformas cloud de terceros en sí.

## Verificar artefactos de release

Cuando los GitHub Releases incluyan attestations de provenance SLSA, tras
descargar:

```bash
gh attestation verify --repo alejandrorodrom/privacy-compliance-engine ./privacy-compliance-*.zip
```
