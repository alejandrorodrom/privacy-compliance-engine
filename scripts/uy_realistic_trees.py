#!/usr/bin/env python3
"""Realistic (non-synthetic-marker) sample trees for UY-* detector validation.

Fictional Uruguayan marketplace with consumer credit ("Mercado Oriental").
Two independent good trees (Python/Flask/SQLAlchemy/Terraform in snake_case and
TypeScript/Express/Prisma/CloudFormation in camelCase), two independent bad
trees, a neutral tree and a mixed tree verify that UY-* detectors generalize
across naming and framework conventions rather than only matching synthetic
fixture tokens.

Literals below are fake, non-functional placeholders — never secrets or real PII.
"""

from __future__ import annotations

Files = dict[str, str]

GOOD: Files = {
    "app/models.py": '''\
from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Integer, String
from sqlalchemy_utils import EncryptedType
from .db import Base, clave_cifrado


class Usuario(Base):
    __tablename__ = "usuarios"
    id = Column(Integer, primary_key=True)
    email = Column(String, nullable=False)
    cedula = Column(String, nullable=False)
    nombre_completo = Column(String)
    telefono = Column(String)
    fecha_nacimiento = Column(DateTime)
    perfil_publico = Column(Boolean, default=False)
    # Ley 18.331 art. 18: nadie está obligado a proporcionar datos sensibles (opcional).
    condicion_medica = Column(EncryptedType(String, clave_cifrado), nullable=True)
    # Acceso con huella dactilar: plantilla biométrica cifrada, nunca la imagen.
    plantilla_biometrica = Column(EncryptedType(String, clave_cifrado), nullable=True)
    en_revision = Column(Boolean, default=False)


class RegistroConsentimiento(Base):
    """Dec. 414/009 art. 6: prueba del consentimiento por finalidad."""

    __tablename__ = "registros_consentimiento"
    usuario_id = Column(Integer, ForeignKey("usuarios.id"))
    finalidad = Column(String)
    base_legal = Column(String)  # consentimiento / relacion_contractual / obligacion_legal
    version_politica = Column(String)
    otorgado_en = Column(DateTime)
    revocado_en = Column(DateTime, nullable=True)


class DeudaComercial(Base):
    """Ley 18.331 art. 22: datos de solvencia comercial."""

    __tablename__ = "deudas_comerciales"
    usuario_id = Column(Integer, ForeignKey("usuarios.id"))
    monto = Column(Integer)
    fecha_incorporacion = Column(DateTime)
    renovada = Column(Boolean, default=False)
    cancelada_en = Column(DateTime, nullable=True)


class RegistroAcceso(Base):
    __tablename__ = "registro_accesos"
    actor_id = Column(Integer)
    recurso = Column(String)
    accion = Column(String)
    creado_en = Column(DateTime)
''',
    "app/routes.py": '''\
import logging

from flask import Blueprint, abort, jsonify, request
from flask_login import current_user, login_required

from .auth import roles_required, verificar_identidad
from .models import RegistroConsentimiento, Usuario
from .servicios import (
    actualizar_usuario,
    ceder_datos,
    exportar_datos_titular,
    notificar_destinatarios,
    registrar_acceso,
    suprimir_datos_titular,
    tiene_consentimiento,
)

bp = Blueprint("app", __name__)
log = logging.getLogger(__name__)
POLICY_VERSION = "2026-11"


@bp.post("/registro")
def registro():
    datos = request.get_json()
    if not datos.get("acepta_politica"):
        abort(400, "Debe aceptar la política de privacidad")
    usuario = Usuario(email=datos["email"], cedula=datos["cedula"], nombre_completo=datos["nombre"])
    guardar(usuario)
    guardar(
        RegistroConsentimiento(
            usuario_id=usuario.id,
            finalidad="gestion_cuenta",
            base_legal="consentimiento",
            version_politica=POLICY_VERSION,
            otorgado_en=ahora(),
        )
    )
    log.info("alta de usuario id=%s", usuario.id)
    return jsonify({"id": usuario.id}), 201


@bp.get("/mis-datos")
@login_required
def exportar_mis_datos():
    registrar_acceso(current_user.id, "usuarios", "exportar")
    return jsonify(exportar_datos_titular(current_user.id, excluir_terceros=True))


@bp.patch("/perfil")
@login_required
def actualizar_perfil():
    cambios = request.get_json()
    actualizar_usuario(current_user.id, cambios)
    notificar_destinatarios(current_user.id, cambios)
    return jsonify({"ok": True})


@bp.post("/perfil/rectificacion")
@login_required
def solicitar_rectificacion():
    marcar_en_revision(current_user.id)
    return jsonify({"estado": "en_revision"}), 202


@bp.delete("/cuenta")
@login_required
def suprimir_cuenta():
    suprimir_datos_titular(current_user.id, cascada=True)
    notificar_destinatarios(current_user.id, {"suprimido": True})
    return "", 204


@bp.post("/consentimiento/revocar")
@login_required
def revocar_consentimiento():
    revocar(current_user.id, revocado_en=ahora())
    detener_tratamiento(current_user.id)
    return jsonify({"revocado": True})


@bp.post("/publicidad/baja")
@login_required
def baja_publicidad():
    agregar_a_lista_supresion(current_user.id)
    return jsonify({"baja": True})


@bp.post("/derechos/solicitud")
def solicitud_derechos():
    datos = request.get_json()
    verificar_identidad(datos["documento_identidad"])
    crear_solicitud_derechos(datos["tipo"], plazo_dias_habiles=5)
    return jsonify({"recibida": True}), 202


@bp.get("/admin/usuarios")
@login_required
@roles_required("admin")
def admin_usuarios():
    registrar_acceso(current_user.id, "usuarios", "listar")
    return jsonify(listar_usuarios(campos=["id", "estado"]))


@bp.post("/credito/evaluacion")
@login_required
def evaluar_credito():
    resultado = modelo_scoring.predecir(current_user.id)
    if resultado.rechazo:
        return jsonify(
            {
                "decision": "pendiente_revision_humana",
                "criterios": resultado.explicacion,
                "impugnar": "/credito/impugnar",
            }
        )
    return jsonify({"decision": "aprobado", "criterios": resultado.explicacion})


@bp.post("/credito/impugnar")
@login_required
def impugnar_decision():
    crear_revision_humana(current_user.id, request.get_json()["motivo"])
    return jsonify({"estado": "en_revision_humana"}), 202


@bp.post("/compartir/aseguradora")
@login_required
def compartir_con_aseguradora():
    if not tiene_consentimiento(current_user.id, "cesion_aseguradora"):
        abort(403)
    ceder_datos(current_user.id, destinatario="Aseguradora del Plata S.A.")
    return jsonify({"cedido": True})
''',
    "app/cabeceras.py": '''\
RUTAS_PERFILES_PUBLICOS = ("/perfiles/",)


def agregar_cabeceras(response, path):
    if path.startswith(RUTAS_PERFILES_PUBLICOS):
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
    return response
''',
    "app/settings.py": '''\
import os

SECRET_KEY = os.environ["SECRET_KEY"]
PAGOS_API_KEY = os.environ["PAGOS_API_KEY"]
DATABASE_URL = os.environ["DATABASE_URL"]
DATABASE_SSL = True
ENCRYPT_AT_REST = True
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
PERFIL_PUBLICO_POR_DEFECTO = False
SEUDONIMIZAR_ANALITICA = True
DESTINOS_PERMITIDOS = ["api.pagos.com.uy", "correo.proveedor.com"]
''',
    "app/menores.py": '''\
EDAD_MINIMA_SIN_TUTOR = 18
PERFILADO_MENORES = False
PUBLICIDAD_PERSONALIZADA_MENORES = False


def verificar_edad(fecha_nacimiento):
    edad = calcular_edad(fecha_nacimiento)
    if edad < EDAD_MINIMA_SIN_TUTOR:
        return requerir_consentimiento_tutor()
    return True
''',
    "privacy/inventario_datos.yaml": '''\
# Inventario de datos personales (Ley 18.331 art. 4 D; Res. URCDP 24/026 num. 5)
almacenes:
  - nombre: usuarios
    datos: [email, cedula, nombre_completo, telefono, fecha_nacimiento]
    finalidad: gestion_cuenta
    base_legal: consentimiento
  - nombre: deudas_comerciales
    datos: [monto, fecha_incorporacion]
    finalidad: evaluacion_crediticia
    base_legal: relacion_contractual
  - nombre: inferencias_scoring
    datos: [puntaje_riesgo]
    origen: generado_por_ia
encargados:
  - proveedor: Correo Transaccional SRL
    rol: encargado_de_tratamiento
    contrato: contrato_de_encargo_2026.pdf
    permisos: [enviar_email]
transferencias_internacionales:
  - destino: Estados Unidos
    importador: Proveedor Cloud Inc.
    rol_importador: encargado
    base: clausulas_contractuales
    region: us-east-1
evaluacion_de_impacto:
  - tratamiento: scoring_crediticio_ia
    estado: realizada
  - tratamiento: acceso_biometrico
    estado: realizada
''',
    "privacy/politica_de_privacidad.md": '''\
# Política de privacidad — Mercado Oriental S.A.

Responsable: Mercado Oriental S.A., Montevideo.
Finalidad: gestión de la cuenta, compras y evaluación crediticia.
Transferencias internacionales: alojamiento en Estados Unidos; el importador actúa como encargado.
Decisiones automatizadas: el scoring crediticio informa sus criterios y admite revisión humana.
Perfiles públicos: no se indexan por buscadores ni agentes de IA (robots.txt y X-Robots-Tag).
Derechos: acceso, rectificación, actualización, inclusión y supresión en /derechos/solicitud.
''',
    "jobs/retencion.py": '''\
import os
from datetime import timedelta

PLAZO_DEUDAS = timedelta(days=5 * 365)  # Ley 18.331 art. 22: cinco años


@scheduler.cron("0 3 * * *")
def purgar_datos_vencidos():
    eliminar_cuentas_inactivas(mas_antiguas_que=timedelta(days=730))
    purgar_logs(mas_antiguos_que=timedelta(days=365))


@scheduler.cron("0 4 * * *")
def caducar_deudas():
    for deuda in deudas_con_incorporacion_anterior_a(PLAZO_DEUDAS):
        if not deuda.renovada:
            eliminar(deuda)


def estadisticas_anonimas(registros):
    return [seudonimizar(r, sal=os.environ["SAL_SEUDONIMO"]) for r in registros]
''',
    "ops/plan_incidentes.md": '''\
# Plan de respuesta a incidentes de seguridad

1. Detección: alertas y monitoreo de accesos anómalos.
2. Escalamiento: el encargado avisa de inmediato al responsable; contención dentro de las primeras 24 horas.
3. Registro del incidente: fecha, naturaleza, datos afectados y medidas adoptadas.
4. Comunicación a los titulares afectados en lenguaje claro.
5. Informe pormenorizado posterior a la URCDP.
''',
    "web/robots.txt": '''\
User-agent: *
Disallow: /perfiles/

User-agent: GPTBot
Disallow: /
''',
    "web/registro.html": '''\
<form action="/registro" method="post">
  <input type="email" name="email" required>
  <input type="text" name="cedula" required>
  <label><input type="checkbox" name="acepta_politica" required>
    Leí la <a href="/politica-de-privacidad">política de privacidad</a></label>
</form>
''',
    "infra/main.tf": '''\
resource "aws_db_instance" "principal" {
  engine                  = "postgres"
  storage_encrypted       = true
  publicly_accessible     = false
  backup_retention_period = 14
  deletion_protection     = true
}

resource "aws_s3_bucket_public_access_block" "documentos" {
  bucket              = aws_s3_bucket.documentos.id
  block_public_acls   = true
  block_public_policy = true
}

resource "aws_backup_vault" "respaldos" {
  name        = "respaldos-cifrados"
  kms_key_arn = aws_kms_key.respaldos.arn
}

resource "aws_wafv2_web_acl" "sitio" {
  name  = "sitio-publico"
  scope = "REGIONAL"
}

resource "aws_cloudwatch_log_group" "auditoria" {
  name              = "audit-log-accesos"
  retention_in_days = 365
}
''',
}

GOOD_ALT: Files = {
    "prisma/schema.prisma": '''\
model Usuario {
  id                  Int      @id @default(autoincrement())
  correoElectronico   String
  cedula              String
  nombreCompleto      String?
  fechaNacimiento     DateTime?
  perfilPublico       Boolean  @default(false)
  // Opcional: nadie está obligado a proporcionar datos sensibles (Ley 18.331 art. 18)
  condicionMedica     String?
  huellaDactilar      String?
  enRevision          Boolean  @default(false)
}

model Consentimiento {
  id               Int       @id @default(autoincrement())
  usuarioId        Int
  finalidad        String
  baseLegal        String
  versionPolitica  String
  otorgadoEn       DateTime
  revocadoEn       DateTime?
}

model DeudaComercial {
  id                  Int       @id @default(autoincrement())
  usuarioId           Int
  fechaIncorporacion  DateTime
  renovada            Boolean   @default(false)
}
''',
    "src/rutas/cuenta.ts": '''\
import { Router } from "express";
import { requiereAuth, requiereRol } from "../seguridad/auth";
import { cifrar } from "../seguridad/cifrado";

export const rutas = Router();
const VERSION_POLITICA = "2026-11";

rutas.post("/registro", async (req, res) => {
  const { aceptaPolitica, correoElectronico, cedula, condicionMedica } = req.body;
  if (!aceptaPolitica) {
    return res.status(400).json({ error: "Debe aceptar la política de privacidad" });
  }
  const usuario = await db.usuario.create({
    data: { correoElectronico, cedula, condicionMedica: condicionMedica ? cifrar(condicionMedica) : null },
  });
  await db.consentimiento.create({
    data: { usuarioId: usuario.id, finalidad: "gestion_cuenta", baseLegal: "relacion_contractual", versionPolitica: VERSION_POLITICA, otorgadoEn: new Date() },
  });
  logger.info("alta de usuario", { usuarioId: usuario.id });
  res.status(201).json({ id: usuario.id });
});

rutas.get("/mis-datos", requiereAuth, async (req, res) => {
  await registrarAcceso(req.user.id, "usuarios", "exportar");
  res.json(await exportarDatosTitular(req.user.id, { excluirTerceros: true }));
});

rutas.patch("/perfil", requiereAuth, async (req, res) => {
  await actualizarUsuario(req.user.id, req.body);
  await notificarDestinatarios(req.user.id, req.body);
  res.json({ ok: true });
});

rutas.post("/perfil/rectificacion", requiereAuth, async (req, res) => {
  await db.usuario.update({ where: { id: req.user.id }, data: { enRevision: true } });
  res.status(202).json({ estado: "en revisión" });
});

rutas.delete("/cuenta", requiereAuth, async (req, res) => {
  await suprimirDatosTitular(req.user.id, { cascada: true });
  res.status(204).end();
});

rutas.post("/consentimiento/revocar", requiereAuth, async (req, res) => {
  await db.consentimiento.updateMany({ where: { usuarioId: req.user.id }, data: { revocadoEn: new Date() } });
  await detenerTratamiento(req.user.id);
  res.json({ revocado: true });
});

rutas.post("/publicidad/baja", requiereAuth, async (req, res) => {
  await listaDeSupresion.agregar(req.user.id);
  res.json({ baja: true });
});

rutas.post("/derechos/solicitud", async (req, res) => {
  await verificarIdentidad(req.body.documentoIdentidad);
  await crearSolicitudDerechos(req.body.tipo);
  res.status(202).json({ recibida: true });
});

rutas.get("/admin/usuarios", requiereAuth, requiereRol("admin"), async (req, res) => {
  await registrarAcceso(req.user.id, "usuarios", "listar");
  res.json(await db.usuario.findMany({ select: { id: true, estado: true } }));
});

rutas.post("/credito/evaluacion", requiereAuth, async (req, res) => {
  const resultado = await modeloScoring.predecir(req.user.id);
  res.json({
    decision: resultado.rechazo ? "revision humana pendiente" : "aprobado",
    criterios: resultado.explicacion,
    impugnar: "/credito/impugnar",
  });
});

rutas.post("/compartir/aseguradora", requiereAuth, async (req, res) => {
  if (!(await tieneConsentimiento(req.user.id, "cesion_aseguradora"))) {
    return res.status(403).end();
  }
  await cederDatos(req.user.id, { destinatario: "Aseguradora del Plata S.A." });
  res.json({ cedido: true });
});
''',
    "src/servicios/menores.ts": '''\
export const EDAD_MINIMA_SIN_TUTOR = 18;
export const configuracionMenores = { perfilarMenores: false, publicidadPersonalizada: false };

export function verificarEdad(fechaNacimiento: Date): boolean {
  return calcularEdad(fechaNacimiento) >= EDAD_MINIMA_SIN_TUTOR;
}
''',
    "src/servicios/anonimizacion.ts": '''\
import { createHmac } from "crypto";

export function seudonimizar(id: string): string {
  return createHmac("sha256", process.env.SAL_SEUDONIMO ?? "").update(id).digest("hex");
}

export const estadisticas = (filas: { id: string }[]) => filas.map((f) => seudonimizar(f.id));
''',
    "src/config/seguridad.ts": '''\
export const seguridad = {
  jwtSecret: process.env.JWT_SECRET,
  baseDeDatos: { url: process.env.DATABASE_URL, ssl: { rejectUnauthorized: true } },
  perfilPublicoPorDefecto: false,
  seudonimizarAnalitica: true,
  destinosPermitidos: ["api.pagos.com.uy"],
  monitoreo: { alertas: true },
  retencionDeLogs: { dias: 365 },
};
''',
    "src/web/cabeceras.ts": '''\
export function cabecerasPerfiles(req, res, next) {
  if (req.path.startsWith("/perfiles/")) res.setHeader("X-Robots-Tag", "noindex");
  next();
}
''',
    "public/robots.txt": '''\
User-agent: *
Disallow: /perfiles/
''',
    "jobs/retencion.ts": '''\
import cron from "node-cron";

const CINCO_ANIOS_MS = 1825 * 24 * 60 * 60 * 1000; // Ley 18.331 art. 22

cron.schedule("0 3 * * *", async () => {
  await purgarCuentasInactivas();
  await db.deudaComercial.deleteMany({
    where: { renovada: false, fechaIncorporacion: { lt: new Date(Date.now() - CINCO_ANIOS_MS) } },
  });
});
''',
    "docs/privacidad/mapa-de-datos.yaml": '''\
# Mapa de datos personales y finalidad de cada almacén
usuarios: { finalidad: gestion_cuenta, base_legal: relacion_contractual }
encargados:
  - nombre: Envios SMS SAS
    rol: encargado de tratamiento
    contrato_de_encargo: firmado
    permisos: [enviar_sms]
transferencias_internacionales:
  - destino: Estados Unidos
    region: us-west-2
    importador: Hosting Global LLC
    base: cláusulas contractuales
evaluacion_de_impacto:
  scoring_crediticio: realizada
  huella_dactilar: realizada
''',
    "docs/privacidad/politica-de-privacidad.md": '''\
# Política de privacidad
Responsable: Mercado Oriental S.A. (Montevideo). Finalidad: compras y crédito.
Transferencias internacionales: proveedor en Estados Unidos; importador como encargado.
Scoring: criterios informados, revisión humana y derecho a impugnar la decisión.
Derechos de acceso, rectificación y supresión.
''',
    "docs/incidentes.md": '''\
# Respuesta a incidentes
- Detección por alertas de monitoreo.
- Escalamiento: el encargado avisa de inmediato; medidas en las primeras 24 horas.
- Registro del incidente con fecha, naturaleza y datos afectados.
- Aviso a los titulares afectados.
- Informe pormenorizado a la URCDP.
''',
    "infra/plantilla.cfn.yaml": '''\
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  BaseDatos:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      StorageEncrypted: true
      PubliclyAccessible: false
      BackupRetentionPeriod: 14
      KmsKeyId: !Ref ClaveDatos
  Documentos:
    Type: AWS::S3::Bucket
    Properties:
      PublicAccessBlockConfiguration:
        BlockPublicAcls: true
        BlockPublicPolicy: true
''',
}

BAD: Files = {
    "app/routes.py": '''\
import logging

from flask import Flask, jsonify, request

app = Flask(__name__)
log = logging.getLogger(__name__)
API_KEY = "a1b2c3d4e5f6a7b8c9d0e1f2"


@app.post("/registro")
def registro():
    datos = request.get_json()
    log.info("registro de usuario %s", datos["email"])
    guardar(datos)
    return jsonify({"ok": True})


@app.get("/admin/usuarios")
def admin_usuarios():
    return jsonify(dump_all_users())
''',
    "app/models.py": '''\
from sqlalchemy import Column, Integer, String
from .db import Base


class Usuario(Base):
    __tablename__ = "usuarios"
    id = Column(Integer, primary_key=True)
    email = Column(String)
    cedula = Column(String)
    religion = Column(String, nullable=False)
''',
    "app/settings.py": '''\
DATABASE_URL = "postgresql://db.interno/prod?sslmode=disable"
''',
    "app/menores.py": '''\
PERFILADO_MENORES = True
PUBLICIDAD_PERSONALIZADA_MENORES = True
''',
    "web/registro.html": '''\
<form action="/registro" method="post">
  <input type="email" name="email">
  <label><input type="checkbox" name="acepta_publicidad" checked> Quiero recibir publicidad</label>
</form>
''',
    "infra/main.tf": '''\
resource "aws_db_instance" "principal" {
  engine              = "postgres"
  publicly_accessible = true
}
''',
}

BAD_ALT: Files = {
    "src/rutas/admin.ts": '''\
import { Router } from "express";

export const rutas = Router();
const TOKEN_PAGOS = "9f8e7d6c5b4a39281706f5e4";

rutas.post("/registro", async (req, res) => {
  console.log("registro", req.body);
  await db.usuario.create({ data: req.body });
  res.json({ ok: true });
});

rutas.get("/admin/exportar", async (_req, res) => {
  res.json(await exportarTodosLosUsuarios());
});
''',
    "prisma/schema.prisma": '''\
model Usuario {
  id                 Int     @id @default(autoincrement())
  correoElectronico  String
  cedula             String
  religion           String
}
''',
    "src/componentes/Registro.tsx": '''\
export function Registro() {
  return (
    <form>
      <input type="email" name="correoElectronico" />
      <input type="checkbox" name="aceptaPublicidad" defaultChecked />
    </form>
  );
}
''',
    "src/servicios/menores.ts": '''\
export const configuracionMenores = { perfilarMenores: true };
''',
    "infra/plantilla.cfn.yaml": '''\
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  BaseDatos:
    Type: AWS::RDS::DBInstance
    Properties:
      Engine: postgres
      PubliclyAccessible: true
''',
}

NEUTRAL: Files = {
    "README.md": "# Documentación estática\n\nEjecutá `make docs` para compilar.\n",
    "site/index.html": "<h1>Notas de versión</h1><p>Versión 1.2 publicada.</p>\n",
}

MIXED: Files = {
    "app/settings.py": '''\
DATABASE_SSL = True
ENCRYPT_AT_REST = True
DATABASE_URL = "postgresql://db.interno/prod?sslmode=disable"
EMAIL_FIELD = "email"
''',
}

TREES: dict[str, Files] = {
    "good": GOOD,
    "good_alt": GOOD_ALT,
    "bad": BAD,
    "bad_alt": BAD_ALT,
    "neutral": NEUTRAL,
    "mixed": MIXED,
}

GOOD_TREES = ("good", "good_alt")
BAD_TREES = ("bad", "bad_alt")

MIXED_MUST_BE_REVIEW = frozenset({"UY-CRYPTO-001"})

BAD_MUST_FAIL = frozenset(
    {
        "UY-CONSENT-001",
        "UY-SENSITIVE-001",
        "UY-MINIMIZE-001",
        "UY-IAM-001",
        "UY-EXFIL-001",
        "UY-STORAGE-001",
        "UY-SECRETS-001",
        "UY-MINORS-001",
    }
)
