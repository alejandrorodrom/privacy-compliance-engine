#!/usr/bin/env python3
"""Realistic (non-synthetic-marker) sample trees for CO-* detector validation.

These trees use the identifiers a real product would use (Flask/React/Terraform
naming), NOT the invented markers of the +/-/edge fixtures. They exist to prove
that detectors discriminate on natural code, not only on their own markers.

Literals below are fake, non-functional placeholders. They are never read from a
real environment and are not secrets.
"""

from __future__ import annotations

Files = dict[str, str]

GOOD: Files = {
    "app/models.py": '''\
from sqlalchemy import Column, String, DateTime, Boolean
from .db import Base


class User(Base):
    __tablename__ = "users"
    email = Column(String)
    full_name = Column(String)
    phone = Column(String)


class Consent(Base):
    """Autorizacion previa, expresa e informada (Ley 1581 art. 9)."""

    __tablename__ = "consents"
    user_id = Column(String)
    purposes = Column(String)
    policy_version = Column(String)
    granted_at = Column(DateTime)
    revoked_at = Column(DateTime)
''',
    "app/routes.py": '''\
import logging

from flask import Flask, request, abort
from flask_login import login_required, current_user
from pydantic import BaseModel, EmailStr

app = Flask(__name__)
audit_log = logging.getLogger("audit")


class ProfileUpdate(BaseModel):
    email: EmailStr
    full_name: str


@app.post("/signup")
def signup():
    if not request.form.get("accept_privacy_policy"):
        abort(400, "Debe autorizar el tratamiento de datos personales")
    save_consent(request.form["email"], purposes=["billing"], policy_version="2026-01")


@app.post("/consent/revoke")
@login_required
def revoke_consent():
    stop_processing(current_user.id)
    audit_log.info("consent revoked user_id=%s", current_user.id)


@app.delete("/users/me")
@login_required
def delete_account():
    delete_user_data(current_user.id)
    audit_log.info("erase user_id=%s", current_user.id)


@app.get("/users/me/export")
@login_required
def export_data():
    audit_log.info("export user_id=%s", current_user.id)
    return dump_user(current_user.id)


@app.put("/users/me")
@login_required
def update_profile():
    payload = ProfileUpdate(**request.get_json())
    save_profile(current_user.id, payload)


@app.get("/politica-de-privacidad")
def privacy_policy():
    return render("politica_de_privacidad.html")


def purge_expired():
    """Cron diario: retencion de 90 dias."""
    delete_where(older_than_days=90)
''',
    "app/settings.py": '''\
import os

SECRET_KEY = os.environ["SECRET_KEY"]
DATABASE_SSL = True
ENCRYPT_AT_REST = True
SESSION_COOKIE_SECURE = True
PRIVACY_POLICY_URL = "/politica-de-privacidad"
PASSWORD_HASHER = "bcrypt"
''',
    "web/signup.tsx": '''\
export function Signup() {
  return (
    <form method="post" action="/signup">
      <input name="email" type="email" required />
      <input name="full_name" />
      <label>
        <input type="checkbox" name="accept_privacy_policy" required />
        Acepto la <a href="/politica-de-privacidad">politica de tratamiento de datos</a>
      </label>
      <p>Responsable: privacidad@empresa.co. Derechos del titular: conocer, actualizar, rectificar y suprimir.</p>
      <button type="submit">Crear cuenta</button>
    </form>
  );
}
''',
    "infra/main.tf": '''\
resource "aws_db_instance" "main" {
  engine                  = "postgres"
  publicly_accessible     = false
  storage_encrypted       = true
  kms_key_id              = aws_kms_key.data.arn
  backup_retention_period = 7
  vpc_security_group_ids  = [aws_security_group.db.id]
}

resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    cidr_blocks = ["10.0.0.0/16"]
  }
}

resource "aws_s3_bucket_public_access_block" "exports" {
  block_public_acls   = true
  block_public_policy = true
}
''',
    "jobs/analytics.py": '''\
def anonymize_events(events):
    """Pipeline de analitica: seudonimiza y disocia antes de exportar el dataset."""
    return [pseudonymize(e) for e in events]
''',
    "ops/incident-runbook.md": '''\
# Runbook de incidentes de seguridad

Si se detecta una brecha de datos personales: escalar a on-call, abrir incidente,
notificar al oficial de datos y evaluar reporte a la SIC.
''',
    "scripts/staging_seed.py": '''\
from faker import Faker

fake = Faker()


def seed_staging():
    """Datos sinteticos para staging; nunca se restaura produccion en staging."""
    return [{"email": fake.email(), "full_name": fake.name()} for _ in range(50)]
''',
    "integrations/vendors.yaml": '''\
subprocessors:
  - name: sendgrid
    purpose: transactional email
    dpa: signed
    access_scope: least-privilege api key, send-only
''',
    "privacy/data_inventory.yaml": '''\
data_inventory:
  - table: users
    fields: [email, full_name, phone]
    purpose: facturacion
    legal_basis: autorizacion del titular
    retention_days: 1825
''',
    "app/profile.py": '''\
from sqlalchemy import Column, String
from sqlalchemy_utils import EncryptedType


class HealthProfile(Base):
    """Dato sensible (art. 5 Ley 1581): opcional, el titular no esta obligado a autorizarlo."""

    __tablename__ = "health_profiles"
    user_id = Column(String)
    health_condition = Column(EncryptedType(String, key), nullable=True)
''',
    "app/rights.py": '''\
from flask import Flask, request
from flask_login import login_required, current_user

app = Flask(__name__)


@app.post("/rights-requests")
@login_required
def create_rights_request():
    ticket = RightsRequest(
        user_id=current_user.id,
        kind=request.form["kind"],
        ticket_id=new_ticket(),
        due_date=business_days(15),
    )
    return {"ticket_id": ticket.ticket_id}


@app.get("/users/me/data-uses")
@login_required
def data_uses():
    return list_processing_activities(current_user.id)


def rectify_profile(user_id, changes):
    mark_claim_in_progress(user_id)  # leyenda "reclamo en tramite" (art. 15.2)
    apply_changes(user_id, changes)
''',
    "jobs/processors_sync.py": '''\
def propagate_update_to_processors(user_id, change):
    """Actualizar a los encargados dentro de los 5 dias habiles."""
    for encargado in ENCARGADOS:
        queue.enqueue(encargado.apply_change, user_id, change)
''',
    "app/minors.py": '''\
def is_minor(birth_date):
    return years_since(birth_date) < 18


def register_user(data):
    # Art. 7 Ley 1581: datos de NNA solo con autorizacion del representante legal.
    if is_minor(data.birth_date) and not data.representante_legal_autorizacion:
        raise ValueError("se requiere autorizacion del representante legal")
''',
    "app/policy.py": '''\
CURRENT_POLICY_VERSION = "2026-02"


def require_reconsent_if_policy_changed(user):
    if user.accepted_policy_version != CURRENT_POLICY_VERSION:
        return redirect("/politica-de-privacidad/reaceptar")
''',
    "config/transfers.yaml": '''\
international_transfers:
  - destination: us-east-1
    provider: aws
    transfer_mechanism: clausulas_modelo
    declaracion_de_conformidad: true
''',
}

# Independent second "good" tree: TypeScript/Express, Prisma, CloudFormation, Spanish
# camelCase naming. Same controls, different conventions: detection must generalize.
GOOD_ALT: Files = {
    "src/inventario/inventarioDeDatos.ts": '''\
export const inventarioDeDatos = [
  { tabla: "usuarios", campos: ["correo", "nombre", "telefono"], finalidad: "facturación" },
];
''',
    "src/rutas/registro.ts": '''\
import { Router } from "express";

const router = Router();

router.post("/registro", async (req, res) => {
  if (!req.body.autorizoTratamientoDatos) {
    return res.status(400).json({ error: "Debe autorizar el tratamiento de datos personales" });
  }
  await guardarAutorizacion(req.body.correo, { finalidades: ["facturacion"], versionPolitica: "2026-02" });
  res.status(201).end();
});

router.get("/politica-de-privacidad", (_req, res) => res.render("politica"));
export default router;
''',
    "src/rutas/derechos.ts": '''\
import { Router } from "express";
import { z } from "zod";

const router = Router();
const esquema = z.object({ correo: z.string().email(), nombre: z.string() });

router.post("/solicitudes-de-derechos", requireAuth, async (req, res) => {
  const solicitud = await prisma.solicitudDerechos.create({
    data: { usuarioId: req.user.id, tipo: req.body.tipo, radicado: generarRadicado(), venceEn: diasHabiles(15) },
  });
  res.status(201).json({ radicado: solicitud.radicado });
});

router.get("/usuarios/yo/usos-de-datos", requireAuth, async (req, res) => {
  res.json(await listarUsosDeDatos(req.user.id));
});

router.get("/usuarios/yo/exportar", requireAuth, async (req, res) => {
  await registrarAuditoria("exportar", req.user.id);
  res.json(await exportarDatos(req.user.id));
});

router.patch("/usuarios/yo", requireAuth, async (req, res) => {
  const datos = esquema.parse(req.body);
  await rectificarPerfil(req.user.id, datos);
});

router.delete("/usuarios/yo", requireAuth, async (req, res) => {
  await eliminarDatosUsuario(req.user.id);
  await registrarAuditoria("eliminar", req.user.id);
});

router.post("/autorizacion/revocar", requireAuth, async (req, res) => {
  await revocarAutorizacion(req.user.id);
});

export async function rectificarPerfil(usuarioId: string, cambios: unknown) {
  await marcarReclamoEnTramite(usuarioId);
  await aplicarCambios(usuarioId, cambios);
  await propagarActualizacionAEncargados(usuarioId, cambios);
}

export async function revocarAutorizacion(usuarioId: string) {
  await prisma.autorizacionTratamiento.update({ where: { usuarioId }, data: { revocadaEn: new Date() } });
  await detenerTratamiento(usuarioId);
}

export default router;
''',
    "src/servicios/encargados.ts": '''\
export async function propagarActualizacionAEncargados(usuarioId: string, cambios: unknown) {
  for (const encargado of ENCARGADOS) {
    await cola.encolar(encargado.id, { usuarioId, cambios });
  }
}
''',
    "src/servicios/politica.ts": '''\
export const VERSION_POLITICA_ACTUAL = "2026-02";

export function exigirReautorizacionSiCambioPolitica(usuario: Usuario) {
  if (usuario.versionPoliticaAceptada !== VERSION_POLITICA_ACTUAL) {
    return "/politica-de-privacidad/reaceptar";
  }
}
''',
    "src/servicios/menores.ts": '''\
export function esMenorDeEdad(fechaNacimiento: Date): boolean {
  return edadEnAnios(fechaNacimiento) < 18;
}

export function validarRegistro(dto: RegistroDto) {
  // Art. 7 Ley 1581: datos de NNA solo con autorización del representante legal.
  if (esMenorDeEdad(dto.fechaNacimiento) && !dto.autorizacionRepresentanteLegal) {
    throw new Error("Se requiere autorización del representante legal");
  }
}
''',
    "src/servicios/minimizacion.ts": '''\
export function minimizarDatos(usuario: Usuario) {
  return { id: usuario.id, plan: usuario.plan };
}
''',
    "prisma/schema.prisma": '''\
model AutorizacionTratamiento {
  usuarioId       String   @id
  finalidades     String
  versionPolitica String
  otorgadaEn      DateTime
  revocadaEn      DateTime?
}

model PerfilSalud {
  usuarioId       String @id
  // Dato sensible: opcional (art. 6 Ley 1581); el titular no está obligado a autorizarlo.
  condicionMedica String? // cifrado a nivel de aplicación con cifrarCampo()
}
''',
    "src/config/baseDatos.ts": '''\
export const baseDatos = {
  url: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: true },
};
export const jwtSecret = process.env.JWT_SECRET;
''',
    "config/transferencias.yaml": '''\
transferenciasInternacionales:
  - destino: us-east-1
    mecanismo: clausulas_modelo
    declaracionDeConformidad: true
''',
    "config/proveedores.yaml": '''\
registroDeProveedores:
  - nombre: sendgrid
    encargado: true
    contratoDeTransmision: firmado
    alcanceDeAcceso: solo-envio
    bajaDeProveedor: revocar-llaves-y-eliminar-datos
''',
    "infra/base-datos.cfn.yaml": '''\
Resources:
  Base:
    Type: AWS::RDS::DBInstance
    Properties:
      PubliclyAccessible: false
      StorageEncrypted: true
      KmsKeyId: !Ref LlaveDatos
      BackupRetentionPeriod: 7
      VPCSecurityGroups: [!Ref GrupoBase]
  GrupoBase:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress:
        - CidrIp: 10.0.0.0/16
          FromPort: 5432
          ToPort: 5432
  Exportaciones:
    Type: AWS::S3::Bucket
    Properties:
      PublicAccessBlockConfiguration:
        BlockPublicAcls: true
        BlockPublicPolicy: true
''',
    "jobs/retencion.ts": '''\
import cron from "node-cron";

const retencionDias = 90;

// Purga diaria de datos vencidos según la política de retención.
cron.schedule("0 3 * * *", () => purgarVencidos({ antiguedadDias: retencionDias }));

export function anonimizarEventos(eventos: Evento[]) {
  return eventos.map(seudonimizar);
}
''',
    "scripts/sembrarStaging.ts": '''\
import { faker } from "@faker-js/faker";

// Datos sintéticos para staging; nunca se restaura producción en staging.
export const semillaStaging = () => ({ correo: faker.internet.email(), nombre: faker.person.fullName() });
''',
    "docs/runbook-incidentes.md": '''\
# Runbook de incidentes de seguridad

Ante una brecha de datos personales: escalar a guardia, abrir incidente, notificar al
oficial de datos y evaluar el reporte a la SIC.
''',
}

BAD: Files = {
    "app/routes.py": '''\
import logging

from flask import Flask, request

app = Flask(__name__)
API_KEY = "a1b2c3d4e5f6a7b8c9d0e1f2"


@app.post("/signup")
def signup():
    logging.info("new user %s %s", request.form["email"], request.form["phone"])
    db.execute("INSERT INTO users(email, phone, password) VALUES (?,?,?)")


@app.get("/admin/users")
def all_users():
    return dump_all_users()
''',
    "app/settings.py": '''\
DATABASE_URL = "postgresql://db.internal/prod?sslmode=disable"
''',
    "web/signup.html": '''\
<form method="post" action="/signup">
  <input name="email" type="email">
  <input name="health_condition" required>
  <input type="checkbox" name="accept_marketing" checked>
</form>
''',
    "app/profile.py": '''\
from sqlalchemy import Column, String


class Profile(Base):
    biometric_template = Column(String, nullable=False)
''',
    "infra/main.tf": '''\
resource "aws_db_instance" "main" {
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "exports" {
  acl = "public-read"
}
''',
}

# Same anti-patterns, TypeScript/Express/Prisma/CloudFormation conventions.
BAD_ALT: Files = {
    "src/rutas/admin.ts": '''\
import { Router } from "express";

const router = Router();
const claveApi = "qwertyuiop1234567890abcd";

router.post("/registro", async (req, res) => {
  console.log("nuevo usuario", req.body.correo, req.body.telefono);
  await prisma.usuario.create({ data: req.body });
});

router.get("/admin/usuarios", async (_req, res) => {
  res.json(await volcarTodosLosUsuarios());
});

export default router;
''',
    "src/config/baseDatos.ts": '''\
export const baseDatos = { url: "postgres://db.interna/prod?sslmode=disable" };
''',
    "src/componentes/Registro.tsx": '''\
export const Registro = () => (
  <form>
    <input name="correo" type="email" />
    <input type="checkbox" name="aceptaMarketing" defaultChecked />
  </form>
);
''',
    "prisma/schema.prisma": '''\
model PerfilBiometrico {
  usuarioId     String @id
  huellaDactilar String
}
''',
    "infra/base-datos.cfn.yaml": '''\
Resources:
  Base:
    Type: AWS::RDS::DBInstance
    Properties:
      PubliclyAccessible: true
      StorageEncrypted: false
  Grupo:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress:
        - CidrIp: 0.0.0.0/0
          FromPort: 5432
  Exportaciones:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
''',
}

# No personal-data processing at all: nothing may pass or fail.
NEUTRAL: Files = {
    "README.md": "# Static docs site\n\nBuild with `make docs`.\n",
    "site/index.html": "<h1>Release notes</h1><p>Version 1.2 shipped.</p>\n",
}

# Both control and anti-pattern markers present: must stay inconclusive.
MIXED: Files = {
    "app/routes.py": '''\
import logging

from flask import Flask, request
from flask_login import login_required, current_user

app = Flask(__name__)


@app.delete("/users/me")
@login_required
def delete_account():
    delete_user_data(current_user.id)


@app.post("/signup")
def signup():
    logging.info("signup email=%s", request.form["email"])
''',
    "app/settings.py": '''\
ENCRYPT_AT_REST = True
DATABASE_SSL = True
DATABASE_URL = "postgresql://db.internal/prod?sslmode=disable"
user_email_field = "email"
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

# Control + anti-pattern together must never produce an automatic verdict.
MIXED_MUST_BE_REVIEW = frozenset({"CO-ENCRYPT-001"})

# Every CO check must pass on BOTH independent good trees (different language,
# naming and infra format). If a check cannot, it stays `pending` — see
# run_co_inspection_fixtures.reassess_scanner_coverage.
GOOD_MUST_PASS = frozenset(
    {
        "CO-INVENTORY-001", "CO-COLLECT-001", "CO-AUTH-001", "CO-AUTHPROOF-001",
        "CO-REVOKE-001", "CO-SENSITIVE-001", "CO-PURPOSE-001", "CO-MINIMIZE-001",
        "CO-ACCURACY-001", "CO-NOTICE-001", "CO-CIRCULATION-001", "CO-ACCESS-001",
        "CO-RECTIFY-001", "CO-DELETE-001", "CO-USE-001", "CO-CHANNEL-001",
        "CO-RETENTION-001", "CO-IAM-001", "CO-LOGS-001", "CO-EXFIL-001",
        "CO-ENCRYPT-001", "CO-BACKUP-001", "CO-TRANSFER-001", "CO-XBORDER-001",
        "CO-TRANSMIT-001", "CO-SYNC-001", "CO-OUTSRC-001", "CO-LEASTPRIV-001",
        "CO-MINORS-001", "CO-INCIDENT-001", "CO-ANON-001", "CO-DBHARDEN-001",
        "CO-SECRETS-001", "CO-POLICYCHG-001",
    }
)
# Explicit anti-patterns that must fail on BOTH bad trees. Other checks never fail
# on absence of evidence.
BAD_MUST_FAIL = frozenset(
    {
        "CO-AUTH-001",
        "CO-MINIMIZE-001",
        "CO-IAM-001",
        "CO-EXFIL-001",
        "CO-ENCRYPT-001",
        "CO-SECRETS-001",
        "CO-CIRCULATION-001",
        "CO-DBHARDEN-001",
        "CO-SENSITIVE-001",
    }
)
