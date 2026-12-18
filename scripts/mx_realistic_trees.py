#!/usr/bin/env python3
"""Realistic (non-synthetic-marker) sample trees for MX-* detector validation.

A Mexican SaaS written the way a real team would (FastAPI/SQLAlchemy, React,
Terraform, Spanish identifiers), NOT with the invented markers of the
+/-/edge fixtures. They prove detectors discriminate on natural code.

Literals below are fake, non-functional placeholders. They are never read from a
real environment and are not secrets.
"""

from __future__ import annotations

Files = dict[str, str]

GOOD: Files = {
    "app/models.py": '''\
from sqlalchemy import Column, String, DateTime, Boolean
from .db import Base


class Cliente(Base):
    __tablename__ = "clientes"
    email = Column(String)
    curp = Column(String)
    telefono = Column(String)
    clabe = Column(String)
    consentimiento_expreso = Column(Boolean, nullable=False)
    consent_given_at = Column(DateTime)
    blocked_at = Column(DateTime)
    deleted_at = Column(DateTime)
''',
    "app/arco.py": '''\
from fastapi import APIRouter, Depends
from .auth import get_current_user
from .identidad import verificar_identidad

router = APIRouter()
TIPOS = ["acceso", "rectificacion", "cancelacion", "oposicion"]


@router.post("/arco/solicitud")
def crear_solicitud(sol, user=Depends(get_current_user)):
    verificar_identidad(sol.identificacion_oficial)
    return registrar(sol)


@router.get("/arco/acceso")
def acceso(user=Depends(get_current_user)):
    return export_user_data(user)


@router.put("/api/perfil")
def editar_perfil(datos, user=Depends(get_current_user)):
    return actualizar(user, datos)


def oposicion(cliente):
    cliente.stop_processing = True


def revocar_consentimiento(cliente):
    cliente.consent_given = False
''',
    "app/credito.py": '''\
def evaluar(solicitud, model, X):
    risk_score = model.predict(X)
    if risk_score < 0.3:
        queue_human_review(solicitud)
    return risk_score
''',
    "app/jobs.py": '''\
def depurar_bloqueados(db, cutoff):
    db.execute("DELETE FROM clientes WHERE blocked_at < :cutoff", {"cutoff": cutoff})


def enviar_newsletter(clientes):
    for cliente in clientes:
        if cliente.opted_out:
            continue
        send_campaign(cliente)
''',
    "app/observabilidad.py": '''\
import os
import sentry_sdk

sentry_sdk.init(dsn=os.environ["SENTRY_DSN"])
INSTALLED_APPS = ["auditlog"]
LOGGING = {"filters": {"pii_filter": {}}}
''',
    "web/templates/registro.html": '''\
<form action="/registro" method="post">
  <p>Aviso de privacidad simplificado: tus datos se usan para abrir tu cuenta.</p>
  <a href="/aviso-de-privacidad">Consulta el aviso integral</a>
</form>
''',
    "web/src/config.ts": "export const apiUrl = process.env.API_URL\n",
    "infra/main.tf": '''\
provider "aws" {
  region = "us-east-1"
}

resource "aws_s3_bucket_public_access_block" "docs" {
  block_public_acls   = true
  block_public_policy = true
}

resource "aws_db_instance" "clientes" {
  publicly_accessible     = false
  storage_encrypted       = true
  backup_retention_period = 7
}
''',
    "app/marketing.py": '''\
SUBPROCESSORS = ["hubspot", "sendgrid"]


def sincronizar_crm(cliente):
    if not cliente.allow_sharing:
        return
    hubspot.crm.contacts.basic_api.create(email=cliente.email)


def audiencia(clientes):
    elegibles = [c for c in clientes if has_consent(c, "marketing")]
    meta.upload_custom_audience(elegibles)
''',
    "app/cuenta.py": '''\
def eliminar_cuenta(cliente):
    cliente.blocked_at = now()
    hubspot.crm.contacts.basic_api.archive(cliente.crm_id)
    publish("cliente.eliminado", cliente.id)
''',
    "app/admin_export.py": '''\
@router.get("/admin/export/clientes")
def exportar(user=Depends(require_role("dpo"))):
    audit_log.record(user, "export_clientes")
    return StreamingResponse(csv_rows(), media_type="text/csv")
''',
    "app/backoffice.py": '''\
import os

# backoffice interno: acceso con SSO (Okta) y cuentas nominales
OKTA_ISSUER = os.environ["OKTA_ISSUER"]
''',
    "etl/anonimizar.py": '''\
from presidio_anonymizer import AnonymizerEngine

engine = AnonymizerEngine()
''',
    "infra/proveedores.tf": '''\
resource "aws_iam_role" "proveedor_etl" {
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "proveedor_ro" {
  role       = aws_iam_role.proveedor_etl.name
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}
# offboard: revoke_vendor() al fin de contrato
''',
    "supabase/migrations/001_clientes.sql": '''\
alter table clientes enable row level security;
create policy propios on clientes using (auth.uid() = user_id);
''',
    "scripts/offboard_plataforma.py": "def export_and_delete(tenant):\n    ...\n",
    "seeds/dev.py": '''\
from faker import Faker

fake = Faker("es_MX")
for _ in range(50):
    Cliente.create(email=fake.email())
''',
}

BAD: Files = {
    "app/registro.js": '''\
app.post("/registro", (req, res) => {
  console.log("nuevo registro", req.body.email)
  const cliente = { email: req.body.email, curp: req.body.curp, diagnostico: req.body.diagnostico }
  fetch("http://api.socio-comercial.mx/clientes", { method: "POST", body: JSON.stringify(cliente) })
})

app.get("/export/all", (req, res) => {
  res.send(db.query("SELECT * FROM clientes"))
})
''',
    "app/credito.py": '''\
def evaluar(solicitud, model, X):
    risk_score = model.predict(X)
    if risk_score < 0.3:
        auto_reject(solicitud)
''',
    "app/newsletter.py": '''\
def enviar_newsletter(clientes):
    for cliente in clientes:
        mail(cliente)
''',
    "web/src/Pago.tsx": '''\
export const Pago = () => (
  <form>
    <input name="clabe" />
    <input type="checkbox" defaultChecked /> Acepto
  </form>
)
''',
    "web/.env.example": "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=\n",
    "docs/arco.md": "Solicitudes ARCO: acceso, rectificación y cancelación por correo.\n",
    "infra/main.tf": '''\
resource "aws_s3_bucket_acl" "expedientes_salud_biometria" {
  acl = "public-read"
}

resource "aws_db_instance" "clientes" {
  publicly_accessible     = true
  backup_retention_period = 7
}
''',
    "app/crm.py": '''\
def sincronizar(cliente):
    # cliente.allow_sharing es False cuando rechaza la transferencia
    hubspot.crm.contacts.basic_api.create(email=cliente.email)


def eliminar_cuenta(cliente):
    cliente.delete()
''',
    "app/audiencias.py": '''\
def audiencia(clientes):
    meta.upload_custom_audience(clientes)
''',
    "etl/anonimizar.py": '''\
import hashlib

df["email"] = df["email"].map(lambda e: hashlib.sha256(e.encode()).hexdigest())
''',
    "docker-compose.yml": '''\
services:
  phpmyadmin:
    image: phpmyadmin
    environment:
      PMA_USER: root
      PMA_PASSWORD: ${MYSQL_ROOT_PASSWORD}
''',
    "infra/proveedores.tf": '''\
resource "aws_iam_role" "proveedor_soporte" {
  name = "proveedor-soporte"
}

resource "aws_iam_role_policy_attachment" "proveedor_admin" {
  role       = aws_iam_role.proveedor_soporte.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
''',
    "firestore.rules": '''\
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /{document=**} {
      allow read, write: if true;
    }
  }
}
''',
    "db/prod_backup_2026.sql": (
        "INSERT INTO clientes (nombre, email) VALUES ('Titular Uno', 'titular.uno@correo-real.mx');\n"
    ),
}
