#!/usr/bin/env python3
"""Realistic sample trees for EC-* detector validation (Ecuador).

A fictional online pharmacy ("Farmacia Andina") written the way an Ecuadorian
team would name things — clientes, cedula, consentimientos, encargados,
recetas, compra a plazos — not with the check ids or fixture markers. The trees
check that detectors discriminate on natural code: the good tree passes and
never fails, the bad tree fails on explicit anti-patterns and never passes, the
neutral tree never decides, the mixed tree stays inconclusive.

All literals are fake, non-functional placeholders. Nothing here is read from a
real environment and nothing here is a secret.
"""

from __future__ import annotations

Files = dict[str, str]

GOOD: Files = {
    "app/modelos.py": '''\
from sqlalchemy import Boolean, Column, Date, DateTime, ForeignKey, String

from .db import Base


class Cliente(Base):
    __tablename__ = "clientes"
    cedula = Column(String)
    correo = Column(String)
    telefono = Column(String)
    fecha_nacimiento = Column(Date)
    perfil_publico = Column(Boolean, default=False)
    tratamiento_suspendido = Column(Boolean, default=False)
    dato_impugnado = Column(Boolean, default=False)


class Consentimiento(Base):
    """Consentimiento por finalidad (LOPDP art. 8; Reglamento 904 art. 5)."""

    __tablename__ = "consentimientos"
    cliente_id = Column(ForeignKey("clientes.id", ondelete="CASCADE"))
    finalidad = Column(String)
    version_texto = Column(String)
    otorgado_en = Column(DateTime)
    revocado_en = Column(DateTime)


class SolicitudDerechos(Base):
    __tablename__ = "solicitudes_derechos"
    tipo = Column(String)  # acceso, rectificacion, eliminacion, oposicion, portabilidad, suspension
    estado = Column(String)
    acuse = Column(String)
    respuesta = Column(String)


class HistorialCambios(Base):
    __tablename__ = "historial_cambios"
    actor_id = Column(String)
    campo = Column(String)
''',
    "app/rutas.py": '''\
import logging

from flask import Flask, abort, jsonify, request
from flask_login import current_user, login_required
from pydantic import BaseModel, EmailStr

from .seguridad import roles_required

app = Flask(__name__)
audit_log = logging.getLogger("audit")

FINALIDADES_PERMITIDAS = {"cuenta", "despacho", "facturacion", "promociones"}

# Base de legitimación declarada por flujo (LOPDP art. 7)
BASES = {
    "registro": {"base_legal": "consentimiento"},
    "despacho": {"base_legal": "contrato"},
    "facturacion": {"base_legal": "obligacion_legal"},
}


class ActualizarPerfil(BaseModel):
    correo: EmailStr
    telefono: str


@app.post("/registro")
def registro():
    if not request.form.get("acepta_tratamiento"):
        abort(400, "Debe aceptar la política de tratamiento de datos personales")
    guardar_consentimiento(request.form["correo"], finalidad="cuenta", version_texto="2026-03")


@app.post("/consentimientos/revocar")
@login_required
def revocar_consentimiento():
    marcar_revocado(current_user.id, request.json["finalidad"])
    bus.publicar("consentimiento.revocado", current_user.id)
    audit_log.info("accion=revocar usuario_id=%s", current_user.id)


@app.get("/mis-datos/exportar")
@login_required
def exportar_datos():
    audit_log.info("accion=export usuario_id=%s", current_user.id)
    return jsonify({"version": 2, "perfil": perfil_de(current_user.id), "pedidos": pedidos_de(current_user.id)})


@app.patch("/perfil")
@login_required
def actualizar_perfil():
    datos = ActualizarPerfil(**request.get_json())
    guardar_perfil(current_user.id, datos)
    historial_cambios.registrar(actor_id=current_user.id, campo="perfil")
    bus.publicar("titular.rectificado", current_user.id)


@app.get("/pedidos/<int:pedido_id>")
@login_required
def ver_pedido(pedido_id):
    pedido = cargar_pedido(pedido_id)
    if pedido.cliente_id != current_user.id:
        abort(403)
    return jsonify(pedido.resumen())


@app.delete("/cuenta")
@login_required
def eliminar_cuenta():
    anonimizar_cliente(current_user.id)
    encolar_purga("indice_busqueda", current_user.id)
    bus.publicar("titular.eliminado", current_user.id)
    audit_log.info("accion=eliminar usuario_id=%s", current_user.id)


@app.post("/derechos")
def solicitud_derechos():
    solicitud = crear_solicitud(request.form["tipo"], request.form["correo"])
    return jsonify({"numero_de_tramite": solicitud.id, "estado_solicitud": solicitud.estado})


@app.get("/admin/clientes/exportar")
@login_required
@roles_required("dpo-ops")
def exportar_clientes():
    filas = consulta_clientes().limit(5000)
    audit_log.info("accion=export_admin actor=%s filas=%s", current_user.id, len(filas))
    return csv_response(filas)
''',
    "app/config.py": '''\
import os

SECRET_KEY = os.environ["SECRET_KEY"]
BASE_API_URL = "https://api.farmacia-andina.ec"
SESSION_COOKIE_SECURE = True
SQLALCHEMY_ENGINE_OPTIONS = {"connect_args": {"sslmode": "require"}}
ANALITICA_ACTIVA = False  # se activa solo tras consentimiento
PERFIL_PUBLICO_POR_DEFECTO = False
RETENCION_SESIONES_DIAS = 30
''',
    "app/registro_logs.py": '''\
import logging


def enmascarar_correo(valor: str) -> str:
    usuario, _, dominio = valor.partition("@")
    return usuario[:2] + "***@" + dominio


class FiltroDatosPersonales(logging.Filter):
    def filter(self, record):
        texto = str(record.msg)
        record.msg = enmascarar_correo(texto) if "@" in texto else record.msg
        return True
''',
    "app/registro_edad.py": '''\
"""Menores: < 15 años requiere representante legal; de 15 a 17 autorizan por sí mismos."""


def validar_edad_registro(fecha_nacimiento, representante=None):
    edad = calcular_edad(fecha_nacimiento)
    if edad < 15 and representante is None:
        raise ValueError("Se requiere el consentimiento del representante legal")
    return {"es_menor": edad < 18, "decisiones_automatizadas": edad >= 18}
''',
    "app/credito.py": '''\
"""Compra a plazos: evaluación de crédito con decisión automatizada informada."""

from datetime import timedelta

AVISO_DECISION = (
    "Esta solicitud se evalúa con una decisión automatizada. Puede conocer los criterios "
    "usados y solicitar_revision por una persona."
)


def evaluar_solicitud(solicitud):
    puntaje = modelo_riesgo.predict(solicitud.variables())
    resultado = "aprobada" if puntaje >= 650 else "revision_humana"
    return {"resultado": resultado, "aviso": AVISO_DECISION, "criterios": modelo_riesgo.criterios()}


def deudas_comunicables(cliente_id):
    """Obligaciones vencidas: se dejan de comunicar 5 años después de la fecha_exigible."""
    return deudas.filter(cliente_id=cliente_id, fecha_exigible__gte=hoy() - timedelta(days=5 * 365))
''',
    "db/recetas.sql": '''\
-- Recetas médicas: datos de salud aislados en su propio esquema
CREATE SCHEMA salud;
CREATE TABLE salud.recetas (
  id serial PRIMARY KEY,
  cliente_id int NOT NULL,
  diagnostico bytea,           -- cifrado con pgcrypto
  medicamento text,
  consentimiento_explicito boolean NOT NULL
);
GRANT SELECT ON salud.recetas TO rol_farmaceutico;
REVOKE ALL ON SCHEMA salud FROM PUBLIC;
''',
    "web/Registro.tsx": '''\
export function Registro() {
  return (
    <form method="post" action="/registro">
      <input name="cedula" required />
      <input name="correo" type="email" required />
      <input name="telefono" />
      <label>
        <input type="checkbox" name="acepta_tratamiento" required />
        Acepto la <a href="/politica-de-privacidad">política de privacidad</a>.
      </label>
      <label>
        <input type="checkbox" name="acepta_promociones" />
        Quiero recibir promociones (opcional)
      </label>
      <p>
        Finalidad: gestionar su cuenta, despachar pedidos y facturar. Responsable: Farmacia Andina S.A.
        Delegado de protección de datos: dpo@farmacia-andina.ec. Puede ejercer sus derechos en /derechos.
      </p>
      <button type="submit">Crear cuenta</button>
    </form>
  );
}
''',
    "web/plantillas/boletin.html": '''\
<p>Promociones de la semana en Farmacia Andina.</p>
<a href="https://farmacia-andina.ec/baja?canal=correo">Darse de baja de este boletín</a>
''',
    "mobile/ingreso.ts": '''\
// Ingreso con huella: la validación ocurre en el dispositivo (LocalAuthentication);
// la plantilla no sale del teléfono. Alternativa equivalente siempre visible: código OTP al correo.
import * as LocalAuthentication from "expo-local-authentication";

export async function ingresarConHuella() {
  return LocalAuthentication.authenticateAsync({ promptMessage: "Ingresar con huella" });
}

export async function ingresarConCodigo(correo: string) {
  return api.post("/ingreso/otp", { correo });
}
''',
    "mobile/despacho.ts": '''\
// Ubicación solo en primer plano para el despacho; se redondea y el historial se purga a los 30 días.
export async function ubicacionDespacho() {
  const pos = await Location.getCurrentPositionAsync({ accuracy: Location.Accuracy.Balanced });
  return { lat: Math.round(pos.coords.latitude * 1000) / 1000, lon: Math.round(pos.coords.longitude * 1000) / 1000 };
}
''',
    "jobs/tareas.py": '''\
"""Tareas programadas (apscheduler)."""
from apscheduler.schedulers.blocking import BlockingScheduler

planificador = BlockingScheduler()
ENCARGADOS = ["correo_transaccional", "courier_despachos"]


@planificador.scheduled_job("cron", hour=3)
def purgar_sesiones_vencidas():
    delete_where(tabla="sesiones", older_than_days=30)
    delete_where(tabla="carritos_abandonados", older_than_days=90)


@planificador.scheduled_job("cron", day_of_week="mon")
def enviar_campana_semanal():
    bajas = cargar_bajas("marketing_optout")
    for cliente in clientes_con_consentimiento("promociones"):
        if cliente.id in bajas or cliente.tratamiento_suspendido:
            continue
        verificar_finalidad(cliente, "promociones")
        enviar_correo(cliente.correo, plantilla="boletin")


@consumidor("titular.eliminado")
@consumidor("titular.rectificado")
@consumidor("titular.suspendido")
def trasladar_a_encargados(evento):
    # la suspensión se propaga a cada encargado igual que la eliminación
    for encargado in ENCARGADOS:
        cola.publicar(encargado, evento)
        registrar_envio(encargado, evento.tipo)


@consumidor("consentimiento.revocado")
def detener_tratamiento(evento):
    suspender_envios(evento.cliente_id)


def puntuar_clientes_para_ofertas(clientes):
    """Segmentación por interés legítimo: respeta la oposición registrada."""
    excluidos = cargar_lista_exclusion("segmentacion")
    return [segmentar(c) for c in clientes if c.id not in excluidos]
''',
    "jobs/analitica.py": '''\
"""Analítica de ventas con datos seudonimizados.

La tabla_correspondencia vive en un almacen_separado (esquema `boveda`) con acceso_restringido
al rol de reidentificación; el equipo de analítica solo ve tokens.
"""


def seudonimizar_pedido(pedido):
    token = boveda_tokens.emitir(pedido.pop("cedula"))
    return {"token_titular": token, "monto": pedido["monto"], "provincia": pedido["provincia"]}


def reidentificar(token, actor):
    registrar_reidentificacion(actor=actor, token=token, motivo="requerimiento del titular")
    return boveda_tokens.resolver(token)
''',
    "integraciones/encargados.yaml": '''\
# Encargados del tratamiento y destinatarios
subprocesadores:
  - nombre: correo_transaccional
    proveedor: sendgrid
    rol: encargado
    region: us-east-1
    alcance: mail.send (solo_envio)
    contrato: contratos/encargo-correo-2026.pdf
    al_terminar: eliminar_al_terminar
  - nombre: courier_despachos
    proveedor: courier_nacional
    rol: encargado
    region: sa-east-1
    alcance: nombre, direccion y telefono del despacho
    contrato: contratos/encargo-courier-2026.pdf
    al_terminar: eliminar_al_terminar

destinatarios:
  - nombre: aseguradora_aliada
    finalidad: cotizacion de seguro a pedido del titular
    consentimiento_por_destinatario: true
''',
    "infra/main.tf": '''\
resource "aws_kms_key" "datos" {
  description = "Llave administrada por el cliente para datos personales"
}

resource "aws_db_instance" "principal" {
  engine                  = "postgres"
  publicly_accessible     = false
  storage_encrypted       = true
  kms_key_id              = aws_kms_key.datos.arn
  backup_retention_period = 14
  vpc_security_group_ids  = [aws_security_group.db.id]
}

resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    cidr_blocks = ["10.20.0.0/16"]
  }
}

resource "aws_s3_bucket" "recetas" {
  bucket = "farmacia-andina-recetas"
}

resource "aws_s3_bucket_public_access_block" "recetas" {
  bucket              = aws_s3_bucket.recetas.id
  block_public_acls   = true
  block_public_policy = true
}

resource "aws_s3_bucket_lifecycle_configuration" "recetas" {
  bucket = aws_s3_bucket.recetas.id
  rule {
    id     = "expirar-recetas"
    status = "Enabled"
    expiration {
      days = 730
    }
  }
}

resource "aws_cloudfront_distribution" "web" {
  default_cache_behavior {
    viewer_protocol_policy = "redirect-to-https"
  }
}

resource "aws_ecs_task_definition" "api_publica" {
  family        = "api-publica"
  task_role_arn = aws_iam_role.api_publica_escritura.arn
}

resource "aws_ecs_task_definition" "exportaciones_admin" {
  family        = "exportaciones-admin"
  task_role_arn = aws_iam_role.panel_lectura_limitada.arn
}

resource "aws_iam_role" "rol_operaciones" {
  name = "rol-operaciones-break-glass"
}

resource "aws_cloudwatch_metric_alarm" "descarga_masiva" {
  alarm_name  = "descarga-masiva-de-recetas"
  metric_name = "FilasExportadas"
  threshold   = 10000
}
''',
    "ops/runbook-incidentes.md": '''\
# Runbook de incidentes de seguridad y vulneraciones de datos personales

1. La alarma `descarga-masiva-de-recetas` o una alerta de Sentry abre un incidente.
2. Clasificación: confidencialidad / integridad / disponibilidad; severidad alta si hay datos de salud.
3. Escalamiento: guardia (on-call) -> responsable de seguridad -> delegado de protección de datos.
4. Los encargados avisan al responsable dentro de 2 días; se evalúa la notificación a la SPDP.
''',
    ".github/workflows/ci.yml": '''\
name: ci
on: [push]
jobs:
  pruebas:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pip install -r requirements.txt pip-audit
      - run: pip-audit
      - run: python scripts/semilla_staging.py --sinteticos
''',
    "scripts/semilla_staging.py": '''\
"""Semilla de staging: solo datos sintéticos generados con Faker."""
from faker import Faker

fake = Faker("es_ES")


def clientes_sinteticos(n=100):
    return [
        {"cedula": fake.numerify("17########"), "correo": fake.email(), "telefono": fake.phone_number()}
        for _ in range(n)
    ]
''',
}

BAD: Files = {
    "app/servidor.py": '''\
import logging

from flask import Flask, jsonify, request

app = Flask(__name__)
DATABASE_URL = "postgresql://farmacia:Clave2026NoReal@db.farmacia-prod.ec/clientes?sslmode=disable"


@app.post("/registro")
def registro():
    logging.info("nuevo cliente %s", request.get_json())
    clientes.insert_one(request.get_json())  # cedula, correo, telefono, fecha_nacimiento


@app.get("/clientes/<cedula>")
def ver_cliente(cedula):
    return jsonify(clientes.find_one({"cedula": cedula}))


@app.get("/cuenta/estado")
def estado_cuenta():
    return render_pdf("estado_cuenta.html", cliente=clientes.find_one({"correo": request.args["correo"]}))


def cachear_cliente(cliente):
    cache.set(f"cliente:{cliente['cedula']}", cliente, timeout=None)
''',
    "app/perfil.py": '''\
perfil_publico = True  # los perfiles se muestran en la comunidad de clientes
COMPARTIR_UBICACION_ACTIVA = True
RETENCION_CLIENTES = None  # no se borra nunca
''',
    "app/bajas.py": '''\
lista_bajas = set()  # clientes que pidieron no recibir promociones


def registrar_baja(correo):
    lista_bajas.add(correo)
''',
    "jobs/campanas.py": '''\
def enviar_campana_promociones():
    for cliente in clientes.find():
        enviar_correo(cliente["correo"], plantilla="promocion")
    audiencia_publicidad.subir(correos_registro=[c["correo"] for c in clientes.find()])
''',
    "app/credito.py": '''\
def evaluar_credito(solicitud):
    puntaje = modelo.predict(solicitud)
    if puntaje < 600:
        solicitud["estado"] = "rechazada"
        return solicitud
    solicitud["estado"] = "aprobada"
    return solicitud


def consultar_morosidad(cedula):
    return deudas.find({"cedula": cedula})  # todas las deudas, sin filtro de antigüedad
''',
    "app/acceso_facial.py": '''\
METODOS_ACCESO = ["facial"]


def ingresar(foto):
    plantilla = reconocimiento_facial.extraer(foto)
    analitica_visitas.guardar(plantilla)
    return comparar(plantilla)
''',
    "jobs/analitica.py": '''\
def exportar_para_analitica(df):
    tabla = df[["seudonimo", "cedula", "monto", "provincia"]]
    tabla.to_parquet("s3://farmacia-analitica/ventas.parquet")
''',
    "db/permisos.sql": '''\
GRANT SELECT ON recetas_diagnosticos TO marketing;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO proveedor_analitica;
''',
    "config/crm.yaml": '''\
proveedor: crm_ventas
exportacion: false
eliminacion: false
acceso_proveedor: total
''',
    "web/registro.html": '''\
<form method="post" action="/registro">
  <input name="cedula">
  <input name="correo" type="email">
  <input name="fecha_nacimiento" type="date">
  <label><input type="checkbox" name="acepta_promociones" checked> Acepto recibir promociones</label>
  <button>Registrarme</button>
</form>
<script>
  fbq("track", "CompleteRegistration", { em: correo, ph: telefono });
</script>
''',
    "infra/main.tf": '''\
resource "aws_db_instance" "principal" {
  engine              = "postgres"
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

resource "aws_s3_bucket" "respaldos_clientes" {
  bucket = "farmacia-respaldos"
  acl    = "public-read"
}

resource "aws_ecs_task_definition" "api_publica" {
  task_role_arn = aws_iam_role.app_admin.arn
}

resource "aws_ecs_task_definition" "exportaciones_masivas" {
  task_role_arn = aws_iam_role.app_admin.arn
}
''',
    ".github/workflows/staging.yml": '''\
name: refrescar-staging
on: workflow_dispatch
jobs:
  copiar:
    runs-on: ubuntu-latest
    steps:
      - run: pg_dump "$PROD_DB" > produccion.dump
      - run: pg_restore -d "$STAGING_DB" produccion.dump  # restaurar volcado de produccion en staging
''',
}

# No personal-data processing at all: nothing may pass or fail.
NEUTRAL: Files = {
    "README.md": (
        "# Guía de estilo del sitio\n\nEste repositorio contiene las notas de versión y la guía "
        "tipográfica. Compilar con `make html`.\n"
    ),
    "sitio/index.html": "<h1>Notas de versión</h1><p>Se corrigieron enlaces rotos y se actualizó la tipografía.</p>\n",
}

# Control and anti-pattern together: must stay inconclusive.
MIXED: Files = {
    "app/rutas.py": '''\
from flask import Flask, abort
from flask_login import current_user, login_required

app = Flask(__name__)


@app.get("/perfil/<int:pid>")
@login_required
def perfil(pid):
    if pid != current_user.id:
        abort(403)
    return cargar(pid)  # correo, cedula
''',
    "api/legado.py": '''\
@app.get("/clientes/<cedula>")
def cliente_legado(cedula):
    return buscar(cedula)
''',
    "app/config.py": '''\
BASE_API_URL = "https://api.farmacia-andina.ec"
ENCRYPT_AT_REST = True
DATABASE_URL = "postgresql://db.interno/clientes?sslmode=disable"
''',
    "app/registro.py": '''\
from .registro_logs import enmascarar_correo


def registrar(request):
    logger.info("registro %s", request.get_json())
''',
    "infra/datos.tf": '''\
resource "aws_db_instance" "principal" {
  publicly_accessible    = false
  vpc_security_group_ids = [aws_security_group.db.id]
}

resource "aws_s3_bucket_public_access_block" "recetas" {
  block_public_acls = true
}

resource "aws_s3_bucket" "exportaciones_clientes" {
  acl = "public-read"
}
''',
}

TREES: dict[str, Files] = {"good": GOOD, "bad": BAD, "neutral": NEUTRAL, "mixed": MIXED}

MIXED_MUST_BE_REVIEW = frozenset({"EC-IAM-001", "EC-CRYPTO-001", "EC-STORAGE-001", "EC-MINIMIZE-001"})

GOOD_MUST_PASS = frozenset(
    {
        "EC-INVENTORY-001",
        "EC-LEGITIMACY-001",
        "EC-CONSENT-001",
        "EC-REVOKE-001",
        "EC-SPECIALCAT-001",
        "EC-PURPOSE-001",
        "EC-MINIMIZE-001",
        "EC-QUALITY-001",
        "EC-NOTICE-001",
        "EC-ACCESS-001",
        "EC-RECTIFY-001",
        "EC-ERASE-001",
        "EC-OPPOSE-001",
        "EC-PORTABILITY-001",
        "EC-SUSPEND-001",
        "EC-AUTODEC-001",
        "EC-CHANNEL-001",
        "EC-RETENTION-001",
        "EC-PBD-001",
        "EC-IAM-001",
        "EC-RISKCTL-001",
        "EC-AUDITLOG-001",
        "EC-EXFIL-001",
        "EC-CRYPTO-001",
        "EC-BACKUP-001",
        "EC-TRANSFER-001",
        "EC-XBORDER-001",
        "EC-PROCESSOR-001",
        "EC-OUTSOURCE-001",
        "EC-OPSACCESS-001",
        "EC-MINORS-001",
        "EC-INCIDENT-001",
        "EC-STORAGE-001",
        "EC-SECRETS-001",
        "EC-MARKETING-001",
        "EC-ANONYMIZE-001",
        "EC-DOWNSTREAM-001",
        "EC-HEALTH-001",
        "EC-CREDIT-001",
        "EC-BIOMETRIC-001",
    }
)
BAD_MUST_FAIL = frozenset(
    {
        "EC-CONSENT-001",
        "EC-SPECIALCAT-001",
        "EC-PURPOSE-001",
        "EC-MINIMIZE-001",
        "EC-QUALITY-001",
        "EC-AUTODEC-001",
        "EC-RETENTION-001",
        "EC-PBD-001",
        "EC-IAM-001",
        "EC-EXFIL-001",
        "EC-CRYPTO-001",
        "EC-BACKUP-001",
        "EC-TRANSFER-001",
        "EC-PROCESSOR-001",
        "EC-OUTSOURCE-001",
        "EC-OPSACCESS-001",
        "EC-STORAGE-001",
        "EC-SECRETS-001",
        "EC-MARKETING-001",
        "EC-ANONYMIZE-001",
        "EC-HEALTH-001",
        "EC-BIOMETRIC-001",
    }
)
