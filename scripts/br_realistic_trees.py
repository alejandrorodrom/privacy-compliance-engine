#!/usr/bin/env python3
"""Realistic (non-synthetic-marker) sample trees for BR-* detector validation.

Two independent good trees (Python/Flask/SQLAlchemy/Terraform and
TypeScript/Express/Prisma/CloudFormation in Portuguese camelCase) and two
independent bad trees verify that BR-* detectors generalize across naming and
framework conventions rather than only matching synthetic fixture tokens.

Literals below are fake, non-functional placeholders — never secrets or real PII.
"""

from __future__ import annotations

Files = dict[str, str]

GOOD: Files = {
    "app/models.py": '''\
from sqlalchemy import Boolean, Column, DateTime, String
from sqlalchemy_utils import EncryptedType
from .db import Base


class User(Base):
    __tablename__ = "users"
    email = Column(String)
    cpf = Column(String)
    full_name = Column(String)
    phone = Column(String)
    profile_public = Column(Boolean, default=False)


class ConsentRecord(Base):
    """LGPD art. 8º §2º: prova do consentimento específico por finalidade."""

    __tablename__ = "consent_records"
    user_id = Column(String)
    purposes = Column(String)
    legal_basis = Column(String)  # consent / contract / legitimate_interest
    policy_version = Column(String)
    granted_at = Column(DateTime)
    revoked_at = Column(DateTime)


class HealthProfile(Base):
    """Dado sensível de saúde (LGPD art. 11): criptografado e opcional."""

    __tablename__ = "health_profiles"
    user_id = Column(String)
    health_condition = Column(EncryptedType(String, kms_key), nullable=True)
    allow_economic_health_sharing = False  # art. 11 §4º
''',
    "app/routes.py": '''\
import json
import logging

from flask import Flask, abort, request
from flask_login import current_user, login_required
from pydantic import BaseModel, EmailStr

app = Flask(__name__)
audit_log = logging.getLogger("audit")


class ProfileUpdate(BaseModel):
    email: EmailStr
    full_name: str


@app.post("/signup")
def signup():
    if not request.form.get("accept_privacy_policy"):
        abort(400, "Consentimento específico obrigatório")
    save_consent(
        request.form["email"],
        purposes=["billing"],
        legal_basis="consent",
        policy_version="2026-01",
    )


@app.post("/consent/revoke")
@login_required
def revoke_consent():
    stop_processing(current_user.id)
    audit_log.info("consent revoked user_id=%s", current_user.id)


@app.get("/users/me/export")
@login_required
def export_my_data():
    audit_log.info("export access user_id=%s", current_user.id)
    return json.dumps(load_only_fields(current_user.id, fields_limited=True))


@app.get("/users/me/portability")
@login_required
def export_portable():
    return app.response_class(
        json.dumps(build_portable_package(current_user.id)),
        mimetype="application/json",
    )


@app.put("/users/me")
@login_required
def update_profile():
    payload = ProfileUpdate(**request.get_json())
    save_profile(current_user.id, payload)
    propagate_to_recipients(current_user.id)


@app.delete("/users/me")
@login_required
def delete_account():
    erase_user_cascade(current_user.id, cascade=True)
    audit_log.info("delete user_id=%s", current_user.id)


@app.get("/users/me/shared-use")
@login_required
def list_shared_entities():
    return {"shared_entities": ["sendgrid", "stripe"]}


@app.post("/rights-requests")
@login_required
def create_rights_request():
    ticket = create_ticket(user_id=current_user.id, due_date=15)
    return {"ticket": ticket.id}


@app.post("/processing/oppose")
@login_required
def register_opposition():
    # LGPD art. 18 §2º: oposição em hipótese de dispensa de consentimento (legitimate_interest)
    suspend_on_opposition(current_user.id, opposition_flag=True)
    return {"status": "under_review"}


@app.post("/credit-score/review")
@login_required
def request_automated_decision_review():
    """LGPD art. 20: revisão e explicação dos critérios da decisão automatizada (credit_score)."""
    return explain_criteria(current_user.id, human_review=True)


@app.get("/privacy-policy")
def privacy_policy():
    return render_page("privacy_policy.html")
''',
    "app/settings.py": '''\
import os

SECRET_KEY = os.environ["SECRET_KEY"]
ADMIN_API_KEY = os.environ["ADMIN_API_KEY"]
READ_ONLY_KEY = os.environ["READ_ONLY_KEY"]
DATABASE_SSL = True
ENCRYPT_AT_REST = True
SESSION_COOKIE_SECURE = True
HTTPONLY = True
SAMESITE = "Lax"
DEFAULT_VISIBILITY = "private"
ENCARREGADO_EMAIL = "dpo@empresa.com.br"
''',
    "app/eca_minors.py": '''\
"""LGPD art. 14 + ECA Digital (Lei 15.211/2025) safeguards for children/adolescents."""

TEEN_DEFAULT_PRIVATE = True
GEOLOCATION_DEFAULT = False
PUBLIC_SEARCH = False
ALLOW_BEHAVIORAL_ADS_MINORS = False
REUSE_AGE_DATA_FOR_ADS = False
STORE_ID_IMAGE = False


def onboard_minor(age_years: int, guardian_account_id: str | None):
    if age_years < 16 and not guardian_account_id:
        raise ValueError("under_16_guardian required with parental_supervision")
    verify_parent(guardian_account_id, parental_consent=True, best_interest=True)


def verify_age_assurance(age_verification_token: str):
    result = check_token(age_verification_token)
    discard_id_document()
    return result
''',
    "web/Signup.tsx": '''\
export function SignupForm() {
  return (
    <form method="post" action="/signup">
      <input name="email" type="email" required />
      <label>
        <input type="checkbox" name="accept_privacy_policy" required />
        Li o <a href="/privacy-policy">Aviso de Privacidade</a>. Controlador: Empresa S.A.
        Encarregado (DPO): dpo@empresa.com.br. Direitos do titular: acesso, correção e eliminação.
      </label>
    </form>
  );
}

export function CookieBanner({ consent }: { consent: { analytics: boolean } }) {
  if (consent.analytics) {
    loadAnalytics();
  }
  return <button onClick={rejectNonEssential}>Rejeitar cookies não essenciais</button>;
}
''',
    "privacy/data_inventory.yaml": '''\
data_inventory:
  - table: users
    fields: [email, cpf, full_name, phone]
    purpose: billing
    legal_basis: execution_of_contract

record_of_processing_activities:
  - operation: customer_billing
    purpose: faturamento
    legal_basis: obrigacao_legal
    retention: 1825_days

shared_use_inventory:
  - partner: Receita Federal
    legal_basis: obrigacao_legal
    finalidade_compartilhamento: fiscal

international_transfers:
  - destination: us-east-1
    provider: aws
    transfer_mechanism: standard_contractual_clauses_resolucao_19

vendor_inventory:
  - name: sendgrid
    role: processor
    dpa: signed
    controller_instructions: transactional_only
    access_scope: least_privilege_send_only
    offboard: revoke_access_and_purge
''',
    "jobs/retention_and_anon.py": '''\
import hmac
import os


def purge_expired_records():
    """LGPD arts. 15-16: expurgo diário após término do tratamento (retention 90d)."""
    delete_where(older_than_days=90)


def pseudonymize_analytics_dataset(rows):
    secret_salt = os.environ["ANALYTICS_SALT_KMS"]
    return [hmac.new(secret_salt.encode(), r.encode(), "sha256").hexdigest() for r in rows]
''',
    "scripts/staging_seed.py": '''\
from faker import Faker

fake = Faker("pt_BR")


def seed_staging():
    """Dados sintéticos para staging/CI; nunca usa dump de produção."""
    return [{"email": fake.email(), "cpf": "000.000.000-00"}]
''',
    "ops/incident_runbook.md": '''\
# Runbook de Incidentes de Segurança (LGPD art. 48 / Resolução CD/ANPD nº 15/2024)

Detectar evento no Alertmanager/PagerDuty, escalar ao encarregado, avaliar comunicação à ANPD
e manter registro técnico de incidentes por no mínimo 5 anos (incident_retention = 5_years).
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

resource "aws_s3_bucket_public_access_block" "backups" {
  block_public_acls   = true
  block_public_policy = true
}
''',
}

# Independent second "good" tree: TypeScript/Express + Prisma + CloudFormation in Portuguese.
GOOD_ALT: Files = {
    "src/governanca/mapaDeDados.ts": '''\
export const inventarioDeDados = [
  { tabela: "usuarios", campos: ["email", "cpf", "telefone"], finalidade: "cobranca", baseLegal: "execucao_de_contrato" },
];

export const registroDeOperacoesDeTratamento = [
  { operacao: "cobranca", finalidade: "faturamento", baseLegal: "obrigacao_legal", retencao: "5_anos" },
];
''',
    "src/rotas/cadastro.ts": '''\
import { Router } from "express";

const router = Router();

router.post("/cadastro", async (req, res) => {
  if (!req.body.aceitarPoliticaPrivacidade) {
    return res.status(400).json({ erro: "Consentimento específico obrigatório" });
  }
  await salvarConsentimento({
    email: req.body.email,
    finalidades: ["cobranca"],
    baseLegal: "consentimento",
    versaoPolitica: "2026-02",
    concedidoEm: new Date(),
  });
  res.status(201).end();
});

router.get("/politica-de-privacidade", (_req, res) => {
  res.send(
    "Política de Privacidade - Controlador: Empresa Ltda - Encarregado: privacidade@empresa.com.br - " +
    "Direitos do titular: confirmação, acesso, correção e eliminação."
  );
});

export default router;
''',
    "src/rotas/direitosTitular.ts": '''\
import { Router } from "express";
import { z } from "zod";

const router = Router();
const esquemaPerfil = z.object({ email: z.string().email(), nomeCompleto: z.string() });

router.post("/canal-do-titular", exigirAutenticacao, async (req, res) => {
  const reqTitular = await prisma.requerimentoTitular.create({
    data: { usuarioId: req.user.id, protocolo: gerarProtocolo(), prazo: 15 },
  });
  res.status(201).json({ protocolo: reqTitular.protocolo });
});

router.get("/usuarios/meus-dados", exigirAutenticacao, async (req, res) => {
  await registrarAuditoria("acesso", req.user.id);
  res.json(await selecionarCamposNecessarios(req.user.id));
});

router.get("/usuarios/portabilidade", exigirAutenticacao, async (req, res) => {
  res.json({ formatoEstruturado: true, dados: await exportarPortabilidade(req.user.id) });
});

router.get("/usuarios/compartilhamento", exigirAutenticacao, async (_req, res) => {
  res.json({ destinatarios: ["Receita Federal", "Parceiro Logístico"], usoCompartilhado: true });
});

router.patch("/usuarios/me", exigirAutenticacao, async (req, res) => {
  const dados = esquemaPerfil.parse(req.body);
  await atualizarCadastro(req.user.id, dados);
  await notificarOperadores(req.user.id);
});

router.delete("/usuarios/me", exigirAutenticacao, async (req, res) => {
  await excluirDadosUsuario(req.user.id);
  await registrarAuditoria("excluir", req.user.id);
});

router.post("/consentimento/revogar", exigirAutenticacao, async (req, res) => {
  await prisma.consentimento.update({ where: { usuarioId: req.user.id }, data: { revogadoEm: new Date() } });
  await interromperTratamento(req.user.id);
});

router.post("/tratamento/oposicao", exigirAutenticacao, async (req, res) => {
  // Art. 18 §2º: oposição ao tratamento em legítimo interesse / dispensa de consentimento
  await suspenderPorOposicao(req.user.id, { flagOposicao: true });
  res.json({ status: "em_analise" });
});

router.post("/credito/solicitar-revisao", exigirAutenticacao, async (req, res) => {
  // Art. 20: decisão automatizada de score de crédito com explicação de critérios
  res.json(await explicarCriteriosDecisao(req.user.id, { scoreDeCredito: true, revisaoHumana: true }));
});

export default router;
''',
    "src/servicos/ecaDigital.ts": '''\
// LGPD art. 14 + ECA Digital (Lei 15.211/2025) para crianças e adolescentes
export const padraoAdolescentePrivado = true;
export const geolocalizacaoPadrao = false;
export const buscaPublica = false;
export const publicidadeComportamentalMenores = false;
export const usarDadosIdadeParaAnuncios = false;
export const reterDocumento = false;

export async function cadastrarMenorDeIdade(idade: number, responsavelId?: string) {
  if (idade < 16 && !responsavelId) {
    throw new Error("menor_16_vinculado exige supervisaoParental");
  }
  await verificarResponsavel(responsavelId, { consentimentoParental: true, melhorInteresse: true });
}

export async function afericaoDeIdade(sinalDeIdade: string) {
  const ok = await validarSinal(sinalDeIdade);
  await descartarDocumento();
  return ok;
}
''',
    "src/componentes/BannerCookies.tsx": '''\
export function BannerCookies({ aceitouCookies }: { aceitouCookies: boolean }) {
  if (aceitouCookies) {
    iniciarAnalytics();
  }
  return <button onClick={rejeitarNaoEssenciais}>Preferências de cookies</button>;
}
''',
    "prisma/schema.prisma": '''\
model Usuario {
  id            String  @id
  email         String
  cpf           String
  perfilPublico Boolean @default(false)
}

model PerfilSaude {
  usuarioId                        String  @id
  // Dado sensível (art. 11 LGPD): criptografado e vedado compartilhamento econômico (§4º)
  dadosDeSaude                     String? // criptografado com KMS (art_11)
  compartilhamentoVantagemEconomica Boolean @default(false)
}
''',
    "src/config/seguranca.ts": '''\
export const bancoDeDados = {
  url: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: true },
};
export const chaveAdmin = process.env.CHAVE_ADMIN;
export const chaveLeitura = process.env.CHAVE_LEITURA;
export const cookiesSessao = {
  httpOnly: true,
  sameSite: "strict",
  visibilidadePadrao: "privado",
};
''',
    "config/parceirosETransferencias.yaml": '''\
parceirosCompartilhamento:
  - destinatarios: [OperadoraLogistica]
    usoCompartilhado: true
    baseLegal: consentimento_especifico

transferenciasInternacionais:
  - destino: eu-west-1
    mecanismo: clausulas_padrao_resolucao_19

inventarioFornecedores:
  - nome: aws_ses
    papel: operador
    instrucoesDoControlador: somente_transacional
    escopoDeAcesso: privilegio_minimo_somente_envio
    desligamentoFornecedor: revogar_chaves_e_excluir
''',
    "jobs/retencaoEAnonimizacao.ts": '''\
import cron from "node-cron";

// Término do tratamento: expurgar registros vencidos (retenção 90 dias)
cron.schedule("0 2 * * *", () => eliminarVencidos({ prazoDeGuardaDias: 90 }));

export function anonimizarDatasetAnalitico(linhas: string[]) {
  const chaveSeparada = process.env.CHAVE_PSEUDONIMIZACAO_KMS!;
  return linhas.map((l) => pseudonimizarComHmac(l, chaveSeparada));
}
''',
    "scripts/seedHomologacao.ts": '''\
import { faker } from "@faker-js/faker";

// Dados sintéticos em homologação/CI; nunca copiar produção.
export const gerarSeedHomologacao = () => ({ email: faker.internet.email(), cpf: "000.000.000-00" });
''',
    "docs/plano-incidentes.md": '''\
# Comunicação de Incidente de Segurança (LGPD art. 48 / Resolução 15 ANPD)

Alertar no PagerDuty, acionar encarregado, avaliar comunicação à ANPD e manter
retenção de incidentes por 5 anos.
''',
    "infra/banco.cfn.yaml": '''\
Resources:
  BancoPrincipal:
    Type: AWS::RDS::DBInstance
    Properties:
      PubliclyAccessible: false
      StorageEncrypted: true
      KmsKeyId: !Ref ChaveKms
      BackupRetentionPeriod: 7
      VPCSecurityGroups: [!Ref GrupoBanco]
  GrupoBanco:
    Type: AWS::EC2::SecurityGroup
    Properties:
      SecurityGroupIngress:
        - CidrIp: 10.0.0.0/16
          FromPort: 5432
          ToPort: 5432
  BucketBackups:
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

from flask import Flask, request

app = Flask(__name__)
API_KEY = "a1b2c3d4e5f6a7b8c9d0e1f2"


@app.post("/signup")
def signup():
    logging.info("novo cadastro %s %s", request.form["email"], request.form["cpf"])
    db.execute("INSERT INTO users(email, cpf, password) VALUES (?,?,?)")


@app.get("/admin/users")
def admin_users():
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
<script src="https://www.googletagmanager.com/gtag/js"></script>
<script>
  window.dataLayer = window.dataLayer || [];
  gtag('config', 'G-123456');
</script>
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

BAD_ALT: Files = {
    "src/rotas/admin.ts": '''\
import { Router } from "express";

const router = Router();
const chaveApi = "qwertyuiop1234567890abcd";

router.post("/cadastro", async (req, res) => {
  console.log("novo usuario", req.body.email, req.body.cpf);
  await prisma.usuario.create({ data: req.body });
});

router.get("/admin/usuarios", async (_req, res) => {
  res.json(await exportarTodosUsuarios());
});

export default router;
''',
    "src/config/banco.ts": '''\
export const banco = { url: "postgres://db.interna/prod?sslmode=disable" };
export const analyticsConsent = true;
''',
    "src/componentes/Cadastro.tsx": '''\
export const Cadastro = () => (
  <form>
    <input name="email" type="email" />
    <input type="checkbox" name="aceitarMarketing" defaultChecked />
  </form>
);
''',
    "prisma/schema.prisma": '''\
model PerfilBiometrico {
  usuarioId        String @id
  impressaoDigital String
}
''',
    "infra/banco.cfn.yaml": '''\
Resources:
  Banco:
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
  Exportacoes:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
''',
}

# Static site without personal-data processing: no check may pass or fail.
NEUTRAL: Files = {
    "README.md": "# Documentação estática\n\nExecute `make docs` para compilar.\n",
    "site/index.html": "<h1>Notas de versão</h1><p>Versão 1.2 publicada.</p>\n",
}

# Both control and anti-pattern markers present: must stay inconclusive.
MIXED: Files = {
    "app/settings.py": '''\
ENCRYPT_AT_REST = True
DATABASE_SSL = True
DATABASE_URL = "postgresql://db.internal/prod?sslmode=disable"
user_email = "email"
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

MIXED_MUST_BE_REVIEW = frozenset({"BR-CRYPTO-001"})

# All 41 BR-* checks must pass on BOTH independent good trees to earn
# `partially_verified` in run_br_inspection_fixtures.reassess_scanner_coverage.
GOOD_MUST_PASS = frozenset(
    {
        "BR-INVENTORY-001",
        "BR-BASIS-001",
        "BR-CONSENT-001",
        "BR-CONSENT-002",
        "BR-SENSITIVE-001",
        "BR-PURPOSE-001",
        "BR-MINIMIZE-001",
        "BR-QUALITY-001",
        "BR-NOTICE-001",
        "BR-ACCESS-001",
        "BR-CORRECT-001",
        "BR-ERASE-001",
        "BR-PORTABILITY-001",
        "BR-SHAREDINFO-001",
        "BR-CHANNEL-001",
        "BR-ADM-001",
        "BR-RETENTION-001",
        "BR-ANON-001",
        "BR-CHILDREN-001",
        "BR-IAM-001",
        "BR-PBDESIGN-001",
        "BR-LOGS-001",
        "BR-EXFIL-001",
        "BR-CRYPTO-001",
        "BR-BACKUP-001",
        "BR-SHARED-001",
        "BR-XFER-001",
        "BR-OPERATOR-001",
        "BR-CLOUD-001",
        "BR-OPS-001",
        "BR-INCIDENT-001",
        "BR-STORAGE-001",
        "BR-SECRETS-001",
        "BR-RECORDS-001",
        "BR-HEALTH-001",
        "BR-OPPOSE-001",
        "BR-ECA-DEFAULTS-001",
        "BR-ECA-AGE-001",
        "BR-ECA-PARENTAL-001",
        "BR-ECA-ADS-001",
        "BR-COOKIES-001",
    }
)

BAD_MUST_FAIL = frozenset(
    {
        "BR-CONSENT-001",
        "BR-SENSITIVE-001",
        "BR-MINIMIZE-001",
        "BR-IAM-001",
        "BR-EXFIL-001",
        "BR-CRYPTO-001",
        "BR-STORAGE-001",
        "BR-SECRETS-001",
        "BR-COOKIES-001",
    }
)
