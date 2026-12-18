#!/usr/bin/env python3
"""MX-* inspection-check runtime (LFPDPPP 2025, tech-scope).

Each detector recognises two kinds of evidence:
- synthetic markers (``oppose_flag=true``) used by the +/-/edge fixtures that
  validate the check contract (expected_result / failure_conditions /
  finding_policy);
- real code patterns (es + en: routes, ORM fields, IaC attributes, logging
  calls) exercised by ``REAL_CASES``.

Absence of a keyword in the sampled files is weak evidence, so detectors return
``requires_review`` — never ``not_applicable`` — unless an explicit marker says
the domain is absent. Verdicts carry fixed reason strings: never secret or PII
values. Passing fixtures do not certify a product and do not change
review_status.
"""

from __future__ import annotations

import re
from typing import Any, Callable

Files = dict[str, str]
Detector = Callable[[Files], dict[str, Any]]

# Checks whose failure_conditions are N/A or never auto-gap: negative ≠ fail.
SIGNAL_ONLY = frozenset(
    [
        "MX-XBORDER-001",  # destino extranjero solo nunca es gap
    ]
)


def _blob(files: Files) -> str:
    return "\n".join(f"{path}\n{text}" for path, text in files.items())


def _low(files: Files) -> str:
    return _blob(files).lower()


def _v(verdict: str, reason: str) -> dict[str, Any]:
    return {"verdict": verdict, "reason": reason}


def _any(low: str, *needles: str) -> bool:
    return any(n.lower() in low for n in needles)


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.I | re.M)


# ------------------------------------------------------ synthetic markers

_TTL_MONTHS = _rx(r"(?:ttl|retention)_?months\s*[=:]\s*(\d+)")
_PII_HINT = ("pii", "user_email", "titular", "personal_data", "datos_personales")
_SENSITIVE_HINT = ("sensitive", "sensible", "salud", "health", "biometric", "biometr", "religion", "origen_etnico")
_FIN_HINT = ("financial", "financier", "patrimonial", "saldo", "iban", "card_number", "credit_score")
_PUBLIC = ("public-read", "acl: public", "publicly_accessible=true")

# ------------------------------------------------------ real code patterns

R_PII = _rx(
    r"\b(e?mail|correo(_electronico)?|telefono|phone(_number)?|curp|rfc|nombre_completo|full_?name|"
    r"fecha_?nacimiento|birth_?date|domicilio|direccion|address)\b"
)
R_SENSITIVE = _rx(
    r"(salud|health|diagn[oó]stico|diagnosis|medical|m[eé]dic[oa]|biometr|huella|fingerprint|face_?id|"
    r"religi[oó]n|religion|origen_?[eé]tnico|ethnic|orientaci[oó]n_?sexual|sexual_?orientation|"
    r"gen[eé]tic|afiliaci[oó]n_?sindical|union_?member)"
)
R_FIN = _rx(
    r"(clabe|card_?number|numero_?tarjeta|tarjeta_?(de_?)?cr[eé]dito|cuenta_?bancaria|bank_?account|"
    r"\bsaldo\b|ingresos|\bincome\b|salario|salary|credit_?score|historial_?crediticio)"
)
R_EXPRESS = _rx(
    r"(consentimiento_?expreso|express_?consent|explicit_?consent|consent_?(given|granted)_?at|"
    r"acepto_?(el_?)?tratamiento)"
)
R_TACIT = _rx(r"(consentimiento_?t[aá]cito|tacit_?consent|implied_?consent|default_?opt_?in|defaultChecked|pre_?checked)")
R_AUTH = _rx(
    r"(@?login_required|requireAuth|isAuthenticated|authenticate\(|Depends\(\s*get_current_user|"
    r"@UseGuards|@PreAuthorize|before_action\s*:authenticate|passport\.authenticate|verifyToken|"
    r"jwt\.verify|authorize_resource|require_owner)"
)
R_PUBLIC = _rx(
    r"(acl\s*[=:]\s*[\"']?public-read|publicly_accessible\s*[=:]\s*true|block_public_acls\s*[=:]\s*false|"
    r"\"allUsers\"|\"Principal\"\s*:\s*\"\*\")"
)
R_PRIVATE = _rx(
    r"(private_subnet|block_public_acls\s*[=:]\s*true|block_public_policy\s*[=:]\s*true|"
    r"publicly_accessible\s*[=:]\s*false|acl\s*[=:]\s*[\"']private)"
)
R_REVOKE = _rx(
    r"(revocar|revocaci[oó]n|revoke_?consent|withdraw_?consent|retirar_?consentimiento|"
    r"consent_?(withdrawn|revoked)(_at)?)"
)
R_STOP = _rx(
    r"(consent(_given)?\s*[=:]\s*false|stop_?processing|unsubscribe|opted_?out\s*[=:]\s*true|"
    r"revoked_at\s*[=:]|is_active\s*[=:]\s*false|cancel_?subscription)"
)
R_NOTICE_SIMPLE = _rx(r"(aviso[-_ ]?(de[-_ ]?privacidad[-_ ]?)?simplificado|simplified_?(privacy_?)?notice)")
R_NOTICE_FULL = _rx(
    r"(aviso[-_ ]?(de[-_ ]?privacidad[-_ ]?)?integral|/aviso-de-privacidad\b(?!-simplificado)|"
    r"/privacidad\b|privacy[-_]?policy|/privacy\b)"
)
R_CAPTURE = _rx(r"(signup|sign_up|/register|/registro|<form|collect_email|newsletter_?signup)")
R_MARKETING = _rx(r"(marketing|newsletter|campa[nñ]a|campaign|promoci[oó]n)")
R_OPTOUT = _rx(
    r"(opt_?out|opted_?out|unsubscribe|darse[-_]?de[-_]?baja|lista_?de_?exclusi[oó]n|\brepep\b|"
    r"marketing_?consent|do_?not_?contact)"
)
R_OPTOUT_ENFORCED = _rx(
    r"^\s*(if|unless|elif|\.?where|\.?filter|.*\.exclude)\b.*(opted_?out|unsubscribed|opt_?out|"
    r"marketing_?consent|exclusi[oó]n|do_?not_?contact)"
)
R_ACCESS = _rx(
    r"(/arco/acceso|/me/export|/users?/me/data|export_?(user|subject|my)_?data|descargar_?mis_?datos|"
    r"data_?export|\bdsar\b|derecho_?de_?acceso)"
)
R_VERIFY_ID = _rx(
    r"(verify_?identity|verificar_?identidad|identity_?verification|validar_?identidad|\bine\b|"
    r"identificaci[oó]n_?oficial|\bkyc\b|re_?authenticate|reauth)"
)
R_BULK_EXPORT = _rx(r"(/export/all|export_?all_?users|dump_?users|select\s+\*\s+from\s+(users|usuarios|titulares|clientes)\b)")
R_RECTIFY = _rx(
    r"(?<!no_)((def|function|async)\s+rectifica\w*|/arco/rectifica|\brectify\w*\(|update_?profile|"
    r"edit_?profile|editar_?perfil|"
    r"(patch|put)\s*\(?\s*[\"']/(api/)?(users?|me|perfil|profile)\b|"
    r"\.(patch|put)\(\s*[\"']/(api/)?(users?|me|perfil|profile)\b)"
)
R_CANCEL_DECLARED = _rx(r"(cancelaci[oó]n|derecho_?de_?cancelaci|/arco/cancel|delete_?account|eliminar_?cuenta)")
R_BLOCK = _rx(r"(bloqueo|bloquead[oa]|blocked_?at|is_?blocked|status\s*[=:]\s*[\"']blocked|periodo_?de_?bloqueo)")
R_DELETE = _rx(
    r"(deleted_?at|soft_?delete|hard_?delete|\bpurge|supresi[oó]n|suprimir|anonymi[sz]e|"
    r"\.destroy\(|delete\s+from\b)"
)
R_LEGAL_HOLD = _rx(r"(legal_?hold|retenci[oó]n_?legal|obligaci[oó]n_?legal_?de_?conservar|art(?:[ií]culo)?_?25\b)")
R_OPPOSE = _rx(r"(oposici[oó]n|opposition|object_?to_?processing|derecho_?de_?oposici|/arco/oposici)")
R_ARCO = _rx(
    r"(\barco\b|_arco\b|\barco_|/arco|derechos_?arco|solicitud(es)?_?arco|privacy_?request|"
    r"data_?subject_?request|\bdsar\b|(privacidad|privacy|datospersonales|derechos)@)"
)
R_ARCO_TYPES = (_rx(r"acceso"), _rx(r"rectificaci"), _rx(r"cancelaci"))
R_ADM = _rx(
    r"(credit_?score|risk_?score|\bscoring\b|auto_?(approve|reject|decline)|decisi[oó]n_?automatizada|"
    r"automated_?decision|model\.predict|predict_proba|rechazo_?autom[aá]tico)"
)
R_HUMAN = _rx(r"(human_?review|revisi[oó]n_?humana|manual_?review|appeal|impugna|request_?review)")
R_TTL = _rx(
    r"(\bttl\b|expire_?after|expires_?at|expireAfterSeconds|(?<!backup_)retention_?(days|period)|\bpurge|depurar|"
    r"depuraci[oó]n|lifecycle_?rule|delete_?older_?than|noncurrent_version_expiration)"
)
R_AUDIT = _rx(
    r"(audit_?log|auditlog|audit_?trail|bit[aá]cora|access_?log|cloudtrail|activity_?log|"
    r"paper_?trail|auditable)"
)
R_CLEAR_HTTP = _rx(r"(?<![s\w])http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|example\.|schemas\.|www\.w3\.org)")
R_TLS = _rx(
    r"(https://|\btls\b|sslmode\s*=\s*require|server_side_encryption|storage_encrypted\s*[=:]\s*true|"
    r"kms_key|encrypt(ed|ion)?\s*[=:]\s*true)"
)
R_SECRET_LITERAL = _rx(
    r"\b(password|passwd|api_?key|secret(_key)?|token|access_?key)\b\s*[=:]\s*"
    r"['\"](?![$<{])[^'\"\s]{4,}['\"]"
)
R_PUBLIC_ADMIN_ENV = _rx(r"\b(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_)\w*(SERVICE_ROLE|ADMIN|SECRET)\w*")
R_SECRET_EXTERNAL = _rx(r"(process\.env\.|os\.environ|os\.getenv|getenv\(|secretsmanager|secret_manager|vault\.)")
R_REDACT = _rx(r"(redact|mask_?pii|scrub|filter_parameters|sanitize_?log|pii_?filter)")
R_LOG_PII = _rx(
    r"(console\.log|print|logger\.debug|log\.debug|logging\.debug)\s*\(.*\b(password|contrase[nñ]a|curp|"
    r"rfc|tarjeta|card_?number|e?mail|correo)\b"
)
R_STORE = _rx(
    r"(create\s+table|models\.Model|__tablename__|\bColumn\(|^\s*model\s+\w+\s*\{|@Entity|"
    r"mongoose\.Schema|Schema\(\{)"
)
R_CONSENT_RECORD = _rx(
    r"(consent_?(given|granted)_?at|consent_?record|consent_?log|consentimiento_?(otorgado|registrado))"
)
R_BACKUP = _rx(r"(backup|snapshot|pg_dump|mysqldump|backup_retention_period)")
R_REGION = _rx(
    r"(region\s*[=:]\s*[\"']?(us|eu|ap|sa|ca|me|af)-[a-z]+-\d|location\s*[=:]\s*[\"']?(us|europe|asia)[-\w]*)"
)
R_INCIDENT = _rx(
    r"(sentry|datadog|pagerduty|opsgenie|alertmanager|aws_cloudwatch_metric_alarm|newrelic|"
    r"incident_?response|security_?alert)"
)

# Finalidad / reuso
R_PURPOSE_GATE = _rx(
    r"(has_?consent\([^)]*[\"'](marketing|publicidad|analytics|perfilamiento|profiling|research|investigaci)|"
    r"consent_?for\(|allowed_?purposes|check_?purpose|purpose_?limitation|"
    r"finalidad(es)?_?(permitidas|secundarias|aceptadas)|purposes?\s*\.\s*includes\(|\bpurpose\s+in\s+)"
)
R_SECONDARY_USE = _rx(
    r"(custom_?audience|lookalike|customer_?match|upload_?audience|retarget|perfilamiento|"
    r"train(_?model)?\([^)]*(clientes|customers|users|usuarios)|sell_?data|venta_?de_?datos|"
    r"enrich(ment)?_?(api|data))"
)
# Disociación
R_DISSOC_DECL = _rx(r"(anonimi[sz]|anonymi[sz]|disocia|de_?identif|deidentif)")
R_IRREVERSIBLE = _rx(
    r"(presidio_?anonymizer|AnonymizerEngine|k_?anonymity|k-anonim|l_?diversity|generaliz|diffprivlib|"
    r"opendp|differential_?privacy|laplace_?noise|\.drop\(\s*columns\s*=|"
    r"del\s+\w+\[[\"'](email|curp|rfc|nombre|telefono|phone|name)[\"']\]|"
    r"\.pop\(\s*[\"'](email|curp|rfc|nombre|telefono|phone|name)[\"'])"
)
R_PSEUDO = _rx(
    r"(hashlib\.|sha256\(|\bhmac\b|tokeniz|pseudonym|seud[oó]nim|fernet|encrypt\(|mapping_?table|"
    r"lookup_?table|tabla_?de_?correspondencia)"
)
# Exportación masiva
R_EXPORT_BULK = _rx(
    r"(/admin/export|/export/(all|clientes|usuarios|users|customers|titulares)\b|"
    r"export_?all_?(users|clientes|customers)?\b|bulk_?export|exportar_?(todos|clientes|usuarios|titulares)|"
    r"dump_?(users|clientes)|\bcopy\s+(users|usuarios|clientes|customers|titulares)\s+to\b)"
)
R_CSV = _rx(r"(text/csv|\.to_csv\(|csv\.writer|send_file\(|StreamingResponse|Content-Disposition|\.attachment\()")
R_APPROVAL = _rx(r"(approval_?required|requires?_?approval|aprobaci[oó]n|four_?eyes|dual_?control|maker_?checker)")
R_ROLE_GATE = _rx(
    r"(has_?role|require_?role|roles_?required|roles_allowed|permission_required|has_?perm|IsAdminUser|"
    r"hasRole|hasAuthority|@PreAuthorize|is_?superuser|staff_member_required|can\?\(:export|policy\.export)"
)
# Acceso de staff
R_SHARED_CRED = _rx(
    r"(shared_?(admin|account|user|login|credentials?|password)\b|cuenta_?compartida|usuario_?compartido|"
    r"credenciales_?compartidas|generic_?admin|team_?(password|login)\b|PMA_USER\s*[:=]\s*[\"']?root\b)"
)
R_STAFF_TOOL = _rx(
    r"(adminer|phpmyadmin|pgadmin|metabase|retool|redash|superset|admin\.site\.register|activeadmin|"
    r"django\.contrib\.admin|backoffice|back_office)"
)
R_NAMED_ACCESS = _rx(
    r"(\bsso\b|\bsaml\b|\boidc\b|openid|okta|auth0|azure_?ad|keycloak|google_?workspace|identity_?center|"
    r"aws_identitystore|per_?user_?(db_)?credentials|named_?accounts?|cuentas_?nominales|"
    r"iam_?database_?authentication)"
)
# Terceros / transmisiones
R_THIRD_SEND = _rx(
    r"(analytics\.(track|identify)|mixpanel|amplitude|segment\.(track|identify)|hubspot|salesforce|mailchimp|"
    r"sendgrid|braze|klaviyo|fbq\(|facebook_?pixel|conversions_?api|gtag\(|google-analytics|customer_?match|"
    r"(partner|socio|third_?party)_?api|webhook_?url)"
)
_SHARE_FLAG = (
    r"(allow_?(data_?)?sharing|share_?consent|sharing_?opt_?out|consent_?(to_?)?share|acepta_?transferencia|"
    r"transferencias?_?aceptadas?|no_?compartir|rechaz\w*_?transferencia|opt_?out_?of_?sale|do_?not_?sell|"
    r"do_?not_?share)"
)
R_SHARE_FLAG = _rx(_SHARE_FLAG)
R_SHARE_GATE = _rx(r"^\s*(if|unless|elif|return\s+if|\.?where|\.?filter)\b.*(" + _SHARE_FLAG + r"|consent)")
R_RECIPIENTS = _rx(
    r"((sub_?processors|subencargados|destinatarios|recipients|third_?parties|terceros)\s*[=:]\s*[\[{(]|"
    r"^[\w./-]*(subprocessors|destinatarios|terceros)\.(ya?ml|json|md)$)"
)
R_CANCEL_HANDLER = _rx(
    r"((def|function|async\s+function|async\s+def)\s+\w*(delete_?account|eliminar_?cuenta|cancelaci[oó]n|"
    r"cancelar_?cuenta|cancel_?account|borrar_?(cliente|usuario)|erase_?user|rectifica\w*|rectify\w*)|"
    r"/arco/(cancel|rectific)|on_?user_?deleted)"
)
R_PROPAGATE = _rx(
    r"(propagat|propagar|notify_?(recipients|partners|terceros|processors|destinatarios)|"
    r"notificar_?(terceros|destinatarios)|sync_?(deletion|delete|cancel)|"
    r"delete_?from_?(crm|hubspot|salesforce|mailchimp|segment|partner)|contacts\.(basic_api\.)?(delete|archive)|"
    r"\.(delete|archive)_?contact|suppression|gdpr_?delete|"
    r"(emit|publish|enqueue)\(\s*[\"'][\w.]*(deleted|cancel|rectif|eliminado|cancelado))"
)
# Encargados
R_VENDOR = _rx(r"(vendor|proveedor|encargado|contractor|subcontrat|agencia|agency|consultor|sts:ExternalId)")
R_ADMIN_GRANT = _rx(
    r"(AdministratorAccess|roles/owner\b|roles/editor\b|grant\s+all\b|\bsuperuser\b|db_owner|"
    r"\"Action\"\s*:\s*\"\*\"|actions\s*=\s*\[\s*\"\*\"\s*\])"
)
R_SCOPED = _rx(
    r"(ReadOnlyAccess|roles/viewer\b|grant\s+select\s+on\s+(?!all\b)\w|\"Condition\"\s*:|condition\s*\{|"
    r"least_?privilege|scope_?limited)"
)
R_TIME_BOUND = _rx(
    r"(max_session_duration|expiration|expires?_?at|valid_until|vigencia|time_?bound|offboard|revoke_?vendor|"
    r"baja_?(de_?)?proveedor|destroy_on_end|delete_?on_?termination|end_?of_?contract|fin_?de_?contrato)"
)
# Plataformas tercerizadas
R_SAAS = _rx(
    r"(firebase|firestore|supabase|auth0|salesforce|zendesk|hubspot|airtable|intercom|freshdesk|"
    r"^[\w./-]*(firestore|storage|database)\.rules(\.json)?$)"
)
R_TENANT_OPEN = _rx(
    r"(allow\s+(read|write|list|get|create|update|delete)(\s*,\s*(read|write|list|get|create|update|delete))*"
    r"\s*:\s*if\s+true\s*;|\"\.(read|write)\"\s*:\s*true|disable\s+row\s+level\s+security)"
)
R_PII_COLLECTION = _rx(
    r"(match\s+/(users|usuarios|clientes|customers|pacientes|titulares|profiles|perfiles)\b|\{document=\*\*\}|"
    r"\"(users|usuarios|clientes|customers)\"\s*:\s*\{|"
    r"table\s+(public\.)?(users|usuarios|clientes|customers|pacientes|titulares|profiles|perfiles)\b)"
)
R_TENANT_ACL = _rx(
    r"(enable\s+row\s+level\s+security|create\s+policy\b|request\.auth\s*!=\s*null|request\.auth\.uid|"
    r"auth\.uid\(\)|\"\.(read|write)\"\s*:\s*\"auth)"
)
R_OFFBOARD = _rx(
    r"(offboard|export_?and_?delete|delete_?tenant|tenant_?deletion|purge_?tenant|"
    r"baja_?(de_?)?(plataforma|proveedor)|exit_?plan|delete_?project)"
)
# Entornos no productivos
R_DUMP_PATH = _rx(r"(prod|production|produccion|backup|dump|respaldo)[\w.-]*\.(sql|dump|csv|bak)$")
R_PII_ROWS = _rx(
    r"(insert\s+into\s+[`\"]?(public\.)?(users|usuarios|clientes|customers|titulares|pacientes)\b|"
    r"copy\s+(public\.)?(users|usuarios|clientes|customers|titulares|pacientes)\b.*from\s+stdin)"
)
R_REAL_EMAIL = _rx(r"[\w.+-]+@(?!(example|ejemplo|test|localhost|invalid|faker|mailinator)\b)[a-z0-9-]+\.[a-z.]{2,}")
R_PROD_TO_STAGE = _rx(
    r"(pg_dump|mysqldump|mongodump|pg_restore)[^\n]*\b(prod|production|produccion)\w*[^\n]*"
    r"\b(stag\w*|qa|preprod|dev)\b"
)
R_SYNTH = _rx(
    r"(\bfaker\b|factory_?boy|FactoryBot|@faker-js|mimesis|synthetic_?data|datos_?sint[eé]ticos|"
    r"pg_?anonymi[sz]er|anonymi[sz]e_?dump|masked_?data|data_?masking)"
)


# ---------------------------------------------------------------- detectors


def d_inventory(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if _any(low, "ropa_missing_only", "no_index_only", "missing_pk_only"):
        return _v("requires_review", "falta ROPA/índice/PK solos no es gap")
    declared = _any(low, "declares_pii=true")
    has_store = _any(low, "create table", "model ", "bucket=", "migration") or bool(R_STORE.search(blob))
    has_field = _any(low, "user_email", "pii_field", "titular_") or bool(R_PII.search(blob))
    if declared and not has_store and not has_field:
        return _v("fail", "PII declarada sin inventario/mapa equivalente")
    if has_store and has_field:
        return _v("pass", "almacenes y campos PII inventariables")
    return _v("requires_review", "almacenes opacos o desconocidos")


def d_collect(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "exception_art9=true" in low:
        return _v("requires_review", "excepción art. 9 declarada → revisión humana")
    if _any(low, "silent_capture=true", "sdk_contacts=true", "deceptive_capture=true") and not _any(
        low, "consent_event", "aviso"
    ):
        return _v("fail", "captura silenciosa/engañosa sin base ni excepción declarada")
    if (_any(low, "capture_path=") or R_CAPTURE.search(blob)) and (
        _any(low, "consent_event") or R_NOTICE_FULL.search(blob) or R_NOTICE_SIMPLE.search(blob)
    ):
        return _v("pass", "rutas de captura visibles con aviso/consentimiento")
    return _v("requires_review", "rutas de captura inconclusas")


def d_consent(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if _any(low, "no_consent_basis", "exception_art10"):
        return _v("not_applicable", "consentimiento no es la base declarada")
    if "silence_as_express=true" in low:
        return _v("fail", "silencio usado donde se exige consentimiento expreso")
    if "consent_required=true" in low and not _any(low, "consent_event", "consent_record"):
        return _v("fail", "tratamiento por consentimiento sin captura operable")
    if "consent_required=true" in low or R_CONSENT_RECORD.search(blob):
        return _v("pass", "captura de consentimiento operable")
    return _v("requires_review", "flujo de consentimiento inconcluso")


def d_consent_fin(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "no_financial_data" in low:
        return _v("not_applicable", "sin datos financieros declarados")
    if not (_any(low, *_FIN_HINT) or R_FIN.search(blob)):
        return _v("requires_review", "sin señal financiera en archivos muestreados (≠ no aplica)")
    if _any(low, "exception_art9", "exception_art36"):
        return _v("requires_review", "excepción 9/36 declarada → revisión humana")
    if _any(low, "tacit_consent=true", "silence_consent=true"):
        return _v("fail", "financieros tratados solo con consentimiento tácito")
    if "express_consent=true" in low or R_EXPRESS.search(blob):
        return _v("pass", "acto expreso para financieros/patrimoniales")
    if R_TACIT.search(blob):
        return _v("requires_review", "financieros con señal de consentimiento tácito → revisión")
    return _v("requires_review", "base de financieros inconclusa")


def d_sensitive(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "no_sensitive_data" in low:
        return _v("not_applicable", "sin datos sensibles declarados")
    if not (_any(low, *_SENSITIVE_HINT) or R_SENSITIVE.search(blob)):
        return _v("requires_review", "sin señal de sensibles en archivos muestreados (≠ no aplica)")
    if _any(low, *_PUBLIC) or R_PUBLIC.search(blob) or _any(low, "capture_no_auth=true", "purpose_vague=true"):
        return _v("fail", "sensibles sin captura autenticada o sin finalidad concreta")
    if (_any(low, "auth_capture=true") or R_AUTH.search(blob)) and (
        _any(low, "restricted_acl=true") or R_TLS.search(blob)
    ):
        return _v("pass", "captura autenticada y acceso reforzado")
    return _v("requires_review", "mecanismo para sensibles inconcluso")


def d_revoke(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "no_consent" in low:
        return _v("not_applicable", "sin consentimiento revocable")
    if "revoke_by_support_only" in low:
        return _v("requires_review", "revocación solo por soporte → revisión")
    if "continues_after_revoke=true" in low:
        return _v("fail", "el tratamiento continúa tras la revocación")
    has_revoke = _any(low, "revoke", "withdraw") or bool(R_REVOKE.search(blob))
    if "consent=true" in low and not has_revoke:
        return _v("fail", "consentimiento sin medio técnico de revocación")
    if has_revoke and (_any(low, "stop_downstream=true", "consent=false") or R_STOP.search(blob)):
        return _v("pass", "revocación corta tratamiento futuro")
    return _v("requires_review", "efecto de la revocación inconcluso")


def d_purpose(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "compatible_purpose_justified=true" in low:
        return _v("requires_review", "compatibilidad justificada → revisión humana")
    if "reuse_new_purpose=true" in low and not _any(low, "new_consent", "reuse_justified"):
        return _v("fail", "PII reutilizada para finalidad nueva sin nueva captura")
    if _any(low, "purpose_match=true", "new_consent=true"):
        return _v("pass", "uso vinculado a finalidad o con nueva captura")
    # Real code never yields fail here: compatibility of a new purpose is human judgement.
    gate = R_PURPOSE_GATE.search(blob)
    if R_SECONDARY_USE.search(blob):
        if gate:
            return _v("pass", "uso secundario condicionado a finalidad/consentimiento")
        return _v("requires_review", "uso secundario sin vínculo de finalidad localizado → revisión humana")
    if gate:
        return _v("pass", "tratamiento condicionado a finalidad declarada")
    return _v("requires_review", "vinculación de finalidad inconclusa")


def d_minimize(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "product_preference_extra_field=true" in low and not _any(low, "debug_log_pii", "irrelevant_field"):
        return _v("requires_review", "preferencia de producto sin exceso evidente")
    if _any(low, "debug_log_pii=true", "irrelevant_field=true") or R_LOG_PII.search(blob):
        return _v("fail", "PII sobrante evidente en logs o campos irrelevantes")
    if _any(low, "fields_limited=true", "pii_redacted_logs=true") or R_REDACT.search(blob):
        return _v("pass", "campos y logs acotados")
    return _v("requires_review", "minimización inconclusa")


def d_accuracy(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "historical_only=true" in low:
        return _v("not_applicable", "registro histórico no usado para decidir")
    if _any(low, "update_profile", "correct_record", "patch_user") or R_RECTIFY.search(blob):
        return _v("pass", "vía técnica de corrección presente")
    if "editable_by_business=true" in low and "no_correction_path=true" in low:
        return _v("fail", "datos editables por negocio sin vía de corrección")
    return _v("requires_review", "corrección solo por soporte/desconocida")


def d_notice(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "no_electronic_capture" in low:
        return _v("not_applicable", "sin captura electrónica de PII")
    simple = _any(low, "aviso_simplificado", "simplified_notice") or R_NOTICE_SIMPLE.search(blob)
    full = _any(low, "aviso_integral", "integral_link") or R_NOTICE_FULL.search(blob)
    if simple and full:
        return _v("pass", "aviso simplificado con enlace al integral (redacción imperfecta ≠ gap)")
    if _any(low, "signup", "collect_email") and not (
        _any(low, "aviso", "privacy_notice", "/privacidad") or full
    ):
        return _v("fail", "captura electrónica sin aviso simplificado ni enlace")
    if full:
        return _v("requires_review", "enlace a aviso presente; simplificado no localizado")
    return _v("requires_review", "aviso solo en tienda de apps o inconcluso")


def d_limit(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "no_marketing" in low:
        return _v("not_applicable", "sin marketing ni limitación ofrecida")
    if "limit_in_crm_only" in low:
        return _v("requires_review", "limitación solo en CRM externo")
    if _any(low, "limit_flag=true", "opt_out=true") and _any(low, "block_send=true", "stop_use=true"):
        return _v("pass", "flag de limitación corta uso/divulgación")
    if _any(low, "marketing=true", "limitation_offered=true"):
        return _v("fail", "se ofrece limitación o hay marketing sin flag/opt-out operable")
    if R_MARKETING.search(blob):
        if R_OPTOUT_ENFORCED.search(blob):
            return _v("pass", "opt-out consultado antes del envío")
        if R_OPTOUT.search(blob):
            return _v("requires_review", "opt-out presente; corte del envío no localizado")
        return _v("requires_review", "marketing sin opt-out en archivos muestreados → revisión")
    return _v("requires_review", "sin señal de marketing en archivos muestreados (≠ no aplica)")


def d_access(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "no_subject_pi" in low:
        return _v("not_applicable", "sin datos de titular accesibles")
    if "access_via_email_only" in low:
        return _v("requires_review", "acceso solo por correo → revisión")
    verified = "verify_identity" in low or R_VERIFY_ID.search(blob) or R_AUTH.search(blob)
    if ("bulk_export=true" in low or R_BULK_EXPORT.search(blob)) and not verified:
        return _v("fail", "export masivo sin autenticación de titular")
    has_channel = _any(low, "export_subject", "access_api") or R_ACCESS.search(blob)
    if "access_promised=true" in low and not has_channel:
        return _v("fail", "acceso prometido sin vía técnica")
    if has_channel and verified:
        return _v("pass", "vía de acceso con verificación de identidad")
    return _v("requires_review", "vía de acceso inconclusa")


def d_rectify(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if _any(low, "update_profile", "rectify_record", "patch_user") or R_RECTIFY.search(blob):
        return _v("pass", "vía de rectificación presente")
    if "editable_by_business=true" in low and "no_rectify=true" in low:
        return _v("fail", "PII editable por negocio sin rectificación del titular")
    return _v("requires_review", "rectificación solo por soporte")


def d_cancel(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if _any(low, "legal_hold_art25", "contractual_hold_art25") or R_LEGAL_HOLD.search(blob):
        return _v("requires_review", "retención art. 25 declarada → no gap automático")
    block = "block_state=true" in low or R_BLOCK.search(blob)
    delete = _any(low, "delete_record", "purge") or R_DELETE.search(blob)
    declared = "cancellation_declared=true" in low or R_CANCEL_DECLARED.search(blob)
    if declared and not block and not delete:
        return _v("fail", "cancelación declarada sin bloqueo ni borrado")
    if block and delete:
        return _v("pass", "flujo de bloqueo y baja")
    if delete:
        return _v("requires_review", "baja sin periodo de bloqueo localizado")
    return _v("requires_review", "flujo de cancelación inconcluso")


def d_oppose(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "legitimate_cause_review=true" in low:
        return _v("requires_review", "fondo de la causa legítima → revisión humana")
    if "arco_channel=true" in low and "no_oppose_flag=true" in low:
        return _v("fail", "canal ARCO sin capacidad de marcar oposición")
    if _any(low, "oppose_flag=true", "stop_processing=true"):
        return _v("pass", "oposición modelada y detiene tratamiento")
    has_oppose = R_OPPOSE.search(blob)
    if has_oppose and R_STOP.search(blob):
        return _v("pass", "oposición modelada y detiene tratamiento")
    if R_ARCO.search(blob) and all(r.search(blob) for r in R_ARCO_TYPES) and not has_oppose:
        return _v("fail", "canal ARCO enumera derechos sin oposición")
    if has_oppose:
        return _v("requires_review", "oposición presente; efecto de cese no localizado")
    return _v("requires_review", "oposición inconclusa")


def d_adm(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "no_adm" in low:
        return _v("not_applicable", "sin decisiones automatizadas declaradas")
    has_adm = "adm=true" in low or R_ADM.search(blob)
    if not has_adm:
        return _v("requires_review", "sin señal de ADM en archivos muestreados (≠ no aplica)")
    if "legal_effects_unknown=true" in low:
        return _v("requires_review", "sin prueba de efectos jurídicos → no gap")
    if "legal_effects=true" in low and "no_oppose_channel=true" in low:
        return _v("fail", "ADM con efectos evidentes sin canal de oposición")
    if "no_oppose_channel=true" not in low and "oppose_channel=true" in low and "stop_flow=true" in low:
        return _v("pass", "ADM con oposición y cese")
    if R_HUMAN.search(blob):
        return _v("pass", "ADM con revisión humana / impugnación")
    return _v("requires_review", "ADM sin vía de oposición localizada; efectos jurídicos no probados")


def d_arco(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "no_arco_channel=true" in low:
        return _v("fail", "sin canal técnico ni equivalente ARCO")
    has_channel = _any(low, "arco_form=true", "privacy_request=true") or R_ARCO.search(blob)
    verified = "verify_identity" in low or R_VERIFY_ID.search(blob)
    if has_channel and verified:
        # SLA de 20 días sin automatizar NO es gap.
        return _v("pass", "canal operable con identidad y trazas")
    if has_channel:
        return _v("requires_review", "canal ARCO sin verificación de identidad localizada")
    return _v("requires_review", "autenticidad del canal inconclusa")


def d_retention(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "cold_backup=true" in low and "deletion_plan=true" in low:
        return _v("requires_review", "backup frío con plan de borrado → no gap automático")
    m = _TTL_MONTHS.search(low)
    if m and "contractual_breach=true" in low and int(m.group(1)) > 72:
        return _v("fail", "retención tras incumplimiento contractual >72 meses")
    if "retention_indefinite=true" in low and not _any(low, "purge_expired", "ttl_"):
        return _v("fail", "retención indefinida sin job ni política técnica")
    if _any(low, "purge_expired", "block_state=true") or (m and int(m.group(1)) <= 72) or R_TTL.search(blob):
        return _v("pass", "purga/bloqueo o TTL ≤72m")
    return _v("requires_review", "retención solo en runbook externo")


def d_dissoc(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "dissociation_declared=true" not in low and not R_DISSOC_DECL.search(blob):
        return _v("requires_review", "disociación no declarada en archivos muestreados")
    if "pseudonymized_only=true" in low:
        return _v("requires_review", "seudonimización ≠ disociación → revisión")
    if _any(low, "direct_identifiers=true", "reid_key=true"):
        return _v("fail", "disociación declarada con identificadores directos/clave")
    if "irreversible_dissociation=true" in low:
        return _v("pass", "disociación irreversible")
    # Real code never yields fail here: irreversibility of a dataset is not provable from code.
    if R_PSEUDO.search(blob):
        return _v("requires_review", "hash/tokenización = seudonimización ≠ disociación → revisión")
    if R_IRREVERSIBLE.search(blob):
        return _v("pass", "técnica de disociación irreversible visible")
    return _v("requires_review", "proceso de disociación inconcluso")


def d_iam(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if _any(low, "missing_mfa_only", "no_siem_only"):
        return _v("requires_review", "falta de MFA/SIEM sola no es gap")
    if "public_pii_endpoint=true" in low or (
        (_any(low, *_PUBLIC) or R_PUBLIC.search(blob)) and (_any(low, *_PII_HINT) or R_PII.search(blob))
    ):
        return _v("fail", "endpoint/bucket con PII público sin auth")
    if R_AUTH.search(blob):
        return _v("pass", "authn/authz presentes")
    return _v("requires_review", "patrón IAM inconcluso")


def d_risk(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if not (_any(low, *_SENSITIVE_HINT) or R_SENSITIVE.search(blob)):
        return _v("requires_review", "sin señal de sensibles en archivos muestreados (≠ no aplica)")
    if "sensitive_acl_laxer=true" in low or _any(low, *_PUBLIC) or R_PUBLIC.search(blob):
        return _v("fail", "sensibles con ACL más laxas o públicos")
    if "sensitive_acl_stricter=true" in low:
        return _v("pass", "controles de sensibles ≥ resto")
    return _v("requires_review", "controles de riesgo inconclusos")


def d_logs(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    has_audit = _any(low, "audit_log", "access_log") or R_AUDIT.search(blob)
    if "no_siem" in low and has_audit:
        return _v("pass", "trazas presentes; SIEM no exigido")
    if "logs_external_siem_only" in low:
        return _v("requires_review", "logs solo en SIEM externo")
    if "privileged_ops_on_pii=true" in low and not has_audit:
        return _v("fail", "operaciones privilegiadas sobre PII sin log")
    if has_audit:
        return _v("pass", "trazas técnicas presentes")
    return _v("requires_review", "trazas inconclusas")


def d_exfil(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "admin_export_no_mfa_only" in low:
        return _v("requires_review", "export admin sin MFA no es gap por sí solo")
    if "bulk_dump_role=true" in low and not _any(low, "audit_export", "approval_required"):
        return _v("fail", "rol amplio vuelca PII sin control ni traza")
    if _any(low, "audit_export=true", "approval_required=true"):
        return _v("pass", "exports controlados/auditados")
    if not (R_EXPORT_BULK.search(blob) or (R_BULK_EXPORT.search(blob) and R_CSV.search(blob))):
        return _v("requires_review", "sin export masivo localizado en archivos muestreados")
    if R_AUDIT.search(blob) or R_APPROVAL.search(blob):
        return _v("pass", "export masivo con aprobación o traza")
    if R_ROLE_GATE.search(blob):
        return _v("requires_review", "export restringido por rol sin traza localizada → revisión")
    return _v("fail", "export masivo de PII sin control de rol ni traza")


def d_crypto(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "equivalent_protection=true" in low:
        return _v("pass", "protección equivalente declarada (algoritmo no exigido)")
    if R_CLEAR_HTTP.search(blob) and (_any(low, *_PII_HINT) or R_PII.search(blob)):
        return _v("fail", "tráfico PII en HTTP claro")
    if "bucket_unencrypted=true" in low and "rest_encrypted=true" in low:
        return _v("fail", "bucket sin cifrado donde el resto sí cifra")
    if _any(low, "tls=true", "encrypt=true") or R_TLS.search(blob):
        return _v("pass", "cifrado en tránsito/reposo")
    return _v("requires_review", "postura criptográfica inconclusa")


def d_backup(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "no_backups" in low:
        return _v("not_applicable", "sin backups declarados")
    if not R_BACKUP.search(blob):
        return _v("requires_review", "sin señal de backup en archivos muestreados (≠ no aplica)")
    if _any(low, *_PUBLIC) or R_PUBLIC.search(blob):
        return _v("fail", "backup de PII público")
    if _any(low, "private_backup=true", "backup_iam=restricted") or R_PRIVATE.search(blob):
        return _v("pass", "backups privados")
    return _v("requires_review", "backup gestionado fuera del repo")


def d_conf(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "training_missing_only" in low:
        return _v("requires_review", "capacitación ausente es recordatorio")
    if _any(low, "shared_credentials=true", "shared_admin=true"):
        return _v("fail", "credenciales compartidas de lectura masiva")
    if _any(low, "named_accounts=true", "sso_user=true"):
        return _v("pass", "cuentas nominales")
    tool = R_STAFF_TOOL.search(blob)
    if R_SHARED_CRED.search(blob) and (tool or R_PII.search(blob)):
        return _v("fail", "credenciales compartidas de staff con acceso a PII")
    if tool and R_NAMED_ACCESS.search(blob):
        return _v("pass", "herramienta de staff con cuentas nominales/SSO")
    if tool:
        return _v("requires_review", "herramienta de staff sin identidad nominal localizada")
    return _v("requires_review", "acceso de staff inconcluso")


def d_xfer(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "no_third_party" in low:
        return _v("not_applicable", "sin terceros destinatarios")
    if "sends_despite_rejection=true" in low:
        return _v("fail", "envío a tercero pese a rechazo explícito")
    if "recipient_unknown=true" in low:
        return _v("requires_review", "destinatario no identificado")
    if "recipients_inventory=true" in low and "stop_send=true" in low:
        return _v("pass", "terceros inventariados; rechazo corta envío")
    senders = [text for text in files.values() if R_THIRD_SEND.search(text)]
    if not senders:
        return _v("requires_review", "sin envío a terceros localizado en archivos muestreados")
    if any(R_SHARE_FLAG.search(t) and not R_SHARE_GATE.search(t) for t in senders):
        return _v("fail", "envío a tercero sin consultar el rechazo de transferencia del titular")
    if R_SHARE_GATE.search(blob):
        if R_RECIPIENTS.search(blob):
            return _v("pass", "terceros inventariados; rechazo corta envío")
        return _v("requires_review", "rechazo corta envío; inventario de terceros no localizado")
    return _v("requires_review", "envío a tercero sin condición de rechazo localizada")


def d_xborder(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if not (_any(low, "region=", "us-east", "eu-west", "outside_mexico") or R_REGION.search(blob)):
        return _v("not_applicable", "sin señal de destino internacional")
    if "foreign_alone_gap" in low:
        return _v("requires_review", "destino extranjero solo nunca es gap")
    if _any(low, "mapped=true", "inventory=true"):
        return _v("pass", "destino internacional visible para revisión")
    return _v("requires_review", "destino no mapeado → revisión (no gap)")


def d_encargado(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "no_processors" in low:
        return _v("not_applicable", "sin encargados declarados")
    vendor_files = [f"{p}\n{t}" for p, t in files.items() if R_VENDOR.search(f"{p}\n{t}")]
    if not vendor_files and not _any(low, "processor", "encargado", "vendor"):
        return _v("requires_review", "sin señal de encargados en archivos muestreados")
    if "contract_missing_only" in low:
        return _v("requires_review", "contrato ausente es recordatorio")
    if "admin_vendor_key=true" in low and "unscoped=true" in low:
        return _v("fail", "proveedor con admin permanente innecesario")
    if "scope_limited=true" in low and "destroy_on_end=true" in low:
        return _v("pass", "acceso limitado y destrucción al terminar")
    if any(
        R_ADMIN_GRANT.search(t) and not R_TIME_BOUND.search(t) and not R_SCOPED.search(t)
        for t in vendor_files
    ):
        return _v("fail", "proveedor con privilegios de administrador permanentes")
    vendor_blob = "\n".join(vendor_files)
    if R_SCOPED.search(vendor_blob) and R_TIME_BOUND.search(vendor_blob) and not R_ADMIN_GRANT.search(vendor_blob):
        return _v("pass", "acceso de proveedor acotado y con fin/offboarding")
    return _v("requires_review", "inventario de encargados incompleto")


def d_downstream(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "no_transmission" in low:
        return _v("not_applicable", "sin transmisiones activas")
    if "manual_notice_only" in low:
        return _v("requires_review", "notificación solo manual")
    if "transmission_active=true" in low and "local_cancel=true" in low and "propagate" not in low:
        return _v("fail", "cancelación local sin sync a destinatarios")
    if _any(low, "propagate=true", "notify_recipients=true"):
        return _v("pass", "propagación a destinatarios")
    handler = R_CANCEL_HANDLER.search(blob)
    if handler and R_PROPAGATE.search(blob):
        return _v("pass", "cancelación/rectificación propaga a destinatarios")
    if not R_THIRD_SEND.search(blob):
        return _v("requires_review", "sin transmisión a terceros localizada en archivos muestreados")
    if any(R_CANCEL_HANDLER.search(t) and R_THIRD_SEND.search(t) for t in files.values()):
        return _v("fail", "cancelación local en flujo con transmisión activa sin sync")
    return _v("requires_review", "propagación inconclusa")


def d_outsource(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "no_saas" in low:
        return _v("not_applicable", "sin SaaS/plataforma tercerizada declarada")
    if not (_any(low, "saas", "cloud_tenant") or R_SAAS.search(blob)):
        return _v("requires_review", "sin señal de SaaS en archivos muestreados")
    if "console_only" in low:
        return _v("requires_review", "configuración solo en consola")
    if "no_tenant_access_control=true" in low:
        return _v("fail", "SaaS con PII sin control de acceso del tenant")
    if "tenant_acl=true" in low and "offboard_export_delete=true" in low:
        return _v("pass", "acceso limitado y recuperación/borrado al offboard")
    if any(
        R_TENANT_OPEN.search(t) and (R_PII_COLLECTION.search(t) or R_PII.search(t)) for t in files.values()
    ):
        return _v("fail", "SaaS con PII y reglas de acceso abiertas (sin control del tenant)")
    if R_TENANT_ACL.search(blob):
        if R_OFFBOARD.search(blob):
            return _v("pass", "acceso del tenant limitado y offboarding visible")
        return _v("requires_review", "acceso del tenant limitado; offboarding no localizado")
    return _v("requires_review", "plataforma tercerizada inconclusa")


def d_ops(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "stage_private_prod_copy_unknown" in low:
        return _v("requires_review", "copia de prod en stage no determinada")
    if _any(low, "prod_dump_in_repo=true", "stage_public=true"):
        return _v("fail", "PII de producción en repo o stage público")
    if _any(low, "synthetic_data=true", "masked_data=true"):
        return _v("pass", "stage/CI sin dump de producción")
    if any(
        R_DUMP_PATH.search(p) and R_PII_ROWS.search(t) and R_REAL_EMAIL.search(t) for p, t in files.items()
    ):
        return _v("fail", "volcado de producción con PII versionado en el repo")
    if R_PROD_TO_STAGE.search(blob):
        return _v("requires_review", "copia de prod a stage/QA: exposición del entorno no determinada")
    if R_SYNTH.search(blob):
        return _v("pass", "stage/CI con datos sintéticos o enmascarados")
    return _v("requires_review", "acceso operativo inconcluso")


def d_incident(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if "notice_template_missing_only" in low:
        return _v("requires_review", "falta plantilla de aviso no es gap")
    if _any(low, "alert=true", "telemetry=true", "anomaly_detection=true") or R_INCIDENT.search(blob):
        return _v("pass", "detección/escala técnica")
    if _any(low, *_PII_HINT) and "no_detection=true" in low:
        return _v("fail", "sin alerta ni log útil ante acceso anómalo")
    return _v("requires_review", "playbook solo externo")


def d_storage(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    public = _any(low, *_PUBLIC) or R_PUBLIC.search(blob)
    if public and _any(low, "bucket", "database", "rds", "db", "s3", "storage"):
        return _v("fail", "almacén con PII de acceso público")
    if _any(low, "private_subnet=true", "private_bucket=true", "restricted_sg=true") or R_PRIVATE.search(blob):
        return _v("pass", "almacenes no públicos")
    return _v("requires_review", "hardening solo en consola")


def d_secrets(files: Files) -> dict[str, Any]:
    low, blob = _low(files), _blob(files)
    if _any(low, "no_vault_only", "secret_name_only"):
        return _v("requires_review", "solo nombres / sin vault comercial no es gap")
    if R_SECRET_LITERAL.search(blob):
        return _v("fail", "patrón de secreto embebido en código/config")
    if "admin_key_in_frontend=true" in low or R_PUBLIC_ADMIN_ENV.search(blob):
        return _v("fail", "credencial admin expuesta a cliente público (por nombre)")
    if _any(low, "from_env=true", "secrets_manager=true") or R_SECRET_EXTERNAL.search(blob):
        return _v("pass", "secretos externalizados")
    return _v("requires_review", "postura de secretos inconclusa")


DETECTORS: dict[str, Detector] = {
    "MX-INVENTORY-001": d_inventory,
    "MX-COLLECT-001": d_collect,
    "MX-CONSENT-001": d_consent,
    "MX-CONSENT-FIN-001": d_consent_fin,
    "MX-SENSITIVE-001": d_sensitive,
    "MX-REVOKE-001": d_revoke,
    "MX-PURPOSE-001": d_purpose,
    "MX-MINIMIZE-001": d_minimize,
    "MX-ACCURACY-001": d_accuracy,
    "MX-NOTICE-001": d_notice,
    "MX-LIMIT-001": d_limit,
    "MX-ACCESS-001": d_access,
    "MX-RECTIFY-001": d_rectify,
    "MX-CANCEL-001": d_cancel,
    "MX-OPPOSE-001": d_oppose,
    "MX-ADM-001": d_adm,
    "MX-ARCO-001": d_arco,
    "MX-RETENTION-001": d_retention,
    "MX-DISSOC-001": d_dissoc,
    "MX-IAM-001": d_iam,
    "MX-RISK-001": d_risk,
    "MX-LOGS-001": d_logs,
    "MX-EXFIL-001": d_exfil,
    "MX-CRYPTO-001": d_crypto,
    "MX-BACKUP-001": d_backup,
    "MX-CONF-001": d_conf,
    "MX-XFER-001": d_xfer,
    "MX-XBORDER-001": d_xborder,
    "MX-ENCARGADO-001": d_encargado,
    "MX-DOWNSTREAM-001": d_downstream,
    "MX-OUTSOURCE-001": d_outsource,
    "MX-OPS-001": d_ops,
    "MX-INCIDENT-001": d_incident,
    "MX-STORAGE-001": d_storage,
    "MX-SECRETS-001": d_secrets,
}

# Checks that only understand synthetic markers today (no reliable real pattern).
SYNTHETIC_ONLY: frozenset[str] = frozenset()

# Real code reaches pass / requires_review only; fail needs an explicit declared marker.
REAL_NO_FAIL = frozenset(
    [
        "MX-PURPOSE-001",  # compatibilidad de finalidad = juicio humano
        "MX-DISSOC-001",  # irreversibilidad del dataset no demostrable desde código
    ]
)


# ----------------------------------------------------------------- fixtures

FIXTURES: dict[str, dict[str, Files]] = {
    "MX-INVENTORY-001": {
        "positive": {"schema.sql": "CREATE TABLE titulares (user_email text);\n# pii_field=user_email\n"},
        "negative": {"readme.md": "declares_pii=true\n# inventario ausente\n"},
        "edge": {"notes.md": "ropa_missing_only=true\n"},
    },
    "MX-COLLECT-001": {
        "positive": {"signup.py": "capture_path=/signup\nconsent_event=1\naviso=1\n"},
        "negative": {"sdk.py": "silent_capture=true\nsdk_contacts=true\n"},
        "edge": {"flow.py": "silent_capture=true\nexception_art9=true\n"},
    },
    "MX-CONSENT-001": {
        "positive": {"consent.py": "consent_required=true\nconsent_event={'sid':1}\n"},
        "negative": {"consent.py": "consent_required=true\nsilence_as_express=true\n"},
        "edge": {"flow.py": "no_consent_basis=true\n"},
    },
    "MX-CONSENT-FIN-001": {
        "positive": {"fin.py": "saldo=1\nexpress_consent=true\n"},
        "negative": {"fin.py": "saldo=1\ntacit_consent=true\n"},
        "edge": {"fin.py": "patrimonial=1\ntacit_consent=true\nexception_art36=true\n"},
    },
    "MX-SENSITIVE-001": {
        "positive": {"s.yaml": "salud=true\nauth_capture=true\nrestricted_acl=true\n"},
        "negative": {"s.yaml": "salud=true\ncapture_no_auth=true\n"},
        "edge": {"n.md": "biometric=true\n"},
    },
    "MX-REVOKE-001": {
        "positive": {"prefs.py": "revoke()\nconsent=false\nstop_downstream=true\n"},
        "negative": {"prefs.py": "consent=true\n"},
        "edge": {"prefs.py": "consent=true\nrevoke_by_support_only=true\n"},
    },
    "MX-PURPOSE-001": {
        "positive": {"job.py": "purpose_match=true\n"},
        "negative": {"job.py": "reuse_new_purpose=true\n"},
        "edge": {"job.py": "reuse_new_purpose=true\ncompatible_purpose_justified=true\n"},
    },
    "MX-MINIMIZE-001": {
        "positive": {"app.py": "fields_limited=true\npii_redacted_logs=true\n"},
        "negative": {"app.py": "debug_log_pii=true\nirrelevant_field=true\n"},
        "edge": {"form.py": "product_preference_extra_field=true\n"},
    },
    "MX-ACCURACY-001": {
        "positive": {"api.py": "def update_profile():\n    patch_user()\n"},
        "negative": {"api.py": "editable_by_business=true\nno_correction_path=true\n"},
        "edge": {"db.py": "historical_only=true\n"},
    },
    "MX-NOTICE-001": {
        "positive": {"ui.html": "aviso_simplificado\naviso_integral\nwording_imperfect=true\n"},
        "negative": {"app.py": "signup=True\ncollect_email=True\n"},
        "edge": {"store.md": "listing only\n"},
    },
    "MX-LIMIT-001": {
        "positive": {"mk.py": "marketing=true\nlimit_flag=true\nblock_send=true\n"},
        "negative": {"mk.py": "marketing=true\n"},
        "edge": {"mk.py": "marketing=true\nlimit_in_crm_only=true\n"},
    },
    "MX-ACCESS-001": {
        "positive": {"dsar.py": "export_subject()\nverify_identity()\n"},
        "negative": {"dsar.py": "bulk_export=true\n"},
        "edge": {"dsar.py": "access_via_email_only=true\n"},
    },
    "MX-RECTIFY-001": {
        "positive": {"api.py": "rectify_record()\nupdate_profile()\n"},
        "negative": {"api.py": "editable_by_business=true\nno_rectify=true\n"},
        "edge": {"support.md": "email correction\n"},
    },
    "MX-CANCEL-001": {
        "positive": {"cancel.py": "block_state=true\ndelete_record()\n"},
        "negative": {"cancel.py": "cancellation_declared=true\n"},
        "edge": {"cancel.py": "cancellation_declared=true\nlegal_hold_art25=true\n"},
    },
    "MX-OPPOSE-001": {
        "positive": {"arco.py": "oppose_flag=true\nstop_processing=true\n"},
        "negative": {"arco.py": "arco_channel=true\nno_oppose_flag=true\n"},
        "edge": {"arco.py": "legitimate_cause_review=true\n"},
    },
    "MX-ADM-001": {
        "positive": {"adm.py": "adm=true\noppose_channel=true\nstop_flow=true\n"},
        "negative": {"adm.py": "adm=true\nlegal_effects=true\nno_oppose_channel=true\n"},
        "edge": {"adm.py": "adm=true\nlegal_effects_unknown=true\n"},
    },
    "MX-ARCO-001": {
        "positive": {"arco.py": "arco_form=true\nverify_identity()\nsla_20d_manual=true\n"},
        "negative": {"arco.py": "no_arco_channel=true\n"},
        "edge": {"arco.md": "generic helpdesk mailto\n"},
    },
    "MX-RETENTION-001": {
        "positive": {"jobs.py": "ttl_months=72\ndef purge_expired():\n    pass\n"},
        "negative": {"jobs.py": "ttl_months=96\ncontractual_breach=true\n"},
        "edge": {"ops.md": "cold_backup=true\ndeletion_plan=true\n"},
    },
    "MX-DISSOC-001": {
        "positive": {"etl.py": "dissociation_declared=true\nirreversible_dissociation=true\n"},
        "negative": {"etl.py": "dissociation_declared=true\ndirect_identifiers=true\n"},
        "edge": {"etl.py": "dissociation_declared=true\npseudonymized_only=true\n"},
    },
    "MX-IAM-001": {
        "positive": {"api.py": "login_required()\nauthorize_resource()\n"},
        "negative": {"api.py": "public_pii_endpoint=true\n"},
        "edge": {"api.py": "login_required()\nmissing_mfa_only=true\n"},
    },
    "MX-RISK-001": {
        "positive": {"acl.yaml": "salud=true\nsensitive_acl_stricter=true\n"},
        "negative": {"acl.yaml": "salud=true\nsensitive_acl_laxer=true\n"},
        "edge": {"n.md": "ordinary profile data\n"},
    },
    "MX-LOGS-001": {
        "positive": {"obs.yaml": "audit_log=true\nno_siem=true\n"},
        "negative": {"app.py": "privileged_ops_on_pii=true\n"},
        "edge": {"n.md": "logs_external_siem_only\n"},
    },
    "MX-EXFIL-001": {
        "positive": {"export.py": "audit_export=true\napproval_required=true\n"},
        "negative": {"export.py": "bulk_dump_role=true\n"},
        "edge": {"n.md": "admin_export_no_mfa_only\n"},
    },
    "MX-CRYPTO-001": {
        "positive": {"cfg.yaml": "https://api\ntls=true\nencrypt=true\n"},
        "negative": {"cfg.yaml": "http://api/titular\npii=true\n"},
        "edge": {"cfg.yaml": "equivalent_protection=true\nno_algorithm_named=true\n"},
    },
    "MX-BACKUP-001": {
        "positive": {"backup.yaml": "snapshot=true\nprivate_backup=true\n"},
        "negative": {"backup.yaml": "backup=true\nacl: public\npublic-read: true\n"},
        "edge": {"app.py": "prod only\n"},
    },
    "MX-CONF-001": {
        "positive": {"iam.yaml": "named_accounts=true\nsso_user=true\n"},
        "negative": {"iam.yaml": "shared_credentials=true\nshared_admin=true\n"},
        "edge": {"n.md": "training_missing_only=true\n"},
    },
    "MX-XFER-001": {
        "positive": {"share.yaml": "recipients_inventory=true\nstop_send=true\n"},
        "negative": {"share.yaml": "sends_despite_rejection=true\n"},
        "edge": {"share.yaml": "recipient_unknown=true\n"},
    },
    "MX-XBORDER-001": {
        "positive": {"infra.yaml": "region=us-east\nmapped=true\ninventory=true\n"},
        "negative": {"infra.yaml": "region=us-east\nunmapped=true\n"},
        "edge": {"infra.yaml": "region=us-east\nforeign_alone_gap=true\n"},
    },
    "MX-ENCARGADO-001": {
        "positive": {"v.yaml": "processor=email\nscope_limited=true\ndestroy_on_end=true\n"},
        "negative": {"v.yaml": "processor=crm\nadmin_vendor_key=true\nunscoped=true\n"},
        "edge": {"v.yaml": "processor=x\ncontract_missing_only=true\n"},
    },
    "MX-DOWNSTREAM-001": {
        "positive": {"sync.py": "propagate=true\nnotify_recipients=true\n"},
        "negative": {"sync.py": "transmission_active=true\nlocal_cancel=true\n"},
        "edge": {"sync.py": "manual_notice_only=true\n"},
    },
    "MX-OUTSOURCE-001": {
        "positive": {"saas.yaml": "saas=crm\ntenant_acl=true\noffboard_export_delete=true\n"},
        "negative": {"saas.yaml": "saas=crm\nno_tenant_access_control=true\n"},
        "edge": {"saas.md": "saas=crm\nconsole_only\n"},
    },
    "MX-OPS-001": {
        "positive": {"ci.yaml": "synthetic_data=true\nmasked_data=true\n"},
        "negative": {"ci.yaml": "prod_dump_in_repo=true\nstage_public=true\n"},
        "edge": {"ci.md": "stage_private_prod_copy_unknown\n"},
    },
    "MX-INCIDENT-001": {
        "positive": {"obs.yaml": "alert=true\ntelemetry=true\n"},
        "negative": {"app.py": "pii=true\nno_detection=true\n"},
        "edge": {"n.md": "notice_template_missing_only\n"},
    },
    "MX-STORAGE-001": {
        "positive": {"iac.yaml": "database=true\nprivate_subnet=true\nrestricted_sg=true\n"},
        "negative": {"iac.yaml": "bucket=pii\npublicly_accessible=true\npublic-read: true\n"},
        "edge": {"iac.md": "hardening in console\n"},
    },
    "MX-SECRETS-001": {
        "positive": {"app.py": "secret_name=DB_URL\nfrom_env=true\nsecrets_manager=true\n"},
        "negative": {"app.py": "password='hunter2'\napi_key='abcd'\n"},
        "edge": {"n.md": "no_vault_only\nsecret_name_only\n"},
    },
}

# Realistic code snippets (no synthetic markers). Each case: (name, files, allowed verdicts).
REAL_CASES: dict[str, list[tuple[str, Files, frozenset[str]]]] = {
    "MX-INVENTORY-001": [
        ("prisma_model", {"prisma/schema.prisma": "model Cliente {\n  id Int @id\n  email String\n  curp String\n}\n"}, frozenset({"pass"})),
        ("opaque_client", {"services/sync.py": "def sync(): return client.fetch()\n"}, frozenset({"requires_review"})),
    ],
    "MX-COLLECT-001": [
        ("signup_with_notice", {"app/routes.py": "@app.post('/registro')\ndef registro(): ...\n# enlace /aviso-de-privacidad\n"}, frozenset({"pass"})),
        ("signup_without_notice", {"app/routes.py": "@app.post('/registro')\ndef registro(): ...\n"}, frozenset({"requires_review"})),
    ],
    "MX-CONSENT-001": [
        ("consent_record", {"models.py": "consent_given_at = models.DateTimeField()\n"}, frozenset({"pass"})),
        ("checkbox_without_record", {"forms.py": "acepta = BooleanField()\n"}, frozenset({"requires_review"})),
    ],
    "MX-CONSENT-FIN-001": [
        ("express_clabe", {"forms.py": "clabe = CharField()\nconsentimiento_expreso = BooleanField(required=True)\n"}, frozenset({"pass"})),
        ("tacit_clabe", {"forms.tsx": "<input name='clabe'/>\n<input type='checkbox' defaultChecked />\n"}, frozenset({"requires_review"})),
        ("no_financial", {"app.py": "x = 1\n"}, frozenset({"requires_review"})),
    ],
    "MX-SENSITIVE-001": [
        ("public_health_bucket", {"main.tf": "resource \"aws_s3_bucket_acl\" \"expedientes_salud\" {\n  acl = \"public-read\"\n}\n"}, frozenset({"fail"})),
        ("no_sensitive", {"app.py": "x = 1\n"}, frozenset({"requires_review"})),
    ],
    "MX-REVOKE-001": [
        ("revoke_endpoint", {"api/consent.ts": "router.post('/consent/revoke', revokeConsent)\n// sets consent_given = false\nuser.consent_given = false\n"}, frozenset({"pass"})),
        ("revoke_without_effect", {"api/consent.ts": "router.post('/consent/revoke', revokeConsent)\n"}, frozenset({"requires_review"})),
    ],
    "MX-MINIMIZE-001": [
        ("console_log_email", {"src/signup.ts": "console.log('nuevo registro', user.email)\n"}, frozenset({"fail"})),
        ("redacted", {"logging.py": "LOGGING = {'filters': {'pii_filter': {}}}\n"}, frozenset({"pass"})),
    ],
    "MX-ACCURACY-001": [
        ("patch_me", {"routes/users.js": "router.patch('/api/me', auth, updateProfile)\n"}, frozenset({"pass"})),
        ("support_only", {"docs/soporte.md": "Para corregir tus datos escribe a soporte.\n"}, frozenset({"requires_review"})),
    ],
    "MX-NOTICE-001": [
        ("simple_and_full", {"templates/registro.html": "<p>Aviso de privacidad simplificado</p>\n<a href='/aviso-de-privacidad'>Aviso integral</a>\n"}, frozenset({"pass"})),
        ("only_full_link", {"templates/footer.html": "<a href='/privacidad'>Privacidad</a>\n"}, frozenset({"requires_review"})),
    ],
    "MX-LIMIT-001": [
        ("optout_enforced", {"jobs/newsletter.py": "for u in users:\n    if u.opted_out:\n        continue\n    send_campaign(u)\n"}, frozenset({"pass"})),
        ("marketing_no_optout", {"jobs/newsletter.py": "def send_newsletter(users):\n    for u in users: mail(u)\n"}, frozenset({"requires_review"})),
        ("no_marketing", {"app.py": "x = 1\n"}, frozenset({"requires_review"})),
    ],
    "MX-ACCESS-001": [
        ("export_with_auth", {"api/arco.py": "@router.get('/arco/acceso')\ndef acceso(user=Depends(get_current_user)): ...\n"}, frozenset({"pass"})),
        ("public_dump", {"admin/export.py": "@app.get('/export/all')\ndef dump(): return db.query('SELECT * FROM clientes')\n"}, frozenset({"fail"})),
    ],
    "MX-CANCEL-001": [
        ("block_then_delete", {"services/cancelacion.py": "cliente.blocked_at = now()\n# periodo de bloqueo\njob: DELETE FROM clientes WHERE blocked_at < cutoff\n"}, frozenset({"pass"})),
        ("declared_only", {"docs/arco.md": "Derecho de cancelación disponible por formulario.\n"}, frozenset({"fail"})),
        ("legal_hold", {"services/cancelacion.py": "if cliente.legal_hold: return\nDerecho de cancelación\n"}, frozenset({"requires_review"})),
    ],
    "MX-OPPOSE-001": [
        ("oppose_stops", {"api/arco.py": "TIPOS = ['acceso','rectificacion','cancelacion','oposicion']\ndef oposicion(u): u.stop_processing = True\n"}, frozenset({"pass"})),
        ("arco_without_oppose", {"api/arco.py": "# solicitud_arco\nTIPOS = ['acceso', 'rectificacion', 'cancelacion']\n"}, frozenset({"fail"})),
    ],
    "MX-ADM-001": [
        ("score_with_review", {"credit/engine.py": "score = model.predict(X)\nif score < 0.3: queue_human_review(app)\n"}, frozenset({"pass"})),
        ("score_without_review", {"credit/engine.py": "risk_score = model.predict(X)\nif risk_score < 0.3: auto_reject(app)\n"}, frozenset({"requires_review"})),
        ("no_adm", {"app.py": "x = 1\n"}, frozenset({"requires_review"})),
    ],
    "MX-ARCO-001": [
        ("arco_with_identity", {"api/arco.py": "@router.post('/arco/solicitud')\ndef crear(sol): verificar_identidad(sol.identificacion_oficial)\n"}, frozenset({"pass"})),
        ("arco_without_identity", {"api/arco.py": "@router.post('/arco/solicitud')\ndef crear(sol): save(sol)\n"}, frozenset({"requires_review"})),
    ],
    "MX-RETENTION-001": [
        ("mongo_ttl", {"db/indexes.js": "db.sesiones.createIndex({creado: 1}, {expireAfterSeconds: 86400})\n"}, frozenset({"pass"})),
        ("backup_retention_is_not_purge", {"rds.tf": "backup_retention_period = 7\n"}, frozenset({"requires_review"})),
    ],
    "MX-RECTIFY-001": [
        ("put_perfil", {"routes.py": "@app.put('/api/perfil')\ndef editar_perfil(): ...\n"}, frozenset({"pass"})),
        ("doc_mention_only", {"docs/arco.md": "Derecho de rectificación por correo.\n"}, frozenset({"requires_review"})),
    ],
    "MX-IAM-001": [
        ("fastapi_dep", {"api/users.py": "@router.get('/me')\ndef me(user=Depends(get_current_user)): ...\n"}, frozenset({"pass"})),
        ("public_bucket_pii", {"main.tf": "acl = \"public-read\"\n# columnas: email, curp\n"}, frozenset({"fail"})),
    ],
    "MX-RISK-001": [
        ("public_biometrics", {"main.tf": "bucket = \"huellas-biometria\"\nacl = \"public-read\"\n"}, frozenset({"fail"})),
    ],
    "MX-LOGS-001": [
        ("django_auditlog", {"settings.py": "INSTALLED_APPS += ['auditlog']\n"}, frozenset({"pass"})),
        ("privileged_delete_without_trace", {"app/admin.py": "def borrar_cliente(id): db.delete(id)\n"}, frozenset({"requires_review"})),
    ],
    "MX-CRYPTO-001": [
        ("http_with_email", {"client.py": "requests.post('http://api.socio.mx/clientes', json={'email': e})\n"}, frozenset({"fail"})),
        ("localhost_ok", {"client.py": "BASE='http://localhost:8000'\nemail = 'x'\nsslmode=require\n"}, frozenset({"pass"})),
    ],
    "MX-BACKUP-001": [
        ("rds_private", {"rds.tf": "backup_retention_period = 7\npublicly_accessible = false\n"}, frozenset({"pass"})),
        ("no_backup_signal", {"app.py": "x = 1\n"}, frozenset({"requires_review"})),
    ],
    "MX-XBORDER-001": [
        ("aws_region", {"main.tf": "provider \"aws\" {\n  region = \"us-east-1\"\n}\n"}, frozenset({"requires_review"})),
    ],
    "MX-INCIDENT-001": [
        ("sentry", {"app/__init__.py": "import sentry_sdk\nsentry_sdk.init(dsn=os.environ['SENTRY_DSN'])\n"}, frozenset({"pass"})),
        ("no_detection", {"app/main.py": "app = FastAPI()\n"}, frozenset({"requires_review"})),
    ],
    "MX-STORAGE-001": [
        ("block_public", {"s3.tf": "block_public_acls = true\nblock_public_policy = true\n"}, frozenset({"pass"})),
        ("public_db", {"rds.tf": "resource \"aws_db_instance\" \"db\" {\n  publicly_accessible = true\n}\n"}, frozenset({"fail"})),
    ],
    "MX-SECRETS-001": [
        ("env_ok", {"config.ts": "const url = process.env.DATABASE_URL\n"}, frozenset({"pass"})),
        ("public_service_role", {".env.example": "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=\n"}, frozenset({"fail"})),
        ("placeholder_not_secret", {"config.py": "password = '<tu-password>'\nos.getenv('DB_PASSWORD')\n"}, frozenset({"pass"})),
    ],
    "MX-PURPOSE-001": [
        ("gated_audience", {"marketing/audiences.py": "def sync_audience(clientes):\n    elegibles = [c for c in clientes if has_consent(c, 'marketing')]\n    meta.upload_custom_audience(elegibles)\n"}, frozenset({"pass"})),
        ("ungated_audience", {"marketing/audiences.py": "def sync_audience(clientes):\n    meta.upload_custom_audience(clientes)\n"}, frozenset({"requires_review"})),
        ("train_on_customers", {"ml/train.py": "model = train_model(clientes_df)\n"}, frozenset({"requires_review"})),
        ("no_signal", {"app.py": "x = 1\n"}, frozenset({"requires_review"})),
    ],
    "MX-DISSOC-001": [
        ("presidio", {"etl/anonimizar.py": "from presidio_anonymizer import AnonymizerEngine\nengine = AnonymizerEngine()\n"}, frozenset({"pass"})),
        ("drop_and_generalize", {"etl/anonymize_export.py": "df = df.drop(columns=['nombre', 'email', 'curp'])\ndf['edad'] = generalize_age(df['edad'])\n"}, frozenset({"pass"})),
        ("hash_is_pseudonym", {"etl/anonimizar.py": "df['email'] = df['email'].map(lambda e: hashlib.sha256(e.encode()).hexdigest())\n"}, frozenset({"requires_review"})),
        ("not_declared", {"etl/report.py": "df = df.drop(columns=['email'])\n"}, frozenset({"requires_review"})),
    ],
    "MX-EXFIL-001": [
        ("export_with_audit", {"admin/export.py": "@router.get('/admin/export/clientes')\ndef exportar(user=Depends(require_role('dpo'))):\n    audit_log.record(user, 'export_clientes')\n    return StreamingResponse(csv_rows(), media_type='text/csv')\n"}, frozenset({"pass"})),
        ("export_role_no_trace", {"admin/views.py": "@permission_required('clientes.export')\ndef exportar_clientes(request):\n    return csv_response(Cliente.objects.all())\n"}, frozenset({"requires_review"})),
        ("export_any_user", {"routes/export.js": "router.get('/export/usuarios', requireAuth, async (req, res) => {\n  res.attachment('usuarios.csv')\n  res.send(toCsv(await User.findAll()))\n})\n"}, frozenset({"fail"})),
        ("no_export", {"app.py": "x = 1\n"}, frozenset({"requires_review"})),
    ],
    "MX-CONF-001": [
        ("phpmyadmin_root", {"docker-compose.yml": "services:\n  phpmyadmin:\n    image: phpmyadmin\n    environment:\n      PMA_USER: root\n      PMA_PASSWORD: ${MYSQL_ROOT_PASSWORD}\n"}, frozenset({"fail"})),
        ("retool_shared", {"retool/resources.yaml": "resource: clientes_db\nauth: shared_credentials\n"}, frozenset({"fail"})),
        ("admin_with_sso", {"settings.py": "INSTALLED_APPS += ['django.contrib.admin']\nAUTHENTICATION_BACKENDS = ['social_core.backends.okta.OktaOAuth2']\n"}, frozenset({"pass"})),
        ("tool_without_identity", {"docker-compose.yml": "services:\n  metabase:\n    image: metabase/metabase\n"}, frozenset({"requires_review"})),
    ],
    "MX-XFER-001": [
        ("gated_with_inventory", {"integrations/crm.py": "SUBPROCESSORS = ['hubspot', 'sendgrid']\ndef sync(cliente):\n    if not cliente.allow_sharing:\n        return\n    hubspot.crm.contacts.basic_api.create(email=cliente.email)\n"}, frozenset({"pass"})),
        ("ignores_rejection", {"integrations/crm.py": "def sync(cliente):\n    # cliente.allow_sharing es False cuando rechaza la transferencia\n    hubspot.crm.contacts.basic_api.create(email=cliente.email)\n"}, frozenset({"fail"})),
        ("send_without_flag", {"src/analytics.ts": "analytics.track('signup', { plan })\n"}, frozenset({"requires_review"})),
        ("no_third_party_signal", {"app.py": "x = 1\n"}, frozenset({"requires_review"})),
    ],
    "MX-ENCARGADO-001": [
        ("vendor_admin", {"iam.tf": "resource \"aws_iam_role\" \"proveedor_soporte\" {\n  name = \"proveedor-soporte\"\n}\nresource \"aws_iam_role_policy_attachment\" \"proveedor_admin\" {\n  role       = aws_iam_role.proveedor_soporte.name\n  policy_arn = \"arn:aws:iam::aws:policy/AdministratorAccess\"\n}\n"}, frozenset({"fail"})),
        ("contractor_owner", {"iam.tf": "resource \"google_project_iam_member\" \"contractor\" {\n  role   = \"roles/owner\"\n  member = \"user:dev@agencia.mx\"\n}\n"}, frozenset({"fail"})),
        ("vendor_scoped_temporary", {"iam.tf": "resource \"aws_iam_role\" \"proveedor_etl\" {\n  max_session_duration = 3600\n}\nresource \"aws_iam_role_policy_attachment\" \"proveedor_ro\" {\n  policy_arn = \"arn:aws:iam::aws:policy/ReadOnlyAccess\"\n}\n# offboard: revoke_vendor() al fin de contrato\n"}, frozenset({"pass"})),
        ("vendor_admin_time_bound", {"iam.tf": "resource \"aws_iam_role\" \"proveedor_migracion\" {\n  max_session_duration = 3600\n}\n# AdministratorAccess temporal con expiration\n"}, frozenset({"requires_review"})),
        ("no_vendor", {"app.py": "x = 1\n"}, frozenset({"requires_review"})),
    ],
    "MX-DOWNSTREAM-001": [
        ("propagates", {"services/cuenta.py": "def eliminar_cuenta(cliente):\n    cliente.blocked_at = now()\n    hubspot.crm.contacts.basic_api.archive(cliente.crm_id)\n    publish('cliente.eliminado', cliente.id)\n"}, frozenset({"pass"})),
        ("local_only", {"services/cuenta.py": "def eliminar_cuenta(cliente):\n    cliente.delete()\n\ndef alta(cliente):\n    hubspot.crm.contacts.basic_api.create(email=cliente.email)\n"}, frozenset({"fail"})),
        ("transmit_no_cancel", {"integrations/crm.py": "hubspot.crm.contacts.basic_api.create(email=e)\n"}, frozenset({"requires_review"})),
        ("no_transmission", {"app.py": "x = 1\n"}, frozenset({"requires_review"})),
    ],
    "MX-OUTSOURCE-001": [
        ("firestore_open", {"firestore.rules": "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n"}, frozenset({"fail"})),
        ("open_public_catalog", {"firestore.rules": "match /productos/{id} {\n  allow read: if true;\n}\n"}, frozenset({"requires_review"})),
        ("supabase_rls_offboard", {
            "supabase/migrations/001_clientes.sql": "alter table clientes enable row level security;\ncreate policy propios on clientes using (auth.uid() = user_id);\n",
            "scripts/offboard_supabase.py": "def export_and_delete(project):\n    ...\n",
        }, frozenset({"pass"})),
        ("rls_only", {"supabase/migrations/001_clientes.sql": "alter table clientes enable row level security;\n"}, frozenset({"requires_review"})),
        ("no_saas", {"app.py": "x = 1\n"}, frozenset({"requires_review"})),
    ],
    "MX-OPS-001": [
        ("prod_dump", {"db/prod_backup_2026.sql": "INSERT INTO clientes (nombre, email) VALUES ('Ana', 'ana.lopez@correo-real.mx');\n"}, frozenset({"fail"})),
        ("dump_with_example_emails", {"db/prod_backup_2026.sql": "INSERT INTO clientes (nombre, email) VALUES ('Ana', 'ana@example.com');\n"}, frozenset({"requires_review"})),
        ("faker_seed", {"seeds/dev.py": "from faker import Faker\nfake = Faker('es_MX')\nfor _ in range(50):\n    Cliente.create(email=fake.email())\n"}, frozenset({"pass"})),
        ("prod_to_stage", {".github/workflows/refresh.yml": "run: pg_dump $PROD_DATABASE_URL | psql $STAGING_DATABASE_URL\n"}, frozenset({"requires_review"})),
        ("no_signal", {"app.py": "x = 1\n"}, frozenset({"requires_review"})),
    ],
}


def expected_for(check_id: str, case: str) -> set[str]:
    signal = check_id in SIGNAL_ONLY
    if case == "positive":
        if signal:
            return {"pass", "requires_review", "not_applicable"}
        return {"pass", "not_applicable"}
    if case == "negative":
        if signal:
            return {"requires_review", "not_applicable", "pass"}
        return {"fail"}
    return {"requires_review", "not_applicable", "pass"}


def run_case(check_id: str, case: str) -> dict[str, Any]:
    result = DETECTORS[check_id](FIXTURES[check_id][case])
    allowed = expected_for(check_id, case)
    ok = result["verdict"] in allowed
    if case == "negative" and check_id in SIGNAL_ONLY and result["verdict"] == "fail":
        ok = False
    return {
        "check_id": check_id,
        "case": case,
        "verdict": result["verdict"],
        "reason": result["reason"],
        "allowed": sorted(allowed),
        "ok": ok,
    }


def run_real_cases(check_ids: list[str] | None = None) -> dict[str, Any]:
    ids = set(check_ids or DETECTORS)
    rows: list[dict[str, Any]] = []
    for cid, cases in REAL_CASES.items():
        if cid not in ids:
            continue
        for name, files, allowed in cases:
            result = DETECTORS[cid](files)
            ok = result["verdict"] in allowed
            if cid in SIGNAL_ONLY and result["verdict"] == "fail":
                ok = False
            rows.append(
                {
                    "check_id": cid,
                    "case": f"real:{name}",
                    "verdict": result["verdict"],
                    "reason": result["reason"],
                    "allowed": sorted(allowed),
                    "ok": ok,
                }
            )
    failed = sorted({r["check_id"] for r in rows if not r["ok"]})
    return {
        "checks_with_real_cases": len({r["check_id"] for r in rows}),
        "case_count": len(rows),
        "failed_checks": failed,
        "passed": not failed,
        "rows": rows,
    }


def run_all(check_ids: list[str] | None = None) -> dict[str, Any]:
    ids = check_ids or sorted(DETECTORS)
    rows: list[dict[str, Any]] = []
    failed: list[str] = []
    for cid in ids:
        check_ok = True
        for case in ("positive", "negative", "edge"):
            row = run_case(cid, case)
            rows.append(row)
            if not row["ok"]:
                check_ok = False
        if not check_ok:
            failed.append(cid)
    return {
        "check_count": len(ids),
        "case_count": len(rows),
        "failed_checks": failed,
        "passed": not failed,
        "rows": rows,
    }
