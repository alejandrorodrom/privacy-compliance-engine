#!/usr/bin/env python3
"""UY-* inspection-check fixture & realistic-pattern runtime (Uruguay, Ley 18.331).

Two detector layers:
  1. Synthetic +/-/edge markers validating each check's contract.
  2. Realistic code/infra patterns (Python/Flask/SQLAlchemy/Terraform and
     TypeScript/Express/Prisma/CloudFormation, Spanish identifiers) that only run
     when layer (1) returns `requires_review`.

Detectors report verdicts and path/identifier names — never secret or PII values.
A passing fixture suite does not certify a product, does not change review_status,
and does not mark scanner coverage as verified.

Uruguay-specific anti-false-gap:
- Ley 18.331 has no express encryption mandate: weak or disabled encryption is a
  signal (`requires_review`), never `fail`.
- General consent revocation is inferred from art. 9 (only art. 17 regulates it
  expressly): signal only.
- Res. URCDP 23/026 (anti-indexing) is a recommendation: never `fail`.
- Inventory, legal basis, biometrics/DPIA, automated decisions, processors,
  outsourced platforms, communications (art. 17 exceptions) and international
  transfers (art. 23 exceptions; foreign destination alone) never force `fail`.
"""

from __future__ import annotations

import re
from typing import Any, Callable

Files = dict[str, str]
Detector = Callable[[Files], dict[str, Any]]


def _blob(files: Files) -> str:
    return "\n".join(f"{path}\n{text}" for path, text in files.items())


def _low(files: Files) -> str:
    return _blob(files).lower()


def _verdict(verdict: str, reason: str) -> dict[str, Any]:
    return {"verdict": verdict, "reason": reason}


def _has(low: str, *needles: str) -> bool:
    return all(n in low for n in needles)


def _any(low: str, *needles: str) -> bool:
    return any(n in low for n in needles)


def _x(*patterns: str) -> tuple[str, ...]:
    return tuple(p.replace("~", "[_ -]?") for p in patterns)


def _re_any(patterns: tuple[str, ...], low: str) -> bool:
    return any(re.search(p, low) for p in patterns)


def _route(*methods: str) -> str:
    verbs = "|".join(methods)
    return rf"(?:@\w+|\b\w*(?:app|router|bp|api|blueprint|rutas))\.(?:{verbs})\("


_ANY_ROUTE = _route("get", "post", "put", "patch", "delete")

# ---------------------------------------------------------------------------
# Shared realistic vocabularies (Spanish first, English fallback)
# ---------------------------------------------------------------------------

_PII = _x(
    r"e~?mail|correo~electr[oó]nico|c[eé]dula|tel[eé]fono|celular|\bphone\b|"
    r"nombre~completo|full~name|fecha~(de~)?nacimiento|birth~date|domicilio|home~address"
)
_SENSITIVE = _x(
    r"religi[oó]n|afiliaci[oó]n~sindical|orientaci[oó]n~sexual|vida~sexual|"
    r"origen~(racial|[eé]tnico)|condici[oó]n~m[eé]dica|datos?~de~salud|historia~cl[ií]nica|"
    r"diagn[oó]stico|opini[oó]n~pol[ií]tica|convicci[oó]n~religiosa"
)
_SENSITIVE_FIELD = (
    r"(religion|afiliacion[_ ]?sindical|orientacion[_ ]?sexual|origen[_ ]?(racial|etnico)|"
    r"condicion[_ ]?medica|datos[_ ]?salud|historia[_ ]?clinica|diagnostico)"
)
_BIOMETRIC = _x(
    r"biom[eé]tric|huella~dactilar|fingerprint|reconocimiento~facial|face~(id|recognition)"
)
_AUTH_STRICT = _x(
    r"login~required|jwt~required|requires?~auth|requiere~auth|auth~required|@authenticated|"
    r"authenticate\(|autenticar\(|depends\(get~current|passport\.authenticate|is~authenticated|"
    r"permission~classes|@roles~required|ensure~auth|auth~middleware|verify~token|verificar~token|"
    r"requerir~sesi[oó]n|exigir~autenticaci[oó]n"
)
_AUTH_MARKER = _AUTH_STRICT + (r"current[_ -]?user|authorize|req\.user|usuario[_ -]?actual",)
_UPDATE_ROUTE = (
    _route("put", "patch"),
    r"methods=\[[^\]]*(put|patch)",
)
_FOREIGN_REGION = _x(
    r"us-(east|west)-\d|eu-(west|central)-\d|transferencias?~internacional|"
    r"international~transfer|cross~border"
)
_INCIDENT = _x(r"incidente|incident~(response|record|runbook)|brecha~de~seguridad|vulneraci[oó]n~de~seguridad")
_MINORS = _x(
    r"menores?~de~edad|\bmenores\b|\bminors?\b|[_ -]minors?\b|\bminors?[_ -]|\bni[nñ]os\b|"
    r"adolescentes?|edad~m[ií]nima|verificar~edad|age~(gate|verification|assurance)"
)
_CREDIT = _x(
    r"deudas?~comercial|morosidad|solvencia|clearing|credit~(score|bureau)|"
    r"incumplimiento~crediticio|deudas~con~incorporaci[oó]n"
)
_PLACEHOLDER = r"(?!example|placeholder|changeme|change_me|xxx|your[_-]|su[_-]|dummy|test|<|\$\{|\{\{)"
_PII_LOG_ARGS = (
    r"\.(email|correo|cedula|telefono|celular|password|contrasena)\b|"
    r"\[[\"'](email|correo|cedula|telefono|celular|password|contrasena)[\"']\]|"
    r"\b(email|correo|cedula|telefono|celular|password|contrasena)\s*[,)]|"
    r"request\.(form|json|values)\b|req\.(body|query)\b"
)


def _admin_route_without_auth(low: str) -> bool:
    admin = re.search(_ANY_ROUTE + r"""\s*["']/admin""", low)
    return bool(admin) and not any(re.search(p, low) for p in _AUTH_MARKER)


def _dump_without_auth(low: str) -> bool:
    norm = low.replace("_", "")
    has_dump = bool(re.search(r"dumpall\w*|exportall\w*|exportartodos\w*|volcartodos\w*", norm))
    return has_dump and not any(re.search(p, low) for p in _AUTH_MARKER)


def _hardcoded_secret(low: str) -> bool:
    return bool(
        re.search(
            r"""(password|passwd|secret|api~?key|clave~?api|token|private~?key|contrasena)\w*"""
            r"""\s*[:=]\s*["']""".replace("~", "[_-]?")
            + _PLACEHOLDER
            + r"""[a-z0-9_\-/+=]{12,}["']""",
            low,
        )
    )


def _open_storage(low: str) -> bool:
    if re.search(r"publicly[_ -]?accessible\s*[:=]\s*true", low):
        return True
    if re.search(r"acl\s*[:=]\s*[\"']public-read|access[_ -]?control\s*:\s*publicread", low):
        return True
    for m in re.finditer(r"ingress\s*\{[^}]{0,300}\}", low):
        if "0.0.0.0/0" in m.group(0):
            return True
    return bool(re.search(r"securitygroupingress[\s\S]{0,240}cidr\w*\s*:\s*0\.0\.0\.0/0", low))


def _pii_in_logs(low: str) -> bool:
    return bool(
        re.search(
            r"\b(log|logger|logging|console)\.(info|debug|warn|warning|error|log)\([^\n]*(" + _PII_LOG_ARGS + ")",
            low,
        )
    )


def _sensitive_required(low: str) -> bool:
    column = re.search(_SENSITIVE_FIELD + r"\w*\s*=\s*column\([^)\n]*nullable\s*=\s*false", low)
    prisma = re.search(r"\b" + _SENSITIVE_FIELD + r"\w*\s+string\b(?!\?)", low.replace("_", ""))
    html = re.search(r"name=[\"']" + _SENSITIVE_FIELD + r"[\"'][^>\n]*\brequired\b", low)
    return bool(column or prisma or html)


def _weak_encryption(low: str) -> bool:
    return bool(
        re.search(
            r"sslmode=disable|ssl\s*[:=]\s*false|storage[_ -]?encrypted\s*[:=]\s*false|"
            r"storageencrypted:\s*false|encrypt[_ -]?at[_ -]?rest\s*[:=]\s*false",
            low,
        )
    )


# ---------------------------------------------------------------------------
# Check table: synthetic contract markers + realistic patterns
# ---------------------------------------------------------------------------
# syn: (pass_all, fail_any, domain_any, na_any) as identifier-like markers.
# real: domain / pass_groups / fail / fail_fn over real code (layer 2).

CHECKS: dict[str, dict[str, Any]] = {
    "UY-INVENTORY-001": {
        "control": "tech_pii_inventory",
        "signal": True,
        "syn": (("pii_inventory", "inventory_locations"), ("inventory_missing",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (r"inventario~(de~)?datos|data~inventory|mapa~de~datos|data~map",),
                (r"finalidad|purpose",),
            ),
        },
    },
    "UY-BASIS-001": {
        "control": "tech_lawful_basis_signals",
        "signal": True,
        "syn": (("lawful_basis_map", "art9_basis"), ("basis_unmapped",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (r"base~legal|legal~basis|lawful~basis|base~de~licitud",),
                (r"relaci[oó]n~contractual|obligaci[oó]n~legal|contract|legal~obligation",),
                (r"finalidad|purpose",),
            ),
        },
    },
    "UY-CONSENT-001": {
        "control": "tech_consent_capture",
        "signal": False,
        "syn": (
            ("consent_capture", "consent_informed", "consent_proof"),
            ("prechecked_consent", "proof_missing"),
            ("consent_form",),
            ("sin_base_consentimiento",),
        ),
        "real": {
            "pass_groups": (
                (r"consentimiento|consent|acepta~pol[ií]tica",),
                (
                    r"if\s+not\s+[^\n]*(acept|consent)",
                    r"if\s*\(\s*!\s*[^\n)]*(acept|consent)",
                ),
                (r"versi[oó]n~(de~)?pol[ií]tica|policy~version|otorgado~en|granted~at",),
            ),
            "fail": (
                r"<input(?=[^>\n]*type=[\"']checkbox[\"'])"
                r"(?=[^>\n]*(consent|acept|publicidad|marketing|newsletter|terminos|privacidad))"
                r"[^>\n]*\bchecked\b(?!=\{?false)",
                r"<input(?=[^>\n]*(consent|acept|publicidad|marketing|newsletter|terminos|privacidad))"
                r"[^>\n]*(defaultchecked|checked=\{true\})",
                r"consent\w*\s*=\s*column\([^)\n]*default\s*=\s*true",
            ),
        },
    },
    "UY-CONSENT-002": {
        "control": "tech_consent_revoke",
        "signal": True,
        "syn": (("revoke_endpoint", "stop_processing_flag"), ("revoke_missing",), ("consent_form",), ("sin_base_consentimiento",)),
        "real": {
            "pass_groups": (
                (
                    r"(def|function)\s+\w*(revocar|revoke|withdraw|retirar~consentimiento)",
                    _ANY_ROUTE + r"\s*[\"'][^\"'\n]*(revoc|revok|withdraw)",
                ),
                (r"revocado~en|revoked~at|detener~tratamiento|stop~processing",),
            ),
        },
    },
    "UY-SENSITIVE-001": {
        "control": "tech_sensitive_data",
        "signal": False,
        "syn": (
            ("sensitive_field", "sensitive_optional", "access_reinforced"),
            ("sensitive_mandatory", "sensitive_unprotected"),
            ("dato_sensible",),
            ("sin_datos_sensibles",),
        ),
        "real": {
            "domain": _SENSITIVE,
            "pass_groups": (
                (r"encrypted~?type|cifrad|encrypt\(",),
                (r"art\.?\s*18|nadie est[aá] obligado|no obligatorio|opcional",),
            ),
            "fail_fn": _sensitive_required,
        },
    },
    "UY-BIOMETRIC-001": {
        "control": "tech_biometric_dpi_signal",
        "signal": True,
        "syn": (("biometric_template", "dpia_done", "template_encrypted"), ("biometric_raw_store",), ("biometric_login",), ("sin_biometria",)),
        "real": {
            "domain": _BIOMETRIC,
            "pass_groups": (
                (r"evaluaci[oó]n~de~impacto|\beipd\b|\bdpia\b",),
                (r"encrypted~?type|cifrad|encrypt\(|kms",),
            ),
        },
    },
    "UY-PURPOSE-001": {
        "control": "tech_purpose_binding",
        "signal": False,
        "syn": (("purpose_bound", "purpose_code"), ("purpose_reuse",), ("job_runner",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (r"finalidad\s*[:=]|purpose\s*[:=]",),
                (r"tiene~consentimiento\(|has~consent\(|verificar~finalidad|check~purpose",),
            ),
        },
    },
    "UY-MINIMIZE-001": {
        "control": "tech_data_minimization",
        "signal": False,
        "syn": (("fields_limited", "logs_without_pii"), ("pii_in_logs",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (r"campos\s*=\s*\[|select\s*:\s*\{|fields\s*=\s*\[",),
                (r"seudonimiz|pseudonymi",),
            ),
            "fail_fn": _pii_in_logs,
        },
    },
    "UY-QUALITY-001": {
        "control": "tech_quality_accuracy",
        "signal": False,
        "syn": (("update_path", "stale_purge"), ("immutable_record",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                _UPDATE_ROUTE,
                (r"actualizar~(usuario|perfil|datos)|update~(user|profile)",),
            ),
        },
    },
    "UY-NOTICE-001": {
        "control": "tech_transparency_notice",
        "signal": False,
        "syn": (("privacy_notice", "notice_purpose", "notice_controller"), ("notice_missing",), ("signup_form",), ("sin_interfaz_titular",)),
        "real": {
            "pass_groups": (
                (r"pol[ií]tica~de~privacidad|privacy~policy",),
                (r"finalidad",),
                (r"responsable",),
                (r"rectificaci[oó]n|derechos",),
            ),
        },
    },
    "UY-XFERNOTICE-001": {
        "control": "tech_intl_transfer_notice",
        "signal": True,
        "syn": (("transfer_notice", "transfer_destination"), ("transfer_silent",), ("foreign_region",), ("sin_transferencias",)),
        "real": {
            "domain": _FOREIGN_REGION,
            "pass_groups": (
                (r"pol[ií]tica~de~privacidad|privacy~policy",),
                (r"transferencias?~internacional",),
                (r"importador",),
            ),
        },
    },
    "UY-ACCESS-001": {
        "control": "tech_rights_access",
        "signal": False,
        "syn": (("access_export", "third_party_excluded"), ("no_access_channel",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (r"mis-datos|exportar~(mis~)?datos|export~(my~)?data|derecho~de~acceso",),
                _AUTH_STRICT,
                (r"excluir~terceros|sin~datos~de~terceros|exclude~third",),
            ),
        },
    },
    "UY-RECTIFY-001": {
        "control": "tech_rights_rectify_update",
        "signal": False,
        "syn": (("rectify_endpoint", "recipients_notified"), ("no_rectify",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                _UPDATE_ROUTE,
                (r"notificar~destinatarios|notify~recipients|cesionarios|propagar~actualizaci[oó]n|propagate~update",),
            ),
        },
    },
    "UY-ERASE-001": {
        "control": "tech_rights_erase",
        "signal": False,
        "syn": (("erase_endpoint", "erase_cascade"), ("no_erase",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (
                    _route("delete"),
                    r"(def|function)\s+\w*(suprimir|eliminar|borrar|delete)\w*(cuenta|account|titular)",
                ),
                (r"suprimir~datos|eliminar~datos~titular|cascad",),
            ),
        },
    },
    "UY-BLOCKING-001": {
        "control": "tech_rights_blocking_review",
        "signal": False,
        "syn": (("under_review_flag", "review_notice_third_parties"), ("no_review_marker",), ("rectify_endpoint_used",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (r"en~revisi[oó]n|under~review",),
                (r"rectificaci[oó]n",),
            ),
        },
    },
    "UY-ADM-001": {
        "control": "tech_automated_decisions",
        "signal": True,
        "syn": (("human_review", "criteria_explained", "challenge_path"), ("no_human_review",), ("scoring_model",), ("sin_decisiones_automatizadas",)),
        "real": {
            "domain": _x(r"scoring|\.predecir\(|\.predict\(|decisi[oó]n~automatizada|automated~decision"),
            "pass_groups": (
                (r"revisi[oó]n~humana|human~review|intervenci[oó]n~humana",),
                (r"criterios|explicaci[oó]n",),
                (r"impugn",),
            ),
        },
    },
    "UY-CHANNEL-001": {
        "control": "tech_rights_channel",
        "signal": False,
        "syn": (("rights_form", "identity_check"), ("no_channel",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (r"solicitud~(de~)?derechos|derechos/solicitud|rights~request|\bdsar\b|data~subject~request|solicitud~arco",),
                (r"verificar~identidad|verify~identity|documento~(de~)?identidad",),
            ),
        },
    },
    "UY-ADS-001": {
        "control": "tech_advertising_opt_out",
        "signal": False,
        "syn": (("ads_opt_out", "suppression_list"), ("campaign_ignores_opt_out",), ("marketing_campaign",), ("sin_publicidad",)),
        "real": {
            "domain": _x(r"publicidad|marketing|newsletter|prospecci[oó]n|bolet[ií]n"),
            "pass_groups": (
                (r"\bbaja\b|unsubscribe|opt~out",),
                (r"lista~(de~)?(supresi[oó]n|bajas)|suppression~list|no~contactar",),
            ),
        },
    },
    "UY-RETENTION-001": {
        "control": "tech_retention_purge",
        "signal": False,
        "syn": (("retention_policy", "purge_job"), ("keep_forever",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (r"\bcron\b|scheduler|schedule\(|node-cron",),
                (r"purgar|eliminar~cuentas~inactivas|purge",),
            ),
        },
    },
    "UY-PBDESIGN-001": {
        "control": "tech_privacy_by_design_default",
        "signal": True,
        "syn": (("privacy_default_on", "pseudonymization"), ("public_by_default",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (r"perfil~p[uú]blico~por~defecto\s*[:=]\s*false|perfil~p[uú]blico\s*=\s*column\([^)\n]*default\s*=\s*false|perfilpublico\s+boolean\s+@default\(false\)",),
                (r"seudonimiz|pseudonymi",),
            ),
        },
    },
    "UY-IAM-001": {
        "control": "tech_iam_authn_authz",
        "signal": False,
        "syn": (("auth_required", "role_check"), ("admin_open",), ("admin_panel",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                _AUTH_STRICT,
                (r"roles?~required|requiere~rol|tiene~rol|has~role",),
            ),
            "fail_fn": _admin_route_without_auth,
        },
    },
    "UY-SECURITY-001": {
        "control": "tech_security_controls",
        "signal": True,
        "syn": (("auth_required", "encryption_on", "monitoring_on"), ("security_absent",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                _AUTH_STRICT,
                (r"storage~encrypted\s*[:=]\s*true|storageencrypted:\s*true|encrypt~at~rest\s*[:=]\s*true",),
                (r"monitoreo|monitoring|alertas|alerts|\bsiem\b|cloudwatch",),
            ),
            "fail_fn": _weak_encryption,
        },
    },
    "UY-LOGS-001": {
        "control": "tech_audit_logs",
        "signal": False,
        "syn": (("audit_log", "audit_retention"), ("no_audit_log",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (r"registro~(de~)?accesos?|registrar~acceso|audit~log",),
                (r"retention~in~days|retenci[oó]n~(de~)?(logs|auditor[ií]a)|(audit~)?log~retention",),
            ),
        },
    },
    "UY-EXFIL-001": {
        "control": "tech_anti_exfiltration",
        "signal": False,
        "syn": (("egress_allowlist", "export_auth"), ("bulk_dump_open",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (r"destinos~permitidos|allowed~destinations|egress~allowlist",),
                _AUTH_STRICT,
            ),
            "fail_fn": _dump_without_auth,
        },
    },
    "UY-CRYPTO-001": {
        "control": "tech_encryption_transit_rest",
        "signal": True,
        "syn": (("tls_on", "encryption_at_rest"), ("tls_disabled",), ("cedula_field",), ("sin_datos_personales",)),
        "real": {
            "pass_groups": (
                (r"database~ssl\s*[:=]\s*true|sslmode=require|ssl\s*:\s*\{|tls",),
                (r"encrypt~at~rest\s*[:=]\s*true|storage~encrypted\s*[:=]\s*true|storageencrypted:\s*true",),
            ),
            "fail_fn": _weak_encryption,
        },
    },
    "UY-BACKUP-001": {
        "control": "tech_digital_backups",
        "signal": False,
        "syn": (("backup_encrypted", "backup_retention"), ("backup_public",), ("backup_job",), ("sin_respaldos",)),
        "real": {
            "domain": _x(r"backup|respaldo|snapshot"),
            "pass_groups": (
                (r"backup~vault|respaldos?~cifrados?|backup~retention~period|backupretentionperiod",),
                (r"kms~key|kmskey",),
            ),
        },
    },
    "UY-PROCESSOR-001": {
        "control": "tech_processor_encargado",
        "signal": True,
        "syn": (("processor_registry", "processor_contract"), ("processor_unlisted",), ("vendor_sdk",), ("sin_encargados",)),
        "real": {
            "domain": _x(r"encargados?|proveedor|vendor|sendgrid|mailgun|twilio|stripe|mercadopago"),
            "pass_groups": (
                (r"encargado~de~tratamiento|data~processor",),
                (r"contrato~(de~)?encargo|data~processing~agreement|\bdpa\b",),
            ),
        },
    },
    "UY-CLOUD-001": {
        "control": "tech_outsourced_platforms",
        "signal": True,
        "syn": (("platform_inventory", "least_privilege"), ("platform_unscoped",), ("cloud_provider",), ("sin_plataformas_externas",)),
        "real": {
            "domain": _x(r"resource\s+\"aws_|awstemplateformatversion|aws::|google_|azurerm_"),
            "pass_groups": (
                (r"encargados\s*:|proveedores\s*:",),
                (r"permisos\s*:|least~privilege|m[ií]nimo~privilegio",),
            ),
        },
    },
    "UY-CESION-001": {
        "control": "tech_communication_cesion",
        "signal": True,
        "syn": (("cesion_consent", "recipient_identified"), ("cesion_unlogged",), ("third_party_share",), ("sin_comunicaciones",)),
        "real": {
            "domain": _x(r"ceder~datos|cesi[oó]n|compartir~con|share~with|cederdatos"),
            "pass_groups": (
                (r"tiene~consentimiento\(|has~consent\(",),
                (r"destinatario",),
            ),
        },
    },
    "UY-XFER-001": {
        "control": "tech_cross_border_transfer",
        "signal": True,
        "syn": (("transfer_mapped", "transfer_basis"), ("transfer_unmapped",), ("foreign_region",), ("sin_transferencias",)),
        "real": {
            "domain": _FOREIGN_REGION,
            "pass_groups": (
                (r"transferencias?~internacional|international~transfers?",),
                (r"cl[aá]usulas~(contractuales|modelo)|standard~contractual|adecuaci[oó]n|adequacy|autorizaci[oó]n~urcdp",),
            ),
        },
    },
    "UY-DISSOC-001": {
        "control": "tech_dissociation",
        "signal": False,
        "syn": (("dissociation_job", "salted_hash"), ("raw_dataset_published",), ("open_dataset",), ("sin_disociacion",)),
        "real": {
            "domain": _x(r"anonimiz|seudonimiz|pseudonymi|disociaci[oó]n|estad[ií]sticas"),
            "pass_groups": (
                (r"seudonimizar\w*\(|anonimizar\w*\(|pseudonymi[sz]e\w*\(|pseudonimizar\w*\(",),
                (r"\bsal\b|salt|hmac",),
            ),
        },
    },
    "UY-INCIDENT-001": {
        "control": "tech_incident_detect_escalate",
        "signal": False,
        "syn": (("incident_detect", "incident_escalation"), ("incident_unhandled",), ("incident_runbook",), ("sin_datos_personales",)),
        "real": {
            "domain": _INCIDENT,
            "pass_groups": (
                (r"detecci[oó]n|alertas|monitoreo",),
                (r"24 horas|24h|veinticuatro horas",),
                (r"escalamiento|avisa de inmediato|escalation",),
            ),
        },
    },
    "UY-STORAGE-001": {
        "control": "tech_db_storage_hardening",
        "signal": False,
        "syn": (("storage_private", "storage_encrypted_flag"), ("storage_public",), ("db_instance",), ("sin_almacenes",)),
        "real": {
            "domain": _x(r"aws_db_instance|aws_s3_bucket|aws::rds|aws::s3|bucket|database"),
            "pass_groups": (
                (r"publicly~accessible\s*[:=]\s*false|publiclyaccessible:\s*false",),
                (r"block~public|blockpublic",),
            ),
            "fail_fn": _open_storage,
        },
    },
    "UY-SECRETS-001": {
        "control": "tech_secrets_and_admin_separation",
        "signal": False,
        "syn": (("secrets_from_env", "admin_separated"), ("secret_in_code",), ("api_client",), ("sin_secretos",)),
        "real": {
            "pass_groups": (
                (r"os\.environ\[|process\.env\.|secrets~manager|getenv\(",),
                (r"roles?~required|requiere~rol",),
            ),
            "fail_fn": _hardcoded_secret,
        },
    },
    "UY-DPIA-001": {
        "control": "tech_dpia_trigger_signals",
        "signal": True,
        "syn": (("dpia_trigger_mapped", "dpia_record"), ("dpia_missing",), ("scoring_model",), ("sin_supuestos_eipd",)),
        "real": {
            "domain": _BIOMETRIC + _x(r"scoring|\.predecir\(|\.predict\(") + _MINORS,
            "pass_groups": (
                (r"evaluaci[oó]n~de~impacto|\beipd\b|\bdpia\b",),
                (r"realizada|completed",),
            ),
        },
    },
    "UY-CREDIT-001": {
        "control": "tech_commercial_credit_data",
        "signal": False,
        "syn": (("credit_expiry_5y", "credit_single_renewal"), ("credit_kept_forever",), ("credit_bureau_feed",), ("sin_datos_crediticios",)),
        "real": {
            "domain": _CREDIT,
            "pass_groups": (
                (r"5\s*\*\s*365|cinco~a[nñ]os|1825",),
                (r"renovad",),
            ),
        },
    },
    "UY-BREACH-001": {
        "control": "tech_breach_report_signals",
        "signal": False,
        "syn": (("incident_record_fields", "subjects_notified", "detailed_report"), ("no_incident_record",), ("incident_runbook",), ("sin_datos_personales",)),
        "real": {
            "domain": _INCIDENT,
            "pass_groups": (
                (r"registro~del~incidente|registrarincidente|registrar~incidente",),
                (r"titulares~afectados",),
                (r"informe~pormenorizado",),
            ),
        },
    },
    "UY-MINORS-001": {
        "control": "tech_minors_digital",
        "signal": False,
        "syn": (("age_check", "no_minor_profiling"), ("minor_profiling_on",), ("minor_accounts",), ("sin_menores",)),
        "real": {
            "domain": _MINORS,
            "pass_groups": (
                (r"verificar~edad|verify~age|age~(gate|verification|assurance)|calcular~edad",),
                (
                    r"perfilado~(de~)?menores\s*[:=]\s*false|perfilar~menores\s*:\s*false|"
                    r"profiling~minors?\s*[:=]\s*false|behavioral~ads~minors?\s*[:=]\s*false",
                ),
            ),
            "fail": (
                r"perfilado~(de~)?menores\s*[:=]\s*true|perfilar~menores\s*:\s*true|"
                r"profiling~minors?\s*[:=]\s*true|publicidad~personalizada~menores\s*[:=]\s*true",
            ),
        },
    },
    "UY-WEBINDEX-001": {
        "control": "tech_web_anti_indexing",
        "signal": True,
        "syn": (("robots_disallow", "noindex_header"), ("pages_indexable",), ("public_profile_pages",), ("sin_publicacion_web",)),
        "real": {
            "domain": _x(r"robots\.txt|user-agent:|x-robots-tag|perfiles~p[uú]blicos"),
            "pass_groups": (
                (r"disallow:",),
                (r"x-robots-tag|noindex",),
            ),
        },
    },
}

SIGNAL_ONLY = frozenset(cid for cid, spec in CHECKS.items() if spec["signal"])


def _synthetic_detector(spec: dict[str, Any]) -> Detector:
    pass_all, fail_any, domain_any, na_any = spec["syn"]
    signal_only = spec["signal"]

    def detect(files: Files) -> dict[str, Any]:
        low = _low(files)
        if _any(low, *na_any):
            return _verdict("not_applicable", "domain not active")
        if _has(low, *pass_all):
            return _verdict("pass", "control markers present")
        if signal_only:
            return _verdict("requires_review", "signal only; not an auto gap")
        if _any(low, *fail_any) and _any(low, *domain_any):
            return _verdict("fail", "demonstrable control absence in active domain")
        return _verdict("requires_review", "control inconclusive")

    return detect


def _synthetic_fixtures(spec: dict[str, Any]) -> dict[str, Files]:
    pass_all, fail_any, domain_any, na_any = spec["syn"]
    name = "app.py"
    return {
        "positive": {name: "\n".join(f"{m} = True" for m in (domain_any[0], *pass_all)) + "\n"},
        "negative": {name: "\n".join(f"{m} = True" for m in (domain_any[0], *fail_any)) + "\n"},
        "edge": {name: f"{na_any[0]} = True\n"},
    }


def _with_real(base: Detector, real: dict[str, Any] | None, *, signal_only: bool) -> Detector:
    """Layer realistic-identifier patterns over a synthetic-marker detector.

    For signal-only checks an anti-pattern lowers the verdict to requires_review
    instead of fail.
    """
    if not real:
        return base
    domain = _x(*real.get("domain", _PII))
    pass_groups = tuple(_x(*group) for group in real.get("pass_groups", ()))
    fail_patterns = _x(*real.get("fail", ()))
    fail_fn = real.get("fail_fn")

    def detect(files: Files) -> dict[str, Any]:
        result = base(files)
        if result["verdict"] != "requires_review":
            return result
        low = _low(files)
        if not _re_any(domain, low):
            return result
        passed = bool(pass_groups) and all(_re_any(group, low) for group in pass_groups)
        failed = _re_any(fail_patterns, low) or bool(fail_fn and fail_fn(low))
        if failed and (passed or signal_only):
            return _verdict("requires_review", "anti-pattern signal; human review")
        if failed:
            return _verdict("fail", "explicit anti-pattern in active domain")
        if passed:
            return _verdict("pass", "control patterns present")
        return result

    return detect


DETECTORS: dict[str, Detector] = {}
FIXTURES: dict[str, dict[str, Files]] = {}
CONTROL_BY_CHECK: dict[str, str] = {}
for _cid, _spec in CHECKS.items():
    DETECTORS[_cid] = _with_real(_synthetic_detector(_spec), _spec.get("real"), signal_only=_spec["signal"])
    FIXTURES[_cid] = _synthetic_fixtures(_spec)
    CONTROL_BY_CHECK[_cid] = _spec["control"]


def expected_for(check_id: str, case: str) -> set[str]:
    if case == "positive":
        return {"pass"}
    if case == "negative":
        if check_id in SIGNAL_ONLY:
            return {"requires_review"}
        return {"fail"}
    return {"not_applicable"}


def run_case(check_id: str, case: str) -> dict[str, Any]:
    result = DETECTORS[check_id](FIXTURES[check_id][case])
    allowed = expected_for(check_id, case)
    return {
        "check_id": check_id,
        "case": case,
        "verdict": result["verdict"],
        "reason": result["reason"],
        "allowed": sorted(allowed),
        "ok": result["verdict"] in allowed,
    }


def run_all(check_ids: list[str] | None = None) -> dict[str, Any]:
    ids = check_ids or sorted(DETECTORS)
    rows = []
    failed = []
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
