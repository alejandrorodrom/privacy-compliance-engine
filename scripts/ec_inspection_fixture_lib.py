#!/usr/bin/env python3
"""EC-* inspection detectors (Ecuador: LOPDP, Reglamento 904, normas SPDP).

Each detector reads a bounded `{path: text}` sample and returns
`{"verdict", "reason", "evidence"}` with verdict in
pass / fail / requires_review / not_applicable. Evidence carries only paths,
rule labels and identifier names (variable / identity names) — never matched
literals, secret values or personal data. Paths that look like secret stores
(`.env*`, keys, credentials) are dropped before any read of their content.

Three modes, taken from each check's finding_policy in ec-lopdp.json:
  decisive — may `fail`, but only on an explicit anti-pattern (never on absence).
  signal   — never `fail`: the module forbids an automatic gap, or the failure
             condition can only be shown by absence in a bounded sample.
  ceiling  — never decides (`requires_review` / `not_applicable` only).

Neutral code (domain not visible) always yields `requires_review`. A passing
suite does not certify a product, does not change review_status and never
marks scanner coverage as verified.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable

Files = dict[str, str]
Detector = Callable[[Files], dict[str, Any]]
Hit = tuple[str, "str | None"]

_SECRET_PATH = re.compile(
    r"(?i)(^|/)\.env($|\.)|\.pem$|\.key$|(^|/)id_rsa|(^|/)credentials|"
    r"(^|/)secrets?\.(json|ya?ml|toml)$|\.p12$|\.pfx$|(^|/)service[_-]?account[^/]*\.json$"
)
_AUX_PATH = re.compile(
    r"(?i)(^|/)(tests?|__tests__|spec|specs|fixtures?|testdata|ejemplos?|examples?)/|"
    r"(^|/)test_[^/]*$|_test\.[a-z]+$|\.(test|spec)\.[a-z]+$"
)

# --- shared vocab (lowercased corpus) -------------------------------------

PII = (
    r"c[eé]dula|correo|\be_?mail|tel[eé]fono|celular|\bphone|nombres?_complet|full_name|"
    r"direcci[oó]n|fecha_nacimiento|pasaporte|\bruc\b"
)
SENSITIVE = (
    r"religion|orientacion_sexual|diagnostic|historia_clinica|\bsalud\b|etnia|origen_etnico|"
    r"afiliacion_(politica|sindical)|biometr|huella|dato_genetico|discapacidad"
)
AUTH = (
    r"login_required|jwt_required|requiere_sesion|requires_auth|auth_required|@authenticated|"
    r"isauthenticated|depends\(\s*(get_current|usuario_actual|obtener_usuario)|"
    r"passport\.authenticate|permission_classes|roles_required|require_role|verificar_token|"
    r"requireauth|authmiddleware"
)
_AUTHISH = AUTH + (
    r"|current_user|usuario_actual|authoriz|authenticat|depends\(|ensure_?auth|isloggedin|"
    r"verify_?jwt|check_?jwt|requireuser"
)
UPDATE_ROUTE = (
    r"@\w+\.(put|patch)\(|\.(put|patch)\(\s*[\"']/|methods=\[[^\]\n]*(put|patch)|"
    r"def\s+(actualizar|editar|corregir|rectificar|update)_\w*(perfil|usuario|cliente|datos|titular|profile)"
)
# Affirmative encryption only: a bare "encrypt" would match `storage_encrypted = false`.
ENCRYPTED = (
    r"\bkms\b|kms_key|(storage_)?encrypted\s*[:=]\s*true|encrypt_at_rest|encrypt\(|cifrad[oa]|"
    r"pgcrypto|sse_algorithm|server_side_encryption"
)
VALIDATION = (
    r"pydantic|basemodel|emailstr|\bzod\b|joi\.|marshmallow|validar_(cedula|correo|telefono)|"
    r"field_validator|validator\(|re\.fullmatch"
)


@dataclass(frozen=True)
class Rule:
    mode: str
    domain: tuple[tuple[str, ...], ...]
    controls: tuple[tuple[str, ...], ...] = ()
    control_fn: Callable[[Files], bool] | None = None
    anti: tuple[str, ...] = ()
    anti_fn: Callable[[Files], list[Hit]] | None = None
    cap: tuple[str, ...] = ()
    cap_fn: Callable[[Files], list[str]] | None = None
    na: tuple[str, ...] = ()
    anti_before_cap: bool = False
    # Control groups describe one flow: all must match inside the same file.
    same_file: bool = False


class _Corpus:
    def __init__(self, files: Files) -> None:
        self.secret_paths = sorted(p for p in files if _SECRET_PATH.search(p))
        kept = {p: f"{p}\n{t}".lower() for p, t in files.items() if p not in self.secret_paths}
        self.product = {p: t for p, t in kept.items() if not _AUX_PATH.search(p)}
        self.aux = {p: t for p, t in kept.items() if _AUX_PATH.search(p)}
        self.every = kept

    @staticmethod
    def hits(patterns: tuple[str, ...], scope: Files) -> list[str]:
        if not patterns:
            return []
        rx = [re.compile(p, re.M) for p in patterns]
        return sorted(path for path, text in scope.items() if any(r.search(text) for r in rx))


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.M)


def _any(pattern: str, files: Files) -> bool:
    r = _rx(pattern)
    return any(r.search(t) for t in files.values())


def _paths(pattern: str, files: Files) -> list[str]:
    r = _rx(pattern)
    return sorted(p for p, t in files.items() if r.search(t))


def _lines_with_both(a: str, b: str, files: Files) -> list[str]:
    ra, rb = _rx(a), _rx(b)
    return sorted(
        p for p, t in files.items() if any(ra.search(ln) and rb.search(ln) for ln in t.splitlines())
    )


_BLOCK_HEAD = re.compile(
    r'^\s*(resource|data|module|service|job)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{', re.M
)


def _blocks(text: str) -> list[tuple[str, str]]:
    """(name, body) for HCL-like blocks and YAML documents."""
    out: list[tuple[str, str]] = []
    heads = list(_BLOCK_HEAD.finditer(text))
    for i, m in enumerate(heads):
        end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
        out.append(((m.group(3) or m.group(2)), text[m.end() : end]))
    if not heads and re.search(r"^\s*kind\s*:", text, re.M):
        for doc in re.split(r"^---\s*$", text, flags=re.M):
            name = re.search(r"^\s*name\s*:\s*([a-z0-9_.\-]+)", doc, re.M)
            if name:
                out.append((name.group(1), doc))
    return out


# --- per-check helpers (presence tests only; matched text is never returned) --


def _iam_open_routes(files: Files) -> list[Hit]:
    route = _rx(
        r"""@\w+\.(get|route)\(\s*["']/(api/)?(v\d+/)?(usuarios|clientes|users|titulares|pacientes|admin)\b|"""
        r"""\b(app|router)\.get\(\s*["']/(api/)?(v\d+/)?(usuarios|clientes|users|titulares|pacientes|admin)\b"""
    )
    auth = _rx(_AUTHISH)
    return [(p, None) for p, t in files.items() if route.search(t) and not auth.search(t)]


def _iam_owner_check(files: Files) -> bool:
    return _any(
        r"propietario|owner_id|es_dueno|(current_user|usuario_actual)\.id\s*[!=]=|"
        r"!=\s*(current_user|usuario_actual)\.id|abort\(403\)|forbidden|has_permission|"
        r"roles_required|require_role|verificar_propiedad",
        files,
    )


_PII_BUCKET = re.compile(
    r"factur|client|usuari|export|respald|backup|document|cedula|titular|perfil|receta|paciente|carga"
)
_PUBLIC_ACL = re.compile(r'acl\s*=\s*"public-read|allusers|block_public_acls\s*=\s*false')


def _storage_anti(files: Files) -> list[Hit]:
    hits: list[Hit] = []
    for path, text in files.items():
        for name, body in _blocks(text):
            if re.search(r"publicly_accessible\s*=\s*true", body):
                hits.append((path, name))
            elif any(
                re.search(r"0\.0\.0\.0/0", ing) and re.search(r"\b(5432|3306|27017|6379|1433)\b", ing)
                for ing in re.findall(r"ingress\s*\{[^}]*\}", body)
            ):
                hits.append((path, name))
            elif _PUBLIC_ACL.search(body) and _PII_BUCKET.search(name):
                hits.append((path, name))
    return hits


def _storage_cap(files: Files) -> list[str]:
    return sorted(
        {
            path
            for path, text in files.items()
            for name, body in _blocks(text)
            if _PUBLIC_ACL.search(body) and not _PII_BUCKET.search(name)
        }
    )


def _backup_anti(files: Files) -> list[Hit]:
    return [
        (path, name)
        for path, text in files.items()
        for name, body in _blocks(text)
        if re.search(r"backup|respald|volcado|snapshot", name + body) and _PUBLIC_ACL.search(body)
    ]


_CONN = _rx(
    r"""(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[a-z0-9_.\-]+:"""
    r"""(?!\$\{|<|\{\{|\*+@|password@|contrase[nñ]a@|changeme|xxx|your)[^@\s/"'$]{3,}@"""
)
_ASSIGNED = re.compile(r"^\s*([a-z_][a-z0-9_]*)\s*[:=]")


def _exfil_anti(files: Files) -> list[Hit]:
    hits: list[Hit] = []
    for path, text in files.items():
        for line in text.splitlines():
            if _CONN.search(line):
                name = _ASSIGNED.match(line)
                hits.append((path, name.group(1) if name else None))
    return hits


_ID_RE = re.compile(
    r'(?:identity|identidad|service_account(?:_name)?|serviceaccountname|iam_role|credencial|'
    r'db_user|usuario_bd)\s*[:=]\s*"?([a-z0-9_.\-]+)"?|'
    r"(?<![a-z_])(?:task_role_arn|role_arn|role)\s*=\s*aws_iam_role\.([a-z0-9_]+)"
)
_BULK_UNIT = re.compile(r"export|admin|panel|report|masiv|batch|etl|interno|backoffice")
_PUBLIC_UNIT = re.compile(r"public|web|frontend|formulario|registro|signup|api")


def _identity_units(files: Files) -> tuple[dict[str, set[str]], dict[str, set[str]], dict[str, str]]:
    public: dict[str, set[str]] = {}
    bulk: dict[str, set[str]] = {}
    where: dict[str, str] = {}
    for path, text in files.items():
        for name, body in _blocks(text):
            ids = {a or b for a, b in _ID_RE.findall(body) if a or b}
            if not ids:
                continue
            where[name] = path
            if _BULK_UNIT.search(name):
                bulk[name] = ids
            elif _PUBLIC_UNIT.search(name):
                public[name] = ids
    return public, bulk, where


def _secrets_anti(files: Files) -> list[Hit]:
    public, bulk, where = _identity_units(files)
    hits: list[Hit] = []
    for pname, pids in public.items():
        for bname, bids in bulk.items():
            for shared in sorted(pids & bids):
                hits.append((where[pname], shared))
                hits.append((where[bname], shared))
    return hits


def _secrets_separated(files: Files) -> bool:
    public, bulk, _ = _identity_units(files)
    if not public or not bulk:
        return False
    pub = set().union(*public.values())
    blk = set().union(*bulk.values())
    return not (pub & blk)


_OPTOUT_LIST = r"lista_bajas|bajas_marketing|marketing_optout|\boptouts?\b|desuscrit|lista_exclusion|no_contactar"
_CAMPAIGN_SEND = (
    r"(enviar|send)\w*[^\n]*(campa[nñ]a|newsletter|promocion|boletin)|"
    r"(campa[nñ]a|newsletter|promocion|boletin)\w*[^\n]*(enviar|send)"
)


def _marketing_anti(files: Files) -> list[Hit]:
    if not _any(_OPTOUT_LIST, files):
        return []
    send = _rx(_CAMPAIGN_SEND)
    respects = _rx(r"baja|optout|opt_?out|opt_?in|exclu|unsubscrib|desuscri|no_contactar|suscrit|consent|acepta_")
    return [(p, None) for p, t in files.items() if send.search(t) and not respects.search(t)]


def _marketing_cap(files: Files) -> list[str]:
    conf = _rx(r"confirmaci[oó]n_?(de_)?(compra|pedido)|order_confirmation|correo_de_confirmacion")
    promo = _rx(r"promo|descuento|oferta|cup[oó]n")
    return sorted(p for p, t in files.items() if conf.search(t) and promo.search(t))


_CACHE_NOEXP = (
    r"(cache|redis|cach[eé]|replica)\w*\.(set|setex|put|guardar)\([^\n]*(usuario|cliente|perfil|titular|paciente)"
    r"[^\n]*(timeout\s*=\s*none|ttl\s*=\s*none|ex\s*=\s*none|expira\w*\s*=\s*none)|nunca_expira|sin_expiracion"
)


def _quality_anti(files: Files) -> list[Hit]:
    if _any(UPDATE_ROUTE, files):
        return []
    return [(p, None) for p in _paths(_CACHE_NOEXP, files)]


_ERASE_ROUTE = (
    r"@\w+\.delete\(|\.delete\(\s*[\"']/|"
    r"def\s+(eliminar|suprimir|borrar|anonimizar|delete|erase)_\w*(usuario|cuenta|titular|cliente|datos|perfil|user|account)|"
    r"eliminar_titular|supresion_"
)


def _erase_anti(files: Files) -> list[Hit]:
    if _any(_ERASE_ROUTE, files):
        return []
    restrict = r"on\s+delete\s+restrict|on_delete\s*=\s*models\.protect|ondelete\s*=\s*[\"']restrict"
    return [(p, None) for p in _paths(restrict, files)]


_STRUCTURED = r"jsonify\(|application/json|json\.dumps|\.to_csv|csv\.writer|text/csv|response_model"


def _portability_anti(files: Files) -> list[Hit]:
    pdf = (
        r"(export|reporte|descarg|cuenta|estado)\w*[^\n]*\.pdf|render_pdf|weasyprint|reportlab|"
        r"application/pdf|wkhtmltopdf|pdfkit"
    )
    if _any(_STRUCTURED, files):
        return []
    return [(p, None) for p in _paths(pdf, files)]


_AUTODEC_HUMAN = r"revisi[oó]n_?humana|revisi[oó]n humana|human_review|solicitar_revision|impugnar|apelar"


def _autodec_anti(files: Files) -> list[Hit]:
    if _any(_AUTODEC_HUMAN, files) or _any(r"decisi[oó]n(es)?[_ ]automatizada|automated[_ ]decision", files):
        return []
    thresh = _rx(r"(score|puntaje|puntuacion)\w*\s*[<>]=?\s*\d")
    reject = _rx(r"rechaz|deneg|reject|deny|negad")
    app = _rx(r"credito|prestamo|solicitud|empleo|seguro|financiamiento|plazos")
    return [
        (p, None) for p, t in files.items() if thresh.search(t) and reject.search(t) and app.search(t)
    ]


_CONSENT_RECIP = r"consentimiento_por_destinatario|consentimiento_(aliado|tercero|destinatario)"


def _transfer_anti(files: Files) -> list[Hit]:
    if _any(_CONSENT_RECIP, files):
        return []
    ad = r"fbq\(|meta_pixel|gtag\(|google_ads|adwords|ttq\.|tiktok_pixel|criteo|facebook\w*\.track"
    return [(p, None) for p in _lines_with_both(ad, r"c[eé]dula|correo|\bemail|\bem\s*:|tel[eé]fono", files)]


_CONTRACT = r"contrato|\bdpa\b|acuerdo_de_encargo"


def _processor_anti(files: Files) -> list[Hit]:
    if _any(_CONTRACT, files):
        return []
    broad = (
        r"grant\s+(select|all)[^;\n]*(all\s+tables|\*|clientes)[^;\n]*\bto\s+\w*(proveedor|vendor|analitica|externo|tercero)\w*"
    )
    hits = [(p, None) for p in _paths(broad, files)]
    star = _rx(r"\"action\"\s*:\s*\"(\*|s3:\*|rds:\*|dynamodb:\*)\"")
    vendor = _rx(r"proveedor|vendor|externo")
    hits += [(p, None) for p, t in files.items() if star.search(t) and vendor.search(t)]
    return hits


def _outsource_anti(files: Files) -> list[Hit]:
    no_export = _paths(r"(exportacion|export|exportar)\w*\s*[:=]\s*(false|[\"']?(deshabilitad|disabled|no)\b)", files)
    full = _paths(r"(acceso_proveedor|provider_access|vendor_access)\w*\s*[:=]\s*[\"']?(total|full|irrestricto|admin)", files)
    return [(p, None) for p in sorted(set(no_export) | set(full))] if no_export and full else []


_SEUD = r"seudonim\w*|pseudonym\w*|token_titular"
_IDENT = r"c[eé]dula|documento_identidad|numero_identificacion"
_REID_LOG = r"reidentificaci[oó]n\w*[^\n]*(log|registr|audit)|registrar_reidentificacion|log_reidentificacion"


def _anonymize_anti(files: Files) -> list[Hit]:
    if _any(_REID_LOG, files):
        return []
    seud, ident = _rx(_SEUD), _rx(_IDENT)
    hits: list[Hit] = []
    for path, text in files.items():
        tables = [
            t
            for t in re.findall(r"create\s+table[^;]*?\);", text, re.S)
            if not re.search(r"create\s+table\s+\S*(correspondencia|boveda|vault|mapping)", t)
        ]
        lists = re.findall(r"\[[^\]\n]*\]", text)
        quoted = [
            l
            for l in lists
            if re.search(r"[\"'](seudonim|pseudonym|token_titular)", l) and l.count(",") >= 2
        ]
        if any(seud.search(b) and ident.search(b) for b in tables) or any(ident.search(l) for l in quoted):
            hits.append((path, None))
    return hits


def _anonymize_cap(files: Files) -> list[str]:
    return sorted(
        p
        for p, t in files.items()
        if re.search(r"\banon_\w+", t) and re.search(r"codigo_postal|\bedad\b|fecha_nacimiento", t)
    )


_HEALTH = r"historia_clinica|diagnostic|paciente|receta|\bsalud\b|tratamiento_medico|enfermedad"


def _health_egress(files: Files) -> list[str]:
    return _lines_with_both(
        r"requests\.post|httpx\.post|fetch\(|axios\.post|webhook|enviar_a_\w+\(|sdk\.\w+\(", _HEALTH, files
    )


def _suspend_cap(files: Files) -> list[str]:
    if not _any(r"tratamiento_suspendido|suspension_tratamiento|processing_suspended|limitacion_tratamiento", files):
        return []
    sync = _paths(r"sendgrid|mailchimp|hubspot|encargado", files)
    if not sync:
        return []
    if _any(r"(suspen|limitacion|bloqueo)\w*[^\n]*(evento|event|webhook|notificar|propagar|encargado)", files):
        return []
    return sync


def _legitimacy_cap(files: Files) -> list[str]:
    li = _paths(r"inter[eé]s_?leg[ií]timo|legitimate_interest", files)
    other = _any(r"[\"'](consentimiento|contrato|obligacion_legal|ejecucion_contrato)[\"']", files)
    return li if li and not other else []


def _consent_cap(files: Files) -> list[str]:
    cmp_ = _paths(r"onetrust|cookiebot|didomi|usercentrics|cookieyes|quantcast", files)
    own = _any(r"__tablename__\s*=\s*[\"']consentimientos?|create\s+table\s+\w*consent", files)
    return cmp_ if cmp_ and not own else []


# --- rules ----------------------------------------------------------------

_RULES: dict[str, Rule] = {
    "EC-INVENTORY-001": Rule(
        mode="signal",
        domain=((PII + "|" + SENSITIVE,),),
        controls=(
            (
                r"create\s+table|column\(|models\.\w+field|@column|^\s*model\s+\w+\s*\{|mapped\[|"
                r"inventario_de_datos|mapa_de_datos|registro_de_actividades",
            ),
        ),
    ),
    "EC-LEGITIMACY-001": Rule(
        mode="signal",
        domain=((PII,),),
        controls=(
            (r"base_(legal|juridica|de_legitimacion)|legal_basis|lawful_basis|fundamento_legal",),
            (r"consentimiento|contrato|obligacion_legal|ejecucion_contrato",),
        ),
        cap_fn=_legitimacy_cap,
    ),
    "EC-CONSENT-001": Rule(
        mode="decisive",
        domain=((r"consentimiento|consent|acepto|autorizo|checkbox|casilla",),),
        controls=(
            (
                r"__tablename__\s*=\s*[\"']consentimientos?|create\s+table\s+\w*consent|"
                r"class\s+consentimiento\w*\(",
            ),
            (r"finalidad|purpose",),
            (r"version_(texto|aviso|politica)|policy_version|otorgado_en|granted_at|fecha_otorgamiento",),
        ),
        anti=(
            r"<input(?=[^>\n]*checkbox)(?=[^>\n]*(consent|acepto|acepta|marketing|publicidad|promocion|boletin|newsletter|terminos|privacidad|tratamiento))[^>\n]*\bchecked\b(?!\s*=\s*\{?\s*false)",
            r"<input(?=[^>\n]*(consent|acepta|marketing|publicidad|promocion|boletin|newsletter))[^>\n]*defaultchecked(?!\s*=\s*\{\s*false)",
            r"(consentimiento|acepta_\w+|consent\w*)\s*=\s*column\([^)\n]*default\s*=\s*true",
        ),
        cap_fn=_consent_cap,
    ),
    "EC-REVOKE-001": Rule(
        mode="signal",
        domain=((r"consentimiento|consent",),),
        controls=(
            (r"revocar|revocaci[oó]n|retirar_consentimiento|retiro_consentimiento|withdraw_consent|revoke",),
            (
                r"consent(imiento)?[._]revoca\w*|revocado_en|revoked_at|detener_tratamiento|"
                r"suspender_(envios|tratamiento)|stop_processing",
            ),
        ),
    ),
    "EC-SPECIALCAT-001": Rule(
        mode="decisive",
        domain=((SENSITIVE,),),
        controls=(
            (
                r"grant\s+select[^;\n]*\bto\s+(rol_)?(clinico|medico|auditor|dpo|farmaceutico)|"
                r"roles?_(restringido|autorizado)s?|roles_required|require_role|row\s+level\s+security|"
                r"acceso_restringido|allowed_roles",
            ),
            (r"consentimiento_(explicito|expreso)|explicit_consent",),
        ),
        anti=(
            r"grant\s+select[^;\n]*(religion|orientacion|diagnost|historia_clinica|salud|etnia)[^;\n]*\bto\s+(public|soporte|support|marketing|ventas|todos)\b",
            r"\b(soporte|support|marketing|ventas|public)\s*:\s*\[[^\]\n]*(religion|orientacion|diagnost|historia_clinica|etnia)",
        ),
    ),
    "EC-PURPOSE-001": Rule(
        mode="decisive",
        domain=((PII,),),
        controls=(
            (r"finalidad(es)?(_\w+)?\s*[:=\[(]|finalidades_permitidas|allowed_purposes|purpose\s*[:=]",),
            (
                r"(verificar|validar|exigir|check|require)_finalidad|finalidad\s+(not\s+)?in\b|"
                r"if\s+[^\n]*finalidad|purpose\s+in\b",
            ),
        ),
        anti=(
            r"(registr|signup)\w*[^\n]*(audiencia|audience|retarget|remarketing)",
            r"(audiencia|audience|retarget|remarketing)\w*[^\n]*(registr|signup)",
        ),
    ),
    "EC-MINIMIZE-001": Rule(
        mode="decisive",
        domain=((PII,),),
        controls=((r"enmascar\w*|mask_\w+|redact\w*|ofuscar\w*|seudonimiz\w*|hash_(correo|email)|truncar_\w+",),),
        anti=(
            r"(log(ger|ging)?)\.(info|debug|warning|error)\([^\n]*(request\.(json|get_json|body|data|form)\b|req\.body|c[eé]dula|tel[eé]fono|celular|\busuario\)|\buser\))",
            r"console\.log\([^\n]*(req\.body|c[eé]dula|tel[eé]fono|usuario\))",
            r"print\([^\n]*(request\.(json|get_json|data)|c[eé]dula|tel[eé]fono)",
            r"(track|identify|capture)\([^\n]*(\*\*usuario|usuario\.__dict__|asdict\(usuario\)|\.\.\.usuario|user\.to_dict)",
            r"(boletin|newsletter)[\s\S]{0,400}name=[\"']c[eé]dula",
        ),
    ),
    "EC-QUALITY-001": Rule(
        mode="decisive",
        domain=((PII,),),
        controls=((VALIDATION,), (UPDATE_ROUTE,)),
        anti_fn=_quality_anti,
        cap=(r"solo_lectura|read_?only|inmutable|libro_(contable|mayor)",),
    ),
    "EC-NOTICE-001": Rule(
        mode="signal",
        domain=((r"<form|request\.form|req\.body|formulario|onsubmit|handlesubmit",), (PII,)),
        controls=(
            (r"pol[ií]tica[-_ ]de[-_ ](privacidad|protecci[oó]n|tratamiento)|aviso[-_ ]de[-_ ]privacidad|privacy[-_ ]?(policy|notice)",),
            (r"finalidad|para qu[eé] usamos|\bfines\b",),
            (r"responsable|delegad[oa]|\bdpo\b",),
        ),
    ),
    "EC-ACCESS-001": Rule(
        mode="signal",
        domain=((PII,),),
        controls=(
            (
                r"mis[-_]datos|descargar[-_]mis|/me/(datos|export)|derecho[-_]de[-_]acceso|"
                r"solicitud(es)?[-_]de[-_]acceso|access[-_]request|exportar_datos",
            ),
            (AUTH + r"|current_user|usuario_actual|verificar_identidad",),
        ),
        cap=(r"datos_de_terceros|terceros_mezclados|registro_compartido|cotitular",),
        same_file=True,
    ),
    "EC-RECTIFY-001": Rule(
        mode="signal",
        domain=((PII,),),
        controls=(
            (UPDATE_ROUTE,),
            (r"historial_cambios|auditoria|audit_log|bitacora|registro_de_cambios|cambios_perfil",),
        ),
        cap=(r"nombre_legal[^\n]*(bloquead|locked|verificad)|(bloquead|locked)[^\n]*nombre_legal",),
    ),
    "EC-ERASE-001": Rule(
        mode="decisive",
        domain=((PII,),),
        controls=(
            (_ERASE_ROUTE,),
            (r"cascade|anonimiz\w*|purg\w*|hard_delete|encolar_purga",),
        ),
        anti_fn=_erase_anti,
        same_file=True,
    ),
    "EC-OPPOSE-001": Rule(
        mode="signal",
        domain=((r"perfilamiento|perfilado|scoring|segmentaci[oó]n|puntaje|inter[eé]s_?leg[ií]timo|profil",),),
        controls=(
            (r"oposici[oó]n|lista_exclusion|exclusiones|opt_?out|se_opuso|objecion",),
            (
                r"if\s+[^\n]*(oposicion|exclu|opt_?out|se_opuso)|not\s+in\s+\w*(exclu|oposic|optout)|"
                r"where\s+[^\n]*(oposicion|exclu|optout)|filter\([^\n]*(oposicion|exclu|optout)|\.exclude\(",
            ),
        ),
        cap=(r"mandato_legal|fuente_publica|fuente_de_acceso_publico",),
    ),
    "EC-PORTABILITY-001": Rule(
        mode="decisive",
        domain=((PII,), (r"export|descarg|portabilidad|reporte|mis[-_]datos",)),
        controls=(
            (r"portabilidad|exportar_datos|export_\w+|mis[-_]datos|descargar",),
            (_STRUCTURED,),
        ),
        anti_fn=_portability_anti,
        cap=(
            r"(export|portab|descarg)\w*[^\n]*(puntaje|puntuacion|score|inferid)|"
            r"(puntaje|puntuacion|score|inferid)\w*[^\n]*(export|portab|descarg)",
        ),
        same_file=True,
    ),
    "EC-SUSPEND-001": Rule(
        mode="signal",
        domain=((PII,),),
        controls=(
            (
                r"tratamiento_suspendido|suspension_tratamiento|suspender_tratamiento|processing_suspended|"
                r"limitacion_tratamiento|restrict_processing|bloqueo_tratamiento",
            ),
            (
                r"\b(if|where|filter|and|not)\b[^\n]*(suspendid|suspension_tratamiento|processing_suspended|limitacion_tratamiento|bloqueo_tratamiento)|"
                r"dato_impugnado|data_disputed",
            ),
        ),
        cap_fn=_suspend_cap,
    ),
    "EC-AUTODEC-001": Rule(
        mode="decisive",
        domain=((r"score|puntaje|scoring|modelo_|predict|aprobacion_automatica|decisi[oó]n_automatizada|recomend|clasificador",),),
        controls=(
            (r"decisi[oó]n(es)?[_ ]automatizada|automated[_ ]decision",),
            (_AUTODEC_HUMAN,),
            (r"criterios|explicaci[oó]n|explicar|motivos_decision|explain",),
        ),
        anti_fn=_autodec_anti,
    ),
    "EC-CHANNEL-001": Rule(
        mode="signal",
        domain=((PII,),),
        controls=(
            (
                r"(privacidad|datospersonales|dpo|delegado|protecciondatos)@|formulario[-_ ]de[-_ ]derechos|"
                r"ejercicio[-_ ]de[-_ ]derechos|solicitudes?[-_ ]de[-_ ]derechos|derechos[-_ ]del[-_ ]titular|/derechos",
            ),
            (
                r"__tablename__\s*=\s*[\"']solicitudes|create\s+table\s+solicitudes|solicitud\w*\.(estado|respuesta)|"
                r"acuse(_de_recibo)?|numero_de_tramite|estado_solicitud",
            ),
        ),
    ),
    "EC-RETENTION-001": Rule(
        mode="decisive",
        domain=((PII,),),
        controls=(
            (r"retenci[oó]n|plazo_conservacion|\bttl\b|expira\w*|lifecycle|older_than|max_age|dias_retencion|expiration",),
            (r"purg\w*|depura\w*|delete_where|eliminar_vencidos|\bcron\b|schedule|celery|expiration\s*\{|apscheduler",),
        ),
        anti=(
            r"^\s*(retencion|conservacion|plazo_conservacion)\w*\s*[:=]\s*(none|null|-1\b|[\"']?(indefinid|infinit|forever|siempre))",
            r"\bttl\w*\s*[:=]\s*[\"']?(indefinid|infinit|forever)",
            r"conservar_indefinidamente|never_expire|sin_vencimiento",
        ),
    ),
    "EC-PBD-001": Rule(
        mode="decisive",
        domain=((PII,),),
        controls=(
            (r"(perfil_publico|es_publico|is_public|public_profile|visibilidad)\w*\s*[:=][^\n]*(false|privad|private)",),
            (r"(analitica|analytics|rastreo|tracking|ubicacion|geoloc)\w*\s*[:=][^\n]*(false|hasta_consentimiento|tras_consentimiento|opt_?in)",),
        ),
        anti=(
            r"(perfil_publico|public_profile|(perfil|profile)\w*\.(es_publico|is_public))\w*\s*[:=]\s*(true|column\([^)\n]*default\s*=\s*true)",
            r"visibilidad\w*\s*[:=]\s*[\"']public",
            r"(geolocalizacion|ubicacion|location|tracking|rastreo)\w*_(activ\w*|enabled|por_defecto|default)\s*[:=]\s*true",
        ),
        cap=(r"directorio_profesional|publico_por_diseno|directorio_publico",),
    ),
    "EC-IAM-001": Rule(
        mode="decisive",
        domain=((PII,),),
        controls=((AUTH,),),
        control_fn=_iam_owner_check,
        anti_fn=_iam_open_routes,
        cap=(r"api_gateway|authorizer|\bkong\b|apigee|cloud_endpoints|\biap\b|protegid[oa] por el gateway",),
    ),
    "EC-RISKCTL-001": Rule(
        mode="signal",
        domain=((SENSITIVE + r"|gran_volumen|millones_de_registros",),),
        controls=(
            (ENCRYPTED,),
            (r"dependabot|renovate|pip-audit|npm audit|safety check|trivy|snyk|osv-scanner|codeql",),
            (r"alerta|alarm|\balert|pagerduty|opsgenie|guardduty",),
        ),
    ),
    "EC-AUDITLOG-001": Rule(
        mode="signal",
        domain=((PII,),),
        controls=(
            (r"audit_?log|auditoria|bitacora|registro_de_accesos|getlogger\([\"']audit",),
            (r"accion|action|export|acceso|lectura|eliminar|usuario_id|actor",),
        ),
    ),
    "EC-EXFIL-001": Rule(
        mode="decisive",
        domain=((r"export|descarga|dump|volcado|\bcsv\b|conexion|database_url|postgres|mysql|mongodb",),),
        controls=(
            (r"roles_required|require_role|has_role|rol_requerido|permiso_exportar|dpo-ops|dpo_ops",),
            (r"\blimit\b|max_filas|tope_filas|max_rows|paginat|limite_filas",),
        ),
        anti_fn=_exfil_anti,
        same_file=True,
    ),
    "EC-CRYPTO-001": Rule(
        mode="decisive",
        domain=((PII,),),
        controls=(
            (
                r"(api|base|backend|servicio)\w*_url\s*[:=]\s*[\"']https://|redirect-to-https|force_https|hsts|"
                r"strict-transport-security|sslmode\s*[=:]\s*[\"']?(require|verify)|session_cookie_secure\s*=\s*true|"
                r"database_ssl\s*=\s*true|\bssl\s*[:=]\s*true|require_ssl|tls_min_version",
            ),
            (r"storage_encrypted\s*=\s*true|server_side_encryption|kms_key|sse_algorithm|cifrado_en_reposo|encrypt_at_rest|fernet",),
        ),
        anti=(
            r"(url|uri|endpoint|host|base|api)\w*\s*[:=]\s*[\"']http://(?!localhost|127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)[a-z0-9.\-]+\.[a-z]{2,}",
            r"storage_encrypted\s*=\s*false",
            r"sslmode\s*=\s*disable",
            r"verify\s*=\s*false",
            r"rejectunauthorized\s*:\s*false",
        ),
        cap=(r"http://(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)",),
    ),
    "EC-BACKUP-001": Rule(
        mode="decisive",
        domain=((r"backup|respaldo|snapshot|pg_dump|volcado|copia_de_seguridad|pitr",),),
        controls=(
            (r"backup|respaldo|snapshot|pitr",),
            (ENCRYPTED,),
            (
                r"backup_retention_period\s*=\s*[1-9]|backup_retention|retenci[oó]n_(de_)?respaldos?|"
                r"retention_days|expiration\s*\{|snapshot_retention",
            ),
        ),
        anti_fn=_backup_anti,
    ),
    "EC-TRANSFER-001": Rule(
        mode="decisive",
        domain=((r"webhook|\bsdk\b|pixel|fbq\(|gtag\(|tercero|aliado|socio_comercial|integracion|requests\.post|axios\.post|fetch\(",),),
        controls=(
            (r"destinatarios\s*[:=]|\bterceros\s*:|\baliados\s*:|recipients\s*:|registro_de_destinatarios",),
            (_CONSENT_RECIP,),
        ),
        anti_fn=_transfer_anti,
        cap=(r"orden_judicial|requerimiento_(oficial|judicial)|envio_a_autoridad|oficio_\w+",),
    ),
    "EC-XBORDER-001": Rule(
        mode="signal",
        domain=(
            (
                r"region\s*[:=]|aws_region|us-east|eu-west|sa-east|api\.openai|anthropic|generativelanguage|"
                r"cloudfront|\bcdn\b|egress|extranjero",
            ),
        ),
        controls=(
            (r"region\s*[:=]\s*[\"']?[a-z]{2}-[a-z]+-\d",),
            (r"\b(rol|role|tipo)\s*[:=]\s*[\"']?(encargado|processor|destinatario)",),
        ),
    ),
    "EC-PROCESSOR-001": Rule(
        mode="decisive",
        domain=((r"proveedor|encargado|vendor|processor|subencargad|sendgrid|mailchimp",),),
        controls=(
            (r"\bscope\b|alcance|solo_envio|send[-_ ]only|mail\.send|least|minimo_privilegio",),
            (_CONTRACT,),
            (r"offboard|eliminar_al_terminar|devolucion_datos|borrado_al_terminar|delete_on_termination|fin_de_contrato",),
        ),
        anti_fn=_processor_anti,
    ),
    "EC-OUTSOURCE-001": Rule(
        mode="decisive",
        domain=((r"saas|proveedor|\bcloud\b|nube|vendor|plataforma_externa|\bkms\b|subprocesador",),),
        controls=(
            (r"customer_managed|llave_administrada_por_cliente|\bcmk\b|aws_kms_key|byok|kms_key_id",),
            (r"exportacion_habilitada|export_enabled|exportar_datos|data_export|eliminacion_datos",),
            (r"subprocesadores|subprocessors|subencargados",),
        ),
        anti_fn=_outsource_anti,
    ),
    "EC-OPSACCESS-001": Rule(
        mode="decisive",
        domain=((r"staging|desarrollo|\bdev\b|\bci\b|semilla|seed|pruebas|\bqa\b|preprod|workflows",),),
        controls=(
            (r"faker|mimesis|factory_boy|datos_sinteticos|sint[eé]tic|synthetic|enmascarad",),
            (r"rol_operaciones|ops_role|break_glass|acceso_privilegiado|privileged|minimo_privilegio|roles?_separad",),
        ),
        anti=(
            r"(?=[^\n]*(staging|desarrollo|\bdev\b|\bci\b|\bqa\b|local))(restore|restaurar|pg_restore|load|import|cargar|copiar)\w*[^\n]*(prod|produccion)\w*[^\n]*(dump|volcado|snapshot|backup|respaldo)",
            r"(prod|produccion)\w*[^\n]*(dump|volcado)[^\n]*(staging|desarrollo|\bdev\b|\bci\b)",
        ),
    ),
    "EC-MINORS-001": Rule(
        mode="signal",
        domain=((r"menor(es)?_de_edad|menores|\bnna\b|ni[nñ]os|adolescente|\bedad\b|fecha_nacimiento|\bkids\b|infantil",),),
        controls=(
            (r"verificar_edad|calcular_edad|edad\s*[<>]|age_gate|fecha_nacimiento",),
            (r"representante|tutor_legal|consentimiento_parental|guardian|apoderad",),
            (r"\b15\b|quince",),
        ),
    ),
    "EC-INCIDENT-001": Rule(
        mode="signal",
        domain=((PII + r"|incidente|vulneraci[oó]n|brecha",),),
        controls=(
            (r"alerta|alarm|\balert|pagerduty|opsgenie|sentry|guardduty|descarga_masiva",),
            (r"runbook|escalamiento|escalar|on[-_ ]?call|guardia",),
            (r"clasificaci[oó]n|severidad|tipo_de_incidente|vulneraci[oó]n",),
        ),
    ),
    "EC-STORAGE-001": Rule(
        mode="decisive",
        domain=((r"aws_db_instance|aws_s3_bucket|google_sql|google_storage|azurerm_storage|bucket|database|postgres|mysql|mongo|\brds\b",),),
        controls=(
            (r"publicly_accessible\s*=\s*false|subred_privada|private_subnet|subnet_ids|vpc_security_group_ids|private_network",),
            (r"block_public_acls\s*=\s*true|block_public_policy\s*=\s*true|public_access_prevention\s*=\s*\"enforced\"|cidr_blocks\s*=\s*\[\s*\"10\.",),
        ),
        anti_fn=_storage_anti,
        cap_fn=_storage_cap,
    ),
    "EC-SECRETS-001": Rule(
        mode="decisive",
        domain=((r"identity|identidad|service_account|serviceaccountname|iam_role|task_role_arn|credencial|db_user|usuario_bd",),),
        control_fn=_secrets_separated,
        anti_fn=_secrets_anti,
        cap=(r"(entorno|environment|\benv)\s*[:=]\s*\"?(dev|desarrollo|local)\b",),
    ),
    "EC-MARKETING-001": Rule(
        mode="decisive",
        domain=((r"campa[nñ]a|newsletter|boletin|mailing|promocion|marketing|mercadotecnia",),),
        controls=(
            (r"darse_de_baja|dar de baja|desuscrib|unsubscribe|cancelar_suscripcion|/baja",),
            (
                r"if\s+[^\n]*(baja|optout|opt_out|exclu)|not\s+in\s+\w*(baja|optout|exclu)|"
                r"where\s+[^\n]*(baja|optout|exclu)|\.exclude\(|filter\([^\n]*(baja|optout|exclu)",
            ),
        ),
        anti_fn=_marketing_anti,
        cap_fn=_marketing_cap,
    ),
    "EC-ANONYMIZE-001": Rule(
        mode="decisive",
        domain=((r"seudonim|pseudonym|anonimiz|tabla_correspondencia|reidentific|token_titular",),),
        controls=(
            (r"tabla_correspondencia|correspondencia_tokens|boveda_tokens|token_vault",),
            (
                r"grant\s+select[^;\n]*(correspondencia|boveda)[^;\n]*\bto\s+\w+|acceso_restringido|"
                r"roles_required|require_role|esquema_separado|almacen_separado",
            ),
            (_REID_LOG,),
        ),
        anti_fn=_anonymize_anti,
        cap_fn=_anonymize_cap,
    ),
    "EC-DOWNSTREAM-001": Rule(
        mode="signal",
        domain=((r"encargado|destinatario|proveedor|webhook|\bcrm\b|sendgrid|mailchimp|hubspot|tercero",),),
        controls=(
            (r"(titular|subject|usuario|cliente)[._](eliminado|deleted|rectificado|rectified|suspendido|suspended|actualizado)",),
            (r"\bcola\b|queue|webhook|publicar|publish|\bsns\b|pubsub|kafka",),
            (r"registro_envio|envios_notificados|log_envio|notificaciones_encargados|registrar_envio",),
        ),
        cap=(r"(destinatario|encargado|recipient)\w*[^\n]*(seudonim|pseudonym|hash)",),
    ),
    "EC-HEALTH-001": Rule(
        mode="decisive",
        domain=((_HEALTH,),),
        controls=(
            (
                r"grant\s+select[^;\n]*(historia_clinica|diagnost|paciente|receta)[^;\n]*\bto\s+(rol_)?(clinico|medico|salud|farmaceutico)|"
                r"rol_(clinico|medico|farmaceutico)|roles_required\([^\n]*(medico|clinico|farmaceutico)",
            ),
            (ENCRYPTED,),
        ),
        anti=(
            r"grant\s+select[^;\n]*(historia_clinica|diagnost|paciente|salud|receta)[^;\n]*\bto\s+(public|marketing|ventas|soporte|support|todos)\b",
            r"\b(marketing|ventas|soporte|public)\s*:\s*\[[^\]\n]*(historia_clinica|diagnost|receta)",
        ),
        cap_fn=_health_egress,
        anti_before_cap=True,
    ),
    "EC-CREDIT-001": Rule(
        mode="signal",
        domain=((r"moros|deuda|cr[eé]dito|crediticio|\bburo\b|central_de_riesgo|obligaciones_vencidas|cartera_vencida",),),
        controls=(
            (r"fecha_exigib|exigibilidad",),
            (r"caduc|no_comunicable|prescrit|years\s*=\s*5|anios\s*=\s*5|interval\s*'5 years?'|5\s*\*\s*365|cinco_anios",),
        ),
    ),
    "EC-BIOMETRIC-001": Rule(
        mode="decisive",
        domain=((r"biometr|huella|reconocimiento_facial|\bfacial\b|face_?id|fingerprint|plantilla_biometrica|rostro",),),
        controls=(
            (r"\botp\b|codigo_por_correo|codigo_de_un_solo_uso|contrase[nñ]a|password|\bpin\b|magic_link|alternativ",),
            (r"localauthentication|biometricprompt|webauthn|en_dispositivo|on_device|no_se_almacena|secure_enclave|keystore",),
        ),
        anti=(
            r"(facial|huella|biometr|rostro)\w*[^\n]*(analitica|analytics|asistencia|marketing|perfilado)",
            r"metodos?_(de_)?acceso\s*[:=]\s*\[\s*[\"'](facial|biometri\w*|huella)[\"']\s*\]",
        ),
        cap=(r"emplead|trabajador|subordinac|relacion_laboral|nomina",),
    ),
    "EC-GEOLOC-001": Rule(
        mode="ceiling",
        domain=((r"geoloc|ubicaci[oó]n|latitud|longitud|coordenadas|\bgps\b|getcurrentposition|watchposition",),),
        controls=(
            (r"redonde|round\(|primer_plano|foreground|precision_reducida",),
            (r"\b30\b|dias_historial|purgar_ubicaciones|retenci[oó]n",),
        ),
        na=(r"sin_geolocalizacion|no_usa_ubicacion",),
    ),
}

SIGNAL_ONLY = frozenset(cid for cid, r in _RULES.items() if r.mode in {"signal", "ceiling"})
REVIEW_CEILING = frozenset(cid for cid, r in _RULES.items() if r.mode == "ceiling")

# Why a check never emits `fail` (documented in the module notes and report).
NON_FAILING_REASON: dict[str, str] = {
    "EC-INVENTORY-001": "finding_policy: sin inventario documental no hay gap",
    "EC-LEGITIMACY-001": "finding_policy: sin base visible → needs_manual; guía SPDP no vinculante",
    "EC-REVOKE-001": "falla solo por ausencia de medio técnico en una muestra acotada",
    "EC-NOTICE-001": "falla solo por ausencia total de aviso en una muestra acotada",
    "EC-ACCESS-001": "falla solo por ausencia de canal en una muestra acotada",
    "EC-RECTIFY-001": "falla solo por ausencia de vía de corrección en una muestra acotada",
    "EC-OPPOSE-001": "falla solo por ausencia de señal de oposición en una muestra acotada",
    "EC-SUSPEND-001": "falla solo por ausencia de estado de bloqueo en una muestra acotada",
    "EC-CHANNEL-001": "falla solo por ausencia de canal/registro en una muestra acotada",
    "EC-RISKCTL-001": "finding_policy: hallazgo débil → needs_manual (guía 2025-0003 orientativa)",
    "EC-AUDITLOG-001": "finding_policy: el log puede vivir en la plataforma → needs_manual",
    "EC-XBORDER-001": "finding_policy: destino extranjero aislado nunca es gap",
    "EC-MINORS-001": "finding_policy: ante duda sobre acceso de NNA → requires_review",
    "EC-INCIDENT-001": "finding_policy: hallazgo débil → needs_manual; sin SIEM no es gap",
    "EC-DOWNSTREAM-001": "falla solo por ausencia de señal de traslado en una muestra acotada",
    "EC-CREDIT-001": "finding_policy: el vencimiento exige indicador de revisión, no gap automático",
    "EC-GEOLOC-001": "finding_policy: la geolocalización siempre dispara requires_review",
}


def _verdict(verdict: str, reason: str, evidence: dict[str, Any]) -> dict[str, Any]:
    return {"verdict": verdict, "reason": reason, "evidence": evidence}


def _evaluate(rule: Rule, files: Files) -> dict[str, Any]:
    c = _Corpus(files)
    evidence: dict[str, Any] = {"paths": [], "signals": []}
    if c.secret_paths:
        evidence["skipped_secret_paths"] = len(c.secret_paths)

    def note(label: str, paths: list[str]) -> None:
        evidence["signals"].append(label)
        for p in paths:
            if p not in evidence["paths"] and len(evidence["paths"]) < 8:
                evidence["paths"].append(p)

    if rule.na:
        na_paths = c.hits(rule.na, c.every)
        if na_paths:
            note("declared_not_applicable", na_paths)
            return _verdict("not_applicable", "dominio declarado inactivo", evidence)

    dom = [c.hits(group, c.every) for group in rule.domain]
    if not all(dom):
        return _verdict(
            "requires_review", "dominio no visible en la muestra (ausencia débil: no decide)", evidence
        )
    note("domain", sorted({p for d in dom for p in d}))

    ctrl = [c.hits(group, c.product) for group in rule.controls]
    control_ok = bool(rule.controls or rule.control_fn) and all(ctrl)
    if control_ok and rule.same_file:
        control_ok = bool(set.intersection(*(set(h) for h in ctrl)))
    if control_ok and rule.control_fn is not None:
        control_ok = rule.control_fn(c.product)
    matched_groups = sum(1 for h in ctrl if h)
    if rule.controls:
        note(f"control_groups:{matched_groups}/{len(ctrl)}", sorted({p for h in ctrl for p in h}))

    anti: list[Hit] = [(p, None) for p in c.hits(rule.anti, c.product)]
    if rule.anti_fn is not None:
        anti += rule.anti_fn(c.product)
    aux_anti: list[Hit] = []
    if not anti:
        aux_anti = [(p, None) for p in c.hits(rule.anti, c.aux)]
        if rule.anti_fn is not None:
            aux_anti += rule.anti_fn(c.aux)
    cap = c.hits(rule.cap, c.product) + (rule.cap_fn(c.product) if rule.cap_fn else [])

    names = sorted({n for _, n in anti if n})
    if anti:
        note("anti_pattern", sorted({p for p, _ in anti}))
    if names:
        evidence["identifier_names"] = names[:8]
    if cap:
        note("needs_human_judgement", sorted(set(cap)))

    decisive = rule.mode == "decisive"
    if rule.mode == "ceiling":
        return _verdict("requires_review", "techo requires_review por finding_policy del módulo", evidence)
    if rule.anti_before_cap and anti and decisive and not control_ok:
        return _verdict("fail", "antipatrón explícito en dominio activo", evidence)
    if cap:
        return _verdict("requires_review", "condición que exige criterio humano (excepción o contexto)", evidence)
    if anti and control_ok:
        return _verdict("requires_review", "señales mixtas: control y antipatrón a la vez", evidence)
    if anti:
        if decisive:
            return _verdict("fail", "antipatrón explícito en dominio activo", evidence)
        return _verdict("requires_review", "señal: no es gap automático", evidence)
    if aux_anti:
        note("anti_pattern_only_in_test_or_example_paths", sorted({p for p, _ in aux_anti}))
        return _verdict("requires_review", "patrón solo en rutas de prueba/ejemplo", evidence)
    if control_ok:
        return _verdict("pass", "patrones de control presentes", evidence)
    return _verdict("requires_review", "control no concluyente (ausencia débil: no es gap)", evidence)


def _make(rule: Rule) -> Detector:
    def detect(files: Files) -> dict[str, Any]:
        return _evaluate(rule, files)

    return detect


DETECTORS: dict[str, Detector] = {cid: _make(rule) for cid, rule in _RULES.items()}


# --- synthetic +/-/edge fixtures (scenario of each check's fixture_plan) ----


def _fx(positive: Files, negative: Files, edge: Files) -> dict[str, Files]:
    return {"positive": positive, "negative": negative, "edge": edge}


FIXTURES: dict[str, dict[str, Files]] = {
    "EC-INVENTORY-001": _fx(
        {
            "db/esquema.sql": (
                "CREATE TABLE usuarios (id serial, correo text, cedula text);\n"
                "CREATE TABLE pedidos (id serial, usuario_id int, total numeric);\n"
                "CREATE TABLE auditoria (id serial, actor int, accion text);\n"
                "CREATE TABLE consultas (id serial, usuario_id int, diagnostico text);\n"
            )
        },
        {"infra/buckets.tf": 'resource "aws_s3_bucket" "exportaciones" {}\n# volcados de clientes con correo y telefono, sin esquema\n'},
        {"app/registro.py": "registro = {'doc_id': valor}\n"},
    ),
    "EC-LEGITIMACY-001": _fx(
        {
            "app/flujos.py": (
                "FLUJOS = {\n"
                "    'registro': {'base_legal': 'consentimiento', 'campos': ['correo']},\n"
                "    'facturacion': {'base_legal': 'obligacion_legal', 'campos': ['cedula', 'ruc']},\n"
                "}\n"
            )
        },
        {"app/ubicaciones.py": "def guardar(telefono, ubicacion):\n    db.insert({'telefono': telefono, 'ubicacion': ubicacion})\n"},
        {"app/fraude.py": "BASE = {'base_legal': 'interes_legitimo'}\ndef revisar(correo): return correo\n"},
    ),
    "EC-CONSENT-001": _fx(
        {
            "web/Banner.tsx": (
                "<button onClick={() => aceptar('analitica')}>Aceptar</button>\n"
                "<button onClick={() => rechazar('analitica')}>Rechazar</button>\n"
                "// consentimiento por finalidad\n"
            ),
            "app/modelos.py": (
                "class Consentimiento(Base):\n"
                "    __tablename__ = 'consentimientos'\n"
                "    finalidad = Column(String)\n"
                "    version_texto = Column(String)\n"
                "    otorgado_en = Column(DateTime)\n"
            ),
        },
        {
            "web/registro.html": (
                '<form><input name="correo">\n'
                '<input type="checkbox" name="acepta_publicidad" checked> Recibir ofertas</form>\n'
            )
        },
        {"web/index.html": "<!-- Consentimiento gestionado por Cookiebot -->\n<script src='https://consent.cookiebot.com/uc.js'></script>\n"},
    ),
    "EC-REVOKE-001": _fx(
        {
            "web/Preferencias.tsx": "const revocar = () => api.post('/consentimientos/revocar', {finalidad});\n",
            "app/consentimiento.py": (
                "def revocar_consentimiento(titular_id, finalidad):\n"
                "    consentimiento.revocado_en = ahora()\n"
                "    bus.publicar('consentimiento.revocado', titular_id)\n"
            ),
            "jobs/campanas.py": "@consumidor('consentimiento.revocado')\ndef detener_tratamiento(evento): ...\n",
        },
        {"app/modelos.py": "class Consentimiento(Base):\n    finalidad = Column(String)\n    correo = Column(String)\n"},
        {"web/ayuda.html": "<p>Para revocar su consentimiento escriba a soporte@tienda.ec</p>\n"},
    ),
    "EC-SPECIALCAT-001": _fx(
        {
            "db/sensibles.sql": (
                "CREATE TABLE datos_sensibles (titular_id int, religion text, diagnostico text,\n"
                "  consentimiento_explicito boolean, finalidad text);\n"
                "GRANT SELECT ON datos_sensibles TO rol_clinico;\n"
            )
        },
        {"db/perfiles.sql": "GRANT SELECT (orientacion_sexual, correo) ON perfiles TO soporte;\n"},
        {"db/social.sql": "ALTER TABLE perfiles ADD COLUMN perfil_social jsonb;\n"},
    ),
    "EC-PURPOSE-001": _fx(
        {
            "app/eventos.py": (
                "FINALIDADES_PERMITIDAS = {'facturacion', 'soporte'}\n"
                "def consumir(evento, finalidad):\n"
                "    verificar_finalidad(evento, finalidad)\n"
                "    return evento['correo']\n"
            )
        },
        {"jobs/anuncios.py": "def exportar():\n    publicidad.subir_audiencia(correos_registro)\n"},
        {"jobs/estadisticas.py": "resumen = ventas.groupby('provincia').size()\n"},
    ),
    "EC-MINIMIZE-001": _fx(
        {
            "web/boletin.html": '<form><input name="correo"><label><input type="checkbox" name="acepto"> Acepto</label></form>\n',
            "app/registro_logs.py": "def enmascarar_correo(valor): return valor[:2] + '***'\n",
        },
        {"app/middleware.py": "def antes(request):\n    logger.info('peticion %s', request.get_json())  # incluye cedula y telefono\n"},
        {"web/soporte.html": '<form><input name="correo" required><input name="telefono"> (opcional)</form>\n'},
    ),
    "EC-QUALITY-001": _fx(
        {
            "app/perfil.py": (
                "from pydantic import BaseModel, EmailStr\n"
                "class Perfil(BaseModel):\n    correo: EmailStr\n    telefono: str\n"
                "@app.patch('/perfil')\ndef actualizar_perfil(datos: Perfil):\n"
                "    guardar(datos)\n    buscador.reindexar(datos)\n"
            )
        },
        {"app/replica.py": "def cachear(cliente):\n    cache.set(f'cliente:{cliente.id}', cliente, timeout=None)  # correo\n"},
        {"app/contabilidad.py": "class LibroContable:\n    solo_lectura = True\n    cedula = None\n"},
    ),
    "EC-NOTICE-001": _fx(
        {
            "web/registro.html": (
                '<form><input name="correo">\n'
                '<a href="/politica-de-privacidad">Política de privacidad</a>\n'
                "<p>Finalidad: gestionar su cuenta. Responsable: Tienda S.A. "
                "Delegado de protección de datos: dpo@tienda.ec</p></form>\n"
            )
        },
        {"web/alta.html": '<form><input name="correo"><input name="cedula"><button>Enviar</button></form>\n'},
        {
            "web/alta.html": '<form><input name="correo"></form>\n',
            "app/alta.py": "def despues_del_alta(u):\n    enviar_correo_aviso_privacidad(u)\n",
        },
    ),
    "EC-ACCESS-001": _fx(
        {"app/portal.py": "@app.get('/mis-datos/descargar')\n@login_required\ndef descargar_mis_datos():\n    return datos_de(current_user)  # correo, cedula\n"},
        {"app/servicio.py": "CLIENTES = [{'correo': 'x', 'cedula': 'y'}]\n"},
        {"app/acceso.py": "def solicitud(registro_compartido):\n    return registro_compartido['correo']\n"},
    ),
    "EC-RECTIFY-001": _fx(
        {
            "app/perfil.py": (
                "@app.patch('/perfil')\ndef editar_perfil():\n    guardar(correo=nuevo)\n"
                "    historial_cambios.insert(actor=current_user.id, campo='correo')\n"
            )
        },
        {"app/lectura.py": "def ver(cliente):\n    return {'correo': cliente.correo, 'telefono': cliente.telefono}\n"},
        {"app/identidad.py": "nombre_legal_bloqueado = True  # verificado con cedula\n"},
    ),
    "EC-ERASE-001": _fx(
        {
            "app/cuenta.py": (
                "@app.delete('/cuenta')\ndef eliminar_cuenta():\n"
                "    anonimizar(usuario)  # correo, cedula\n    encolar_purga('indice_busqueda', usuario.id)\n"
            )
        },
        {"db/esquema.sql": "CREATE TABLE pedidos (cliente_id int REFERENCES clientes(id) ON DELETE RESTRICT, correo text);\n"},
        {"db/facturas.sql": "CREATE TABLE facturas (cedula text, total numeric);  -- conservación contable\n"},
    ),
    "EC-OPPOSE-001": _fx(
        {
            "jobs/scoring.py": (
                "def puntuar(clientes):\n    excluidos = cargar_lista_exclusion('scoring')\n"
                "    for c in clientes:\n        if c.id in excluidos:\n            continue\n"
            )
        },
        {"jobs/perfilado.py": "BASE = 'interes_legitimo'\ndef perfilamiento(clientes):\n    return [segmentar(c) for c in clientes]\n"},
        {"jobs/registro_publico.py": "# perfilado sobre fuente_publica por mandato_legal\n"},
    ),
    "EC-PORTABILITY-001": _fx(
        {"app/portabilidad.py": "@app.get('/mis-datos/exportar')\ndef exportar_datos():\n    return jsonify({'version': 2, 'correo': u.correo, 'pedidos': pedidos})\n"},
        {"app/reporte.py": "@app.get('/cuenta/reporte')\ndef reporte_cuenta():\n    return render_pdf('cuenta.html', correo=u.correo)\n"},
        {"app/portabilidad.py": "def exportar_datos():\n    exportar = {'correo': u.correo, 'puntaje_riesgo': puntaje}\n    return jsonify(exportar)\n"},
    ),
    "EC-SUSPEND-001": _fx(
        {
            "jobs/envios.py": (
                "for cliente in clientes:  # correo\n"
                "    if cliente.tratamiento_suspendido:\n        continue\n"
                "registro.dato_impugnado = True\n"
            )
        },
        {"app/tickets.py": "ticket = {'tipo': 'limitacion', 'correo': correo}\n"},
        {
            "app/suspension.py": "if cliente.tratamiento_suspendido:\n    return  # correo\n",
            "integraciones/correo.py": "sendgrid.sincronizar(clientes)\n",
        },
    ),
    "EC-AUTODEC-001": _fx(
        {
            "app/credito.py": (
                "def evaluar(solicitud):\n    puntaje = modelo_riesgo.predict(solicitud)\n"
                "    aviso = 'Decisión automatizada: puede solicitar_revision humana y conocer los criterios.'\n"
            )
        },
        {"app/credito.py": "def evaluar(solicitud):\n    puntaje = modelo.predict(solicitud)\n    if puntaje < 600:\n        solicitud.estado = 'rechazada'\n"},
        {"app/recomendaciones.py": "def recomendar(productos):\n    return clasificador.top(productos)\n"},
    ),
    "EC-CHANNEL-001": _fx(
        {
            "web/derechos.html": '<form action="/derechos"><input name="correo"></form><p>privacidad@tienda.ec</p>\n',
            "app/solicitudes.py": "class Solicitud(Base):\n    __tablename__ = 'solicitudes_derechos'\n    estado = Column(String)\n    acuse = Column(String)\n",
        },
        {"web/contacto.html": "<p>Ventas: ventas@tienda.ec</p><input name='correo'>\n"},
        {"web/ayuda.html": "<p>Escríbenos por Instagram para gestionar tus datos (correo, cedula).</p>\n"},
    ),
    "EC-RETENTION-001": _fx(
        {
            "infra/buckets.tf": 'lifecycle_rule {\n  expiration {\n    days = 365\n  }\n}\n',
            "jobs/depuracion.py": "@cron('0 3 * * *')\ndef purgar_sesiones():\n    delete_where(tabla='sesiones', older_than=30)  # correo\n",
        },
        {"app/config.py": "RETENCION_CLIENTES_DIAS = None  # clientes inactivos (correo) se conservan sin plazo\n"},
        {"db/facturas.sql": "CREATE TABLE facturas (cedula text, total numeric);\n"},
    ),
    "EC-PBD-001": _fx(
        {"app/valores_por_defecto.py": "PERFIL_PUBLICO_POR_DEFECTO = False\nANALITICA_ACTIVA = False  # hasta_consentimiento\nRETENCION_DIAS = 30\ncorreo = None\n"},
        {"app/modelos.py": "perfil_publico = Column(Boolean, default=True)\nGEOLOCALIZACION_ACTIVA = True\ncorreo = Column(String)\n"},
        {"app/directorio.py": "DIRECTORIO_PROFESIONAL = True\nperfil_publico = True  # correo profesional\n"},
    ),
    "EC-IAM-001": _fx(
        {
            "app/perfiles.py": (
                "@app.get('/perfil/<int:pid>')\n@login_required\ndef perfil(pid):\n"
                "    if pid != current_user.id:\n        abort(403)\n    return cargar(pid)  # cedula, correo\n"
            )
        },
        {"api/usuarios.js": "app.get('/users/:id', (req, res) => res.json(db.usuario(req.params.id)));  // cedula, correo\n"},
        {"api/usuarios.py": "# protegido por el gateway externo\n@app.get('/usuarios/<id>')\ndef ver(id):\n    return cargar(id)  # correo\n"},
    ),
    "EC-RISKCTL-001": _fx(
        {
            "infra/db.tf": "storage_encrypted = true  # diagnostico de pacientes\n",
            ".github/workflows/ci.yml": "- run: pip-audit\n",
            "infra/alertas.tf": 'resource "aws_cloudwatch_metric_alarm" "lecturas_masivas" {}\n',
        },
        {"app/salud.py": "# diagnostico de 2 millones de pacientes\n@login_required\ndef ver(): ...\n"},
        {"README.md": "Plataforma gestionada: controles heredados del proveedor para historia_clinica.\n"},
    ),
    "EC-AUDITLOG-001": _fx(
        {"app/auditoria.py": "audit_log.insert(actor=usuario_id, accion='lectura', registro=cliente_id)  # sin correo\n"},
        {"app/admin.py": "def exportar_clientes():\n    return csv_de(['correo', 'cedula'])\n"},
        {"infra/logs.tf": "# logs en CloudWatch gestionado; correo de clientes en la app\n"},
    ),
    "EC-EXFIL-001": _fx(
        {"app/exportar.py": "@roles_required('dpo-ops')\ndef exportar_clientes():\n    filas = consulta.limit(5000)\n    audit_log.info('export')\n"},
        {"scripts/volcado.py": 'CADENA_CLIENTES = "postgresql://admin:NoEsReal123@db.interno/clientes"\n'},
        {"tests/datos_prueba.py": 'CADENA = "postgresql://demo:NoEsReal123@localhost/prueba"\n'},
    ),
    "EC-CRYPTO-001": _fx(
        {
            "infra/cdn.tf": 'viewer_protocol_policy = "redirect-to-https"\nserver_side_encryption_configuration {}\n',
            "app/config.py": "BASE_API_URL = 'https://api.tienda.ec'\ncorreo = None\n",
        },
        {
            "app/config.py": "API_CEDULAS_URL = 'http://consulta.registro-ejemplo.ec/cedula'\ncorreo = None\n",
            "infra/db.tf": "storage_encrypted = false\n",
        },
        {"app/interno.py": "SERVICIO_INTERNO = 'http://10.0.3.7:8080'  # correo\n"},
    ),
    "EC-BACKUP-001": _fx(
        {"infra/respaldos.tf": 'resource "aws_db_instance" "principal" {\n  backup_retention_period = 30\n  storage_encrypted = true\n  kms_key_id = aws_kms_key.datos.arn\n}\n'},
        {"infra/respaldos.tf": 'resource "aws_s3_bucket" "respaldos_clientes" {\n  acl = "public-read"\n}\n# pg_dump clientes > respaldo.sql\n'},
        {"ops/respaldos.md": "Respaldos gestionados por el proveedor (sin configuración visible).\n"},
    ),
    "EC-TRANSFER-001": _fx(
        {
            "integraciones/aliados.yaml": "destinatarios:\n  - nombre: aliado_seguros\n    finalidad: cotizacion\n    consentimiento_por_destinatario: true\n",
            "app/webhook.py": "requests.post(ALIADO_URL, json={'correo': c.correo})\n",
        },
        {"web/pixel.js": "fbq('track', 'Lead', {em: correo, cedula: cedula});\n"},
        {"app/autoridad.py": "requests.post(URL_FISCALIA, json=datos)  # envio_a_autoridad por orden_judicial\n"},
    ),
    "EC-XBORDER-001": _fx(
        {"infra/destinos.yaml": "- proveedor: correo_transaccional\n  region: sa-east-1\n  rol: encargado\n  datos: [correo]\n"},
        {"app/ia.py": "requests.post('https://api.openai.com/v1/chat', json=datos_clientes)\n"},
        {"infra/cdn.tf": 'resource "aws_cloudfront_distribution" "estaticos" {}  # solo contenido público\n'},
    ),
    "EC-PROCESSOR-001": _fx(
        {"integraciones/correo.yaml": "proveedor: sendgrid\nalcance: mail.send\ncontrato: contratos/encargo-2026.pdf\nal_terminar: eliminar_al_terminar\n"},
        {"db/permisos.sql": "GRANT SELECT ON ALL TABLES IN SCHEMA clientes TO proveedor_analitica;\n"},
        {"docs/proveedores.md": "El proveedor de analítica subcontrata a otro proveedor (sin detalle).\n"},
    ),
    "EC-OUTSOURCE-001": _fx(
        {
            "infra/kms.tf": 'resource "aws_kms_key" "datos" {}  # llave administrada por cliente\n',
            "config/saas.yaml": "proveedor: crm\nexportacion_habilitada: true\n",
            "docs/proveedores.md": "Lista de subprocesadores: https://crm.example/subprocesadores\n",
        },
        {"config/saas.yaml": "proveedor: crm\nexportacion: false\neliminacion: false\nacceso_proveedor: total\n"},
        {"docs/proveedores.md": "Proveedor SaaS sin documentación pública.\n"},
    ),
    "EC-OPSACCESS-001": _fx(
        {
            ".github/workflows/ci.yml": "- run: python scripts/semilla.py  # datos_sinteticos con faker\n",
            "infra/roles.tf": 'resource "aws_iam_role" "rol_operaciones" {}  # acceso_privilegiado separado\n',
        },
        {"scripts/staging.sh": "pg_restore -d staging volcado_produccion_parcial.dump  # trae correos reales\n"},
        {"scripts/semilla.py": "# seed de ejemplo\nNOMBRES = ['Ana', 'Luis', 'María']\n"},
    ),
    "EC-MINORS-001": _fx(
        {
            "app/registro.py": (
                "def registrar(fecha_nacimiento):\n    edad = calcular_edad(fecha_nacimiento)\n"
                "    if edad < 15:\n        pedir_consentimiento_representante()\n"
            )
        },
        {"app/registro.py": "# app educativa para niños\ndef registrar(correo, clave):\n    crear_usuario(correo, clave)\n"},
        {"app/registro.py": "# plataforma generalista\ndef registrar(correo): ...\n"},
    ),
    "EC-INCIDENT-001": _fx(
        {
            "infra/alertas.tf": 'resource "aws_cloudwatch_metric_alarm" "descarga_masiva" {}\n',
            "ops/runbook.md": "Escalamiento a guardia. Clasificación del incidente por tipo y severidad. Datos: correo.\n",
        },
        {"app/salud.py": "diagnostico = Column(String)  # correo del paciente\n"},
        {"ops/deteccion.md": "Detección delegada a un servicio gestionado; correo de alerta no visible.\n"},
    ),
    "EC-STORAGE-001": _fx(
        {
            "infra/datos.tf": (
                'resource "aws_db_instance" "principal" {\n  publicly_accessible = false\n'
                "  vpc_security_group_ids = [aws_security_group.db.id]\n}\n"
                'resource "aws_s3_bucket_public_access_block" "documentos" {\n  block_public_acls = true\n}\n'
            )
        },
        {
            "infra/datos.tf": (
                'resource "aws_s3_bucket" "facturas_clientes" {\n  acl = "public-read"\n}\n'
                'resource "aws_security_group" "db" {\n  ingress {\n    from_port = 5432\n'
                '    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
            )
        },
        {"infra/estaticos.tf": 'resource "aws_s3_bucket" "activos_estaticos" {\n  acl = "public-read"\n  # carpeta cargas_usuarios/\n}\n'},
    ),
    "EC-SECRETS-001": _fx(
        {
            "infra/servicios.tf": (
                'service "api-publica-formulario" {\n  identity = "formulario-solo-escritura"\n}\n'
                'service "panel-interno" {\n  identity = "panel-lectura-limitada"\n}\n'
            )
        },
        {
            "infra/servicios.tf": (
                'service "api-publica" {\n  identity = "app-admin"\n}\n'
                'service "exportaciones-masivas" {\n  identity = "app-admin"\n}\n'
            )
        },
        {
            "infra/servicios.tf": (
                'service "api-publica" {\n  entorno = "desarrollo"\n  identity = "compartida"\n}\n'
                'service "panel-interno" {\n  entorno = "desarrollo"\n  identity = "compartida"\n}\n'
            )
        },
    ),
    "EC-MARKETING-001": _fx(
        {
            "web/plantilla_boletin.html": '<a href="/baja?canal=correo">Darse de baja</a>\n',
            "jobs/campanas.py": (
                "def enviar_campana(clientes):\n    bajas = cargar('marketing_optout')\n"
                "    for c in clientes:\n        if c.id in bajas:\n            continue\n        enviar(c)\n"
            ),
        },
        {
            "app/bajas.py": "lista_bajas = cargar_bajas()\n",
            "jobs/campanas.py": "def enviar_campana(clientes):\n    for c in clientes:\n        enviar(c, plantilla='promocion')\n",
        },
        {"app/correos.py": "def confirmacion_compra(pedido):\n    cuerpo = plantilla('pedido') + bloque_promo('descuento 10%')  # marketing\n"},
    ),
    "EC-ANONYMIZE-001": _fx(
        {
            "jobs/seudonimizar.py": (
                "def seudonimizar(fila):\n    fila['token_titular'] = boveda_tokens.emitir(fila.pop('cedula'))\n"
                "def reidentificar(token):\n    registrar_reidentificacion(actor, token)\n"
            ),
            "db/boveda.sql": "CREATE TABLE tabla_correspondencia (token text, cedula text);\nGRANT SELECT ON tabla_correspondencia TO rol_reidentificacion;\n",
        },
        {"db/analitica.sql": "CREATE TABLE eventos_seudonimizados (token_titular text, cedula text, monto numeric);\nGRANT SELECT ON eventos_seudonimizados TO analitica;\n"},
        {"jobs/dataset.py": "anon_clientes = df[['edad', 'codigo_postal', 'monto']]  # anonimizado\n"},
    ),
    "EC-DOWNSTREAM-001": _fx(
        {
            "jobs/propagar.py": (
                "@consumidor('titular.eliminado')\ndef notificar(evento):\n"
                "    for encargado in ENCARGADOS:\n        cola.publicar(encargado, evento)\n"
                "        registrar_envio(encargado, evento)\n"
            )
        },
        {"app/eliminar.py": "def eliminar(cliente):\n    db.delete(cliente)  # copia sigue en el crm del tercero\n"},
        {"jobs/propagar.py": "DESTINATARIO_ANALITICA = 'solo recibe id seudonimizado'\n"},
    ),
    "EC-HEALTH-001": _fx(
        {"db/historia.sql": "CREATE TABLE historia_clinica (paciente_id int, diagnostico bytea);  -- pgcrypto\nGRANT SELECT ON historia_clinica TO rol_clinico;\n"},
        {
            "db/diagnosticos.sql": "GRANT SELECT ON diagnosticos TO marketing;\n",
            "app/anuncios.py": "requests.post(PROVEEDOR_ADS, json={'diagnostico': d})\n",
        },
        {"app/fitness.py": "peso = Column(Float)\npasos = Column(Integer)\n"},
    ),
    "EC-CREDIT-001": _fx(
        {"db/cartera.sql": "CREATE TABLE deudas (cliente_id int, fecha_exigible date, comunicable boolean);\n-- job: marcar no_comunicable tras interval '5 years'\n"},
        {"app/morosidad.py": "def consultar(cedula):\n    return deudas.filter(cedula=cedula).all()  # incluye deudas de 7 años\n"},
        {"db/pagos.sql": "CREATE TABLE pagos_historicos (cliente_id int, monto numeric); -- contabilidad, no es moroso\n"},
    ),
    "EC-BIOMETRIC-001": _fx(
        {"app/ingreso.py": "METODOS = ['huella_dispositivo', 'codigo_por_correo']\n# BiometricPrompt valida en_dispositivo; la plantilla no_se_almacena en servidor\n"},
        {"app/acceso.py": "METODOS_ACCESO = ['facial']\nplantillas_faciales -> analitica_asistencia_eventos(plantillas)\n"},
        {"app/asistencia.py": "# reconocimiento_facial para registrar asistencia de empleados\n"},
    ),
    "EC-GEOLOC-001": _fx(
        {"app/ubicacion.py": "pos = obtener_ubicacion(primer_plano=True)\nlat = round(pos.lat, 2)\npurgar_ubicaciones(dias=30)\n"},
        {"sdk/rastreo.js": "setInterval(() => navigator.geolocation.getCurrentPosition(guardar), 60000);\n"},
        {"app/contenido.py": "ubicacion_aproximada = geoip(ip)  # solo para idioma\n"},
    ),
}


def expected_for(check_id: str, case: str) -> set[str]:
    if case == "positive":
        return {"requires_review"} if check_id in REVIEW_CEILING else {"pass"}
    if case == "negative":
        return {"requires_review"} if check_id in SIGNAL_ONLY else {"fail"}
    return {"requires_review", "not_applicable"}


def run_case(check_id: str, case: str) -> dict[str, Any]:
    result = DETECTORS[check_id](FIXTURES[check_id][case])
    allowed = expected_for(check_id, case)
    ok = result["verdict"] in allowed
    if check_id in SIGNAL_ONLY and result["verdict"] == "fail":
        ok = False
    return {
        "check_id": check_id,
        "case": case,
        "verdict": result["verdict"],
        "reason": result["reason"],
        "allowed": sorted(allowed),
        "ok": ok,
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
