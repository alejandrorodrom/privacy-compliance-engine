#!/usr/bin/env python3
"""EU-* inspection-check fixture runtime (GDPR + ePrivacy art. 5(3)/13, tech-scope).

Synthetic +/-/edge trees only. Detectors report verdicts and path/identifier
names — never secret or PII values. A passing fixture suite validates the
check contract (expected_result / failure_conditions / finding_policy), not
scanner capacity, not product compliance, and does not change review_status.

EU-specific anti-false-gap: foreign destination alone, missing universal
encryption/SIEM/SAST, absent formal RoPA and art. 32 as a checklist never
force fail. Markers match on identifier boundaries so ``no_objection_flag``
never satisfies ``object_flag``.
"""

from __future__ import annotations

import re
from typing import Any, Callable

Files = dict[str, str]
Detector = Callable[[Files], dict[str, Any]]

# Checks whose finding_policy forbids an automatic gap: negative ≠ fail.
SIGNAL_ONLY = frozenset(
    {
        "EU-INVENTORY-001",  # RoPA formal ausente no es gap
        "EU-BASIS-001",  # el motor no valida la base del art. 6
        "EU-SPECIAL-001",  # art. 9 → requires_review
        "EU-ADM-001",  # art. 22 → requires_review
        "EU-DESIGN-001",  # art. 25: recomendación de diseño, no infracción automática
        "EU-SECURITY-001",  # art. 32 paraguas, no checklist
        "EU-INTEGRITY-001",  # principio 5(1)(f) paraguas
        "EU-TRANSFER-001",  # destino extranjero solo nunca es gap
        "EU-IDENTIFY-001",  # art. 11 condicionado
        "EU-JOINT-001",  # art. 26 condicionado
    }
)


def _low(files: Files) -> str:
    return "\n".join(f"{path}\n{text}" for path, text in files.items()).lower()


def _v(verdict: str, reason: str) -> dict[str, Any]:
    return {"verdict": verdict, "reason": reason}


def _hit(low: str, token: str) -> bool:
    pattern = rf"(?<![a-z0-9_]){re.escape(token.lower())}(?![a-z0-9_])"
    return re.search(pattern, low) is not None


def _any(low: str, tokens: tuple[str, ...]) -> bool:
    return any(_hit(low, t) for t in tokens)


def _all(low: str, tokens: tuple[str, ...]) -> bool:
    return all(_hit(low, t) for t in tokens)


def _rule(
    check_id: str,
    *,
    domain: tuple[str, ...],
    pass_all: tuple[str, ...],
    fail: tuple[str, ...],
    na: tuple[str, ...] = (),
    review: tuple[str, ...] = (),
    pass_any: tuple[str, ...] = (),
) -> Detector:
    """Order: N/A → policy review → inactive domain → fail → pass → review."""
    signal = check_id in SIGNAL_ONLY

    def detect(files: Files) -> dict[str, Any]:
        low = _low(files)
        if na and _any(low, na):
            return _v("not_applicable", "domain declared inactive")
        if review and _any(low, review):
            return _v("requires_review", "finding_policy context → human review")
        if not _any(low, domain):
            return _v("requires_review", "domain not observed; not an auto gap")
        if _any(low, fail):
            if signal:
                return _v("requires_review", "signal only; never an auto gap")
            return _v("fail", "demonstrable control absence in active domain")
        if _all(low, pass_all) and (not pass_any or _any(low, pass_any)):
            return _v("pass", "control markers present")
        return _v("requires_review", "control inconclusive")

    return detect


_SECURITY_MEASURES = (
    "login_required",
    "rbac",
    "tls",
    "kms",
    "encrypt_at_rest",
    "audit_log",
    "backup_retention",
    "private_subnet",
    "secrets_manager",
)


def _umbrella(check_id: str, *, minimum: int = 2) -> Detector:
    """Art. 32 / 5(1)(f) aggregates: pass with ≥ minimum observable measures; never fail."""

    def detect(files: Files) -> dict[str, Any]:
        low = _low(files)
        if _hit(low, "no_personal_data"):
            return _v("not_applicable", "no personal data declared")
        if _hit(low, "provider_managed_security"):
            return _v("requires_review", "measures managed by provider → review")
        found = [m for m in _SECURITY_MEASURES if _hit(low, m)]
        if len(found) >= minimum:
            return _v("pass", f"{len(found)} observable measures")
        return _v("requires_review", "umbrella control; not an auto gap")

    return detect


_HIGH_RISK = ("health", "biometric", "genetic", "religion", "ethnic_origin", "criminal_record")


def _crypto(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _hit(low, "no_personal_data"):
        return _v("not_applicable", "no personal data declared")
    if _any(low, ("provider_default_encryption", "risk_assessed_low")):
        return _v("requires_review", "risk-based choice → review, not universal mandate")
    if not _any(low, ("user_email", "personal_data") + _HIGH_RISK):
        return _v("requires_review", "domain not observed; not an auto gap")
    cleartext = re.search(r"(?<![a-z])http://(?!localhost|127\.0\.0\.1)", low) is not None or _hit(
        low, "unencrypted_storage"
    )
    if cleartext and _any(low, _HIGH_RISK):
        return _v("fail", "high-risk data in cleartext transit/storage")
    if cleartext:
        return _v("requires_review", "cleartext without high-risk data → risk review")
    if _hit(low, "tls") and _any(low, ("kms", "encrypt_at_rest")):
        return _v("pass", "transit and at-rest encryption markers")
    return _v("requires_review", "encryption inconclusive")


_TAGS = ("gtag", "google_analytics", "facebook_pixel", "hotjar", "mixpanel", "segment.track")
_CONSENT_GATE = ("cmp_loaded", "consent_mode", "block_until_consent", "tcf_api")


def _device(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _hit(low, "strictly_necessary_only"):
        return _v("not_applicable", "only strictly necessary storage/access")
    if _hit(low, "first_party_technical_cookie"):
        return _v("requires_review", "possible art. 5(3) exemption → review")
    if not _any(low, _TAGS):
        return _v("requires_review", "no non-essential tags observed")
    if _hit(low, "fires_before_consent") or not _any(low, _CONSENT_GATE):
        return _v("fail", "non-essential tags without prior consent gate")
    if _hit(low, "reject_all") and _hit(low, "block_until_consent"):
        return _v("pass", "tags gated by consent with reject option")
    return _v("requires_review", "consent gate inconclusive")


_SECRET_LITERAL = re.compile(
    r"(?i)(password|passwd|api_key|client_secret|secret|token)\s*=\s*['\"][^'\"]+['\"]"
)


def _secrets(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _hit(low, "no_personal_data"):
        return _v("not_applicable", "no personal data declared")
    if _hit(low, "secrets_provider_only"):
        return _v("requires_review", "secrets only visible in provider → review")
    hardcoded = [path for path, text in files.items() if _SECRET_LITERAL.search(text)]
    if hardcoded or _hit(low, "shared_admin_secret"):
        where = ", ".join(sorted(hardcoded)) or "config"
        return _v("fail", f"secret literal or shared admin secret in {where} (value not read)")
    if _hit(low, "secret_name") and _any(low, ("secrets_manager", "admin_secret_separated")):
        return _v("pass", "secrets referenced by name and separated")
    return _v("requires_review", "secret handling inconclusive")


DETECTORS: dict[str, Detector] = {
    "EU-INVENTORY-001": _rule(
        "EU-INVENTORY-001",
        domain=("user_email", "personal_data", "phone_number", "create table"),
        pass_all=("pii_inventory",),
        pass_any=("inventory_locations", "data_map"),
        fail=("declares_pii_no_store",),
        na=("no_personal_data",),
        review=("opaque_columns",),
    ),
    "EU-BASIS-001": _rule(
        "EU-BASIS-001",
        domain=("user_email", "personal_data", "lawful_basis"),
        pass_all=("lawful_basis",),
        pass_any=("purpose_basis_map", "legitimate_interest_assessment"),
        fail=("no_lawful_basis",),
        na=("no_personal_data",),
        review=("basis_unknown",),
    ),
    "EU-CONSENT-001": _rule(
        "EU-CONSENT-001",
        domain=("consent", "consent_required"),
        pass_all=("consent_record", "consent_given_at"),
        pass_any=("per_purpose", "purpose_granular"),
        fail=("prechecked", "bundled_consent", "consent_without_record"),
        na=("no_consent_basis",),
        review=("offline_consent_only",),
    ),
    "EU-CONSENT-002": _rule(
        "EU-CONSENT-002",
        domain=("consent", "consent_record"),
        pass_all=("withdraw_consent",),
        pass_any=("consent_withdrawn_at", "stop_processing"),
        fail=("withdraw_missing", "sends_after_withdraw"),
        na=("no_consent_basis",),
        review=("marketing_channels_unknown",),
    ),
    "EU-SPECIAL-001": _rule(
        "EU-SPECIAL-001",
        domain=_HIGH_RISK + ("sexual_orientation", "trade_union"),
        pass_all=("restricted_acl",),
        pass_any=("art9_condition", "explicit_consent_art9"),
        fail=("special_public", "special_no_acl"),
        na=("no_special_categories",),
        review=("ambiguous_category",),
    ),
    "EU-PURPOSE-001": _rule(
        "EU-PURPOSE-001",
        domain=("purpose", "purpose_code"),
        pass_all=("purpose_code",),
        pass_any=("purpose_bound", "compatibility_check"),
        fail=("purpose_reuse_unbound",),
        na=("no_personal_data",),
        review=("purpose_in_remote_cms",),
    ),
    "EU-MINIMIZE-001": _rule(
        "EU-MINIMIZE-001",
        domain=("user_email", "logger", "telemetry"),
        pass_all=("redact",),
        pass_any=("fields_limited", "mask_email"),
        fail=("pii_in_logs", "sdk_uploads_contacts"),
        na=("no_personal_data",),
        review=("optional_profile_field",),
    ),
    "EU-ACCURACY-001": _rule(
        "EU-ACCURACY-001",
        domain=("profile", "user_email"),
        pass_all=("update_profile",),
        pass_any=("validate_email", "sync_job"),
        fail=("no_update_path", "immutable_profile"),
        na=("no_personal_data",),
        review=("correction_via_ticket",),
    ),
    "EU-NOTICE-001": _rule(
        "EU-NOTICE-001",
        domain=("signup", "collect", "form"),
        pass_all=("privacy_notice",),
        pass_any=("controller_identity", "rights_listed", "retention_period"),
        fail=("notice_missing",),
        na=("no_direct_collection",),
        review=("notice_external_pdf",),
    ),
    "EU-ACCESS-001": _rule(
        "EU-ACCESS-001",
        domain=("dsar", "subject_access", "user_email"),
        pass_all=("export_subject_data",),
        pass_any=("verify_identity",),
        fail=("access_missing",),
        na=("no_data_subjects",),
        review=("rights_channel_unknown",),
    ),
    "EU-RECTIFY-001": _rule(
        "EU-RECTIFY-001",
        domain=("rectify", "user_email", "profile"),
        pass_all=("rectify_record",),
        fail=("rectify_missing",),
        na=("no_data_subjects",),
        review=("rectify_in_external_crm",),
    ),
    "EU-ERASURE-001": _rule(
        "EU-ERASURE-001",
        domain=("erase", "delete_account", "user_email"),
        pass_all=("erase_subject",),
        pass_any=("purge_replicas", "cascade_delete"),
        fail=("erasure_missing", "orphan_replicas"),
        na=("no_data_subjects",),
        review=("manual_erasure_only", "legal_hold"),
    ),
    "EU-RESTRICT-001": _rule(
        "EU-RESTRICT-001",
        domain=("accuracy_disputed", "objection_pending", "restriction_request"),
        pass_all=("restricted_processing",),
        pass_any=("exclude_from_jobs",),
        fail=("no_restriction_flag",),
        na=("no_restriction_grounds",),
        review=("manual_restriction_only",),
    ),
    "EU-PORTABILITY-001": _rule(
        "EU-PORTABILITY-001",
        domain=("portability", "export"),
        pass_all=("export_json",),
        pass_any=("machine_readable",),
        fail=("pdf_only_export",),
        na=("basis_legitimate_interest_only",),
        review=("direct_transmission_unfeasible",),
    ),
    "EU-OBJECT-001": _rule(
        "EU-OBJECT-001",
        domain=("legitimate_interest", "objection"),
        pass_all=("object_flag",),
        pass_any=("stop_processing",),
        fail=("objection_ignored", "no_objection_flag"),
        na=("consent_basis_only",),
        review=("compelling_grounds_review",),
    ),
    "EU-ADM-001": _rule(
        "EU-ADM-001",
        domain=("automated_decision", "credit_score", "auto_reject"),
        pass_all=("human_review",),
        pass_any=("contest_decision",),
        fail=("no_human_review",),
        na=("no_automated_decisions",),
        review=("recommender_only",),
    ),
    "EU-CHANNEL-001": _rule(
        "EU-CHANNEL-001",
        domain=("data_subject_request", "rights", "user_email"),
        pass_all=("rights_request",),
        pass_any=("verify_identity", "privacy_email"),
        fail=("no_rights_channel",),
        na=("no_data_subjects",),
        review=("third_party_channel",),
    ),
    "EU-RETENTION-001": _rule(
        "EU-RETENTION-001",
        domain=("user_email", "personal_data"),
        pass_all=("ttl",),
        pass_any=("purge_expired", "anonymize_after"),
        fail=("infinite_retention", "retention_jobs_no"),
        na=("no_personal_data",),
        review=("retention_jobs_unknown", "legal_hold"),
    ),
    "EU-DESIGN-001": _rule(
        "EU-DESIGN-001",
        domain=("profile_visibility", "sharing_default"),
        pass_all=("default_private",),
        fail=("default_public",),
        na=("no_personal_data",),
        review=("publication_service",),
    ),
    "EU-IAM-001": _rule(
        "EU-IAM-001",
        domain=("api", "user_email"),
        pass_all=("login_required",),
        pass_any=("authorize_resource", "rbac"),
        fail=("public_pii_route", "authn_without_authz"),
        na=("no_personal_data",),
        review=("external_idp",),
    ),
    "EU-SECURITY-001": _umbrella("EU-SECURITY-001"),
    "EU-LOGS-001": _rule(
        "EU-LOGS-001",
        domain=("admin", "export", "user_email"),
        pass_all=("audit_log",),
        pass_any=("access_event", "export_event"),
        fail=("no_audit_trail",),
        na=("no_personal_data",),
        review=("provider_logs_only",),
    ),
    "EU-EXFIL-001": _rule(
        "EU-EXFIL-001",
        domain=("export", "bulk_export", "csv"),
        pass_all=("export_guard",),
        pass_any=("rate_limit", "export_role"),
        fail=("unbounded_export",),
        na=("no_export",),
        review=("perimeter_dlp_only",),
    ),
    "EU-CRYPTO-001": _crypto,
    "EU-BACKUP-001": _rule(
        "EU-BACKUP-001",
        domain=("backup", "snapshot", "dump"),
        pass_all=("backup_retention",),
        pass_any=("backup_private", "encrypt_at_rest"),
        fail=("public_backup",),
        na=("no_backups",),
        review=("provider_backups_opaque",),
    ),
    "EU-PROCESSOR-001": _rule(
        "EU-PROCESSOR-001",
        domain=("vendor", "sdk", "processor"),
        pass_all=("processor_inventory",),
        pass_any=("dpa_ref",),
        fail=("unknown_processor_pii",),
        na=("no_processors",),
        review=("processor_role_ambiguous", "independent_controller"),
    ),
    "EU-PLATFORM-001": _rule(
        "EU-PLATFORM-001",
        domain=("saas", "cloud"),
        pass_all=("platform_inventory",),
        pass_any=("iam_policy",),
        fail=("bucket_no_acl",),
        na=("static_cdn_only",),
        review=("platform_unknown",),
    ),
    "EU-TRANSFER-001": _rule(
        "EU-TRANSFER-001",
        domain=("region", "egress"),
        pass_all=("transfer_mechanism",),
        pass_any=("adequacy_decision", "scc_2021_914"),
        fail=("foreign_destination_unmapped",),
        na=("eea_only",),
        review=("region_unresolved",),
    ),
    "EU-CHILDREN-001": _rule(
        "EU-CHILDREN-001",
        domain=("child", "minor", "kids"),
        pass_all=("age_gate",),
        pass_any=("parental_consent",),
        fail=("child_consent_checkbox_only",),
        na=("adults_only",),
        review=("audience_unknown",),
    ),
    "EU-INCIDENT-001": _rule(
        "EU-INCIDENT-001",
        domain=("user_email", "personal_data", "security"),
        pass_all=("security_alert",),
        pass_any=("escalation_runbook",),
        fail=("no_detection",),
        na=("no_personal_data",),
        review=("provider_ir_only",),
    ),
    "EU-STORAGE-001": _rule(
        "EU-STORAGE-001",
        domain=("db", "bucket", "database"),
        pass_all=("private_subnet",),
        pass_any=("restricted_sg", "block_public_access"),
        fail=("0.0.0.0/0", "public-read", "publicly_accessible"),
        na=("no_personal_data",),
        review=("console_acl_default",),
    ),
    "EU-SECRETS-001": _secrets,
    "EU-OPS-001": _rule(
        "EU-OPS-001",
        domain=("stage", "ci", "seed"),
        pass_all=("synthetic_seed",),
        pass_any=("masked_data",),
        fail=("prod_dump_in_stage",),
        na=("no_nonprod",),
        review=("partial_anonymization_stage",),
    ),
    "EU-INTEGRITY-001": _umbrella("EU-INTEGRITY-001"),
    "EU-DEVICE-001": _device,
    "EU-MARKETING-001": _rule(
        "EU-MARKETING-001",
        domain=("newsletter", "campaign", "marketing_email"),
        pass_all=("unsubscribe_link",),
        pass_any=("marketing_opt_out", "suppression_list"),
        fail=("no_unsubscribe", "sends_after_optout"),
        na=("transactional_only",),
        review=("soft_opt_in_national",),
    ),
    "EU-NOTICE-002": _rule(
        "EU-NOTICE-002",
        domain=("enrichment", "scraper", "data_broker", "third_party_import"),
        pass_all=("indirect_notice",),
        pass_any=("source_disclosed",),
        fail=("no_art14_notice",),
        na=("no_indirect_sources",),
        review=("indirect_sources_unknown", "art14_5_exemption"),
    ),
    "EU-RECIPIENT-001": _rule(
        "EU-RECIPIENT-001",
        domain=("webhook", "recipients", "integration"),
        pass_all=("propagate_erasure",),
        pass_any=("notify_recipients",),
        fail=("no_propagation",),
        na=("no_recipients",),
        review=("manual_propagation",),
    ),
    "EU-IDENTIFY-001": _rule(
        "EU-IDENTIFY-001",
        domain=("rights_request", "verify_identity"),
        pass_all=("session_verification",),
        fail=("passport_required",),
        na=("identified_users_only",),
        review=("pseudonymous_no_identifier",),
    ),
    "EU-JOINT-001": _rule(
        "EU-JOINT-001",
        domain=("joint_controller", "social_plugin"),
        pass_all=("joint_arrangement_notice",),
        pass_any=("contact_point",),
        fail=("joint_undisclosed",),
        na=("no_joint_controllers",),
        review=("role_ambiguous",),
    ),
    "EU-BREACH-001": _rule(
        "EU-BREACH-001",
        domain=("personal_data", "user_email", "security"),
        pass_all=("incident_register",),
        pass_any=("breach_effects", "remedial_measures"),
        fail=("no_incident_register",),
        na=("no_personal_data",),
        review=("external_itsm",),
    ),
}


def _fx(positive: Files, negative: Files, edge: Files) -> dict[str, Files]:
    return {"positive": positive, "negative": negative, "edge": edge}


FIXTURES: dict[str, dict[str, Files]] = {
    "EU-INVENTORY-001": _fx(
        {"schema.sql": "create table users (id int, user_email text);\n-- pii_inventory\n-- inventory_locations: users\n"},
        {"intake.yaml": "personal_data: true\ndeclares_pii_no_store: true\n"},
        {"schema.sql": "create table t (c1 text, c2 text);\n-- opaque_columns\n"},
    ),
    "EU-BASIS-001": _fx(
        {"basis.py": "lawful_basis = 'contract'\npurpose_basis_map = {'billing': 'contract'}\nuser_email = row\n"},
        {"app.py": "user_email = form.email\nno_lawful_basis = True\n"},
        {"basis.py": "personal_data = True\nbasis_unknown = True\n"},
    ),
    "EU-CONSENT-001": _fx(
        {"consent.py": "consent = True\nconsent_record = save(purpose, text_version)\nconsent_given_at = now()\nper_purpose = True\n"},
        {"consent.py": "consent = True\nprechecked = True\nbundled_consent = True\n"},
        {"consent.md": "consent = True\noffline_consent_only = True\n"},
    ),
    "EU-CONSENT-002": _fx(
        {"prefs.py": "consent_record = load(uid)\ndef withdraw_consent(uid):\n    consent_withdrawn_at = now()\n"},
        {"jobs.py": "consent_record = load(uid)\nwithdraw_missing = True\nsends_after_withdraw = True\n"},
        {"prefs.py": "consent = True\nmarketing_channels_unknown = True\n"},
    ),
    "EU-SPECIAL-001": _fx(
        {"health.py": "health = record.diagnosis\nrestricted_acl = True\nart9_condition = '9(2)(h)'\n"},
        {"bio.py": "biometric = face_template\nspecial_no_acl = True\n"},
        {"profile.py": "dietary_pref = row\nambiguous_category = True\n"},
    ),
    "EU-PURPOSE-001": _fx(
        {"jobs.py": "purpose_code = 'billing'\npurpose_bound = True\n"},
        {"jobs.py": "purpose = 'support'\npurpose_reuse_unbound = True\n"},
        {"jobs.py": "purpose = 'support'\npurpose_in_remote_cms = True\n"},
    ),
    "EU-MINIMIZE-001": _fx(
        {"log.py": "logger.info(redact(user_email))\nfields_limited = True\n"},
        {"log.py": "logger.info(user_email)\npii_in_logs = True\n"},
        {"signup.py": "user_email = form.email\noptional_profile_field = True\n"},
    ),
    "EU-ACCURACY-001": _fx(
        {"profile_api.py": "profile = get(uid)\ndef update_profile(uid, data):\n    validate_email(data)\n"},
        {"profile_api.py": "profile = get(uid)\nimmutable_profile = True\nno_update_path = True\n"},
        {"support.md": "user_email = row\ncorrection_via_ticket = True\n"},
    ),
    "EU-NOTICE-001": _fx(
        {"signup.html": "<form id=signup>\nprivacy_notice\ncontroller_identity\nrights_listed\n"},
        {"signup.html": "<form id=signup>\ncollect email\nnotice_missing\n"},
        {"signup.html": "<form id=signup>\nnotice_external_pdf\n"},
    ),
    "EU-ACCESS-001": _fx(
        {"dsar.py": "dsar = True\ndef export_subject_data(uid):\n    verify_identity(uid)\n"},
        {"dsar.py": "user_email = row\naccess_missing = True\n"},
        {"intake.yaml": "user_email: true\nrights_channel_unknown: true\n"},
    ),
    "EU-RECTIFY-001": _fx(
        {"api.py": "profile = get(uid)\ndef rectify_record(uid, field):\n    pass\n"},
        {"api.py": "user_email = row\nrectify_missing = True\n"},
        {"api.py": "user_email = row\nrectify_in_external_crm = True\n"},
    ),
    "EU-ERASURE-001": _fx(
        {"erase.py": "def delete_account(uid):\n    erase_subject(uid)\n    cascade_delete(uid)\n"},
        {"erase.py": "user_email = row\nerasure_missing = True\norphan_replicas = True\n"},
        {"erase.py": "user_email = row\nlegal_hold = True\n"},
    ),
    "EU-RESTRICT-001": _fx(
        {"account.py": "accuracy_disputed = True\nrestricted_processing = True\nexclude_from_jobs = True\n"},
        {"account.py": "accuracy_disputed = True\nno_restriction_flag = True\n"},
        {"account.py": "objection_pending = True\nmanual_restriction_only = True\n"},
    ),
    "EU-PORTABILITY-001": _fx(
        {"export.py": "portability = True\nexport_json(uid)\nmachine_readable = True\n"},
        {"export.py": "portability = True\nbasis_consent = True\npdf_only_export = True\n"},
        {"export.py": "portability = True\nbasis_legitimate_interest_only = True\n"},
    ),
    "EU-OBJECT-001": _fx(
        {"rights.py": "legitimate_interest = True\nobject_flag = True\nstop_processing = True\n"},
        {"rights.py": "legitimate_interest = True\nobjection = True\nno_objection_flag = True\n"},
        {"rights.py": "objection = True\ncompelling_grounds_review = True\n"},
    ),
    "EU-ADM-001": _fx(
        {"credit.py": "credit_score = model(x)\nhuman_review = True\ncontest_decision = True\n"},
        {"credit.py": "auto_reject = True\ncredit_score = model(x)\nno_human_review = True\n"},
        {"reco.py": "automated_decision = True\nrecommender_only = True\n"},
    ),
    "EU-CHANNEL-001": _fx(
        {"rights.py": "rights = True\ndef rights_request(uid):\n    verify_identity(uid)\n"},
        {"rights.py": "user_email = row\nno_rights_channel = True\n"},
        {"rights.md": "rights = True\nthird_party_channel = True\n"},
    ),
    "EU-RETENTION-001": _fx(
        {"retention.py": "user_email = row\nttl = '90d'\ndef purge_expired():\n    pass\n"},
        {"retention.py": "user_email = row\nretention_jobs_no = True\ninfinite_retention = True\n"},
        {"retention.py": "user_email = row\nretention_jobs_unknown = True\n"},
    ),
    "EU-DESIGN-001": _fx(
        {"defaults.py": "profile_visibility = 'private'\ndefault_private = True\n"},
        {"defaults.py": "profile_visibility = 'public'\ndefault_public = True\n"},
        {"defaults.py": "sharing_default = True\npublication_service = True\n"},
    ),
    "EU-IAM-001": _fx(
        {"api.py": "api = True\nuser_email = row\n@login_required\n@authorize_resource\n"},
        {"api.py": "api = True\nuser_email = row\npublic_pii_route = True\n"},
        {"api.py": "api = True\nexternal_idp = True\n"},
    ),
    "EU-SECURITY-001": _fx(
        {"infra.yaml": "login_required: true\ntls: true\naudit_log: true\nbackup_retention: 30d\n"},
        {"app.py": "user_email = row\n# no observable measure: umbrella stays review\n"},
        {"infra.md": "provider_managed_security\n"},
    ),
    "EU-LOGS-001": _fx(
        {"audit.py": "admin = True\naudit_log.write(access_event)\nno_siem = True\n"},
        {"admin.py": "admin = True\nexport = True\nno_audit_trail = True\n"},
        {"obs.md": "admin = True\nprovider_logs_only\n"},
    ),
    "EU-EXFIL-001": _fx(
        {"export.py": "bulk_export = True\nexport_guard = True\nrate_limit = '10/h'\n"},
        {"export.py": "bulk_export = True\ncsv = True\nunbounded_export = True\n"},
        {"export.md": "export = True\nperimeter_dlp_only\n"},
    ),
    "EU-CRYPTO-001": _fx(
        {"crypto.yaml": "user_email: true\ntls: true\nkms: arn-placeholder\n"},
        {"crypto.yaml": "health: true\nendpoint: http://api.example/records\n"},
        {"crypto.yaml": "user_email: true\nprovider_default_encryption: true\n"},
    ),
    "EU-BACKUP-001": _fx(
        {"backup.yaml": "snapshot: daily\nbackup_retention: 30d\nbackup_private: true\n"},
        {"backup.yaml": "dump: full\npublic_backup: true\n"},
        {"backup.md": "backup = True\nprovider_backups_opaque\n"},
    ),
    "EU-PROCESSOR-001": _fx(
        {"vendors.yaml": "vendor: mailer\nprocessor_inventory: true\ndpa_ref: contracts/mailer\n"},
        {"vendors.yaml": "sdk: analytics\nunknown_processor_pii: true\n"},
        {"vendors.yaml": "vendor: crm\nprocessor_role_ambiguous: true\n"},
    ),
    "EU-PLATFORM-001": _fx(
        {"cloud.yaml": "cloud: aws\nplatform_inventory: true\niam_policy: least\n"},
        {"cloud.yaml": "saas: storage\nbucket_no_acl: true\n"},
        {"cloud.yaml": "cloud: x\nplatform_unknown: true\n"},
    ),
    "EU-TRANSFER-001": _fx(
        {"regions.yaml": "region: us-east-1\ntransfer_mechanism: true\nscc_2021_914: true\n"},
        {"regions.yaml": "region: us-east-1\negress: true\nforeign_destination_unmapped: true\n"},
        {"regions.yaml": "region: unknown\nregion_unresolved: true\n"},
    ),
    "EU-CHILDREN-001": _fx(
        {"onboarding.py": "kids = True\nage_gate = True\nparental_consent = True\n"},
        {"onboarding.py": "kids = True\nchild_consent_checkbox_only = True\n"},
        {"onboarding.py": "minor = None\naudience_unknown = True\n"},
    ),
    "EU-INCIDENT-001": _fx(
        {"ops.yaml": "personal_data: true\nsecurity_alert: anomalous_access\nescalation_runbook: ir.md\nno_siem: true\n"},
        {"ops.yaml": "personal_data: true\nno_detection: true\n"},
        {"ops.md": "security\nprovider_ir_only\n"},
    ),
    "EU-STORAGE-001": _fx(
        {"db.tf": "database = true\nprivate_subnet = true\nrestricted_sg = true\n"},
        {"db.tf": "database = true\ningress = \"0.0.0.0/0\"\npublicly_accessible = true\n"},
        {"db.md": "bucket\nconsole_acl_default\n"},
    ),
    "EU-SECRETS-001": _fx(
        {"config.py": "secret_name = 'DB_URL'\nsecrets_manager = True\nadmin_secret_separated = True\n"},
        {"config.py": "password = 'EXAMPLE_PLACEHOLDER'\napi_key = 'EXAMPLE_PLACEHOLDER'\n"},
        {"secrets.md": "secrets_provider_only\n"},
    ),
    "EU-OPS-001": _fx(
        {"ci.yaml": "ci: true\nseed: synthetic_seed\nmasked_data: true\n"},
        {"ci.yaml": "stage: true\nprod_dump_in_stage: true\n"},
        {"ci.md": "stage\npartial_anonymization_stage\n"},
    ),
    "EU-INTEGRITY-001": _fx(
        {"infra.yaml": "rbac: true\nencrypt_at_rest: true\nbackup_retention: 30d\n"},
        {"app.py": "user_email = row\n# umbrella principle: never auto gap\n"},
        {"infra.md": "provider_managed_security\n"},
    ),
    "EU-DEVICE-001": _fx(
        {"index.html": "<script>gtag('js')</script>\ncmp_loaded\nconsent_mode\nblock_until_consent\nreject_all\n"},
        {"index.html": "<script>gtag('js')</script>\nfires_before_consent\n"},
        {"index.html": "<script>session()</script>\nstrictly_necessary_only\n"},
    ),
    "EU-MARKETING-001": _fx(
        {"mail.py": "newsletter = True\nunsubscribe_link = True\nsuppression_list = True\n"},
        {"mail.py": "campaign = True\nno_unsubscribe = True\n"},
        {"mail.py": "campaign = True\nsoft_opt_in_national = True\n"},
    ),
    "EU-NOTICE-002": _fx(
        {"ingest.py": "enrichment = True\nindirect_notice = True\nsource_disclosed = True\n"},
        {"ingest.py": "scraper = True\nno_art14_notice = True\n"},
        {"ingest.py": "third_party_import = True\nart14_5_exemption = True\n"},
    ),
    "EU-RECIPIENT-001": _fx(
        {"sync.py": "webhook = True\npropagate_erasure = True\nnotify_recipients = True\n"},
        {"sync.py": "integration = True\nno_propagation = True\n"},
        {"sync.py": "integration = True\nmanual_propagation = True\n"},
    ),
    "EU-IDENTIFY-001": _fx(
        {"rights.py": "rights_request = True\nsession_verification = True\n"},
        {"rights.py": "rights_request = True\npassport_required = True\n"},
        {"rights.py": "rights_request = True\npseudonymous_no_identifier = True\n"},
    ),
    "EU-JOINT-001": _fx(
        {"notice.md": "joint_controller\njoint_arrangement_notice\ncontact_point\n"},
        {"page.html": "social_plugin\njoint_undisclosed\n"},
        {"page.html": "social_plugin\nrole_ambiguous\n"},
    ),
    "EU-BREACH-001": _fx(
        {"ir.py": "personal_data = True\nincident_register = Table()\nbreach_effects = True\nremedial_measures = True\n"},
        {"ir.py": "personal_data = True\nno_incident_register = True\n"},
        {"ir.md": "security\nexternal_itsm\n"},
    ),
}


def expected_for(check_id: str, case: str) -> set[str]:
    if case == "positive":
        return {"pass"}
    if case == "negative":
        if check_id in SIGNAL_ONLY:
            return {"requires_review"}
        return {"fail"}
    return {"requires_review", "not_applicable"}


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
