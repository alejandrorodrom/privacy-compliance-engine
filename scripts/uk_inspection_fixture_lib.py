#!/usr/bin/env python3
"""GB-* inspection-check fixture runtime (UK GDPR + DPA 2018 s.164A + PECR, tech-scope).

Synthetic +/-/edge trees only. Detectors report verdicts and path/identifier
names — never secret or PII values. A passing fixture suite validates the
check contract (expected_result / failure_conditions / finding_policy), not
scanner capacity, not product compliance, and does not change review_status.

UK-specific anti-false-gap: foreign destination alone, EU SCCs without the UK
Addendum, art. 6(1)(ea) without an Annex 1 condition, PECR Sch. A1 para. 5
statistical analytics and soft opt-in claims go to requires_review, never fail.
Markers match on identifier boundaries so ``no_objection_flag`` never
satisfies ``object_flag``.
"""

from __future__ import annotations

import re
from typing import Any, Callable

Files = dict[str, str]
Detector = Callable[[Files], dict[str, Any]]

# Checks whose finding_policy forbids an automatic gap: negative ≠ fail.
SIGNAL_ONLY = frozenset(
    {
        "GB-INVENTORY-001",  # art. 30 formal ausente no es gap
        "GB-BASIS-001",  # el motor no valida la base del art. 6
        "GB-SPECIAL-001",  # art. 9 / DPA Sch. 1 → requires_review
        "GB-ADM-001",  # arts. 22A–22D: «significant decision» es juicio humano
        "GB-DESIGN-001",  # art. 25: diseño proporcional, no infracción automática
        "GB-SECURITY-001",  # art. 32 paraguas, no checklist
        "GB-INTEGRITY-001",  # principio 5(1)(f) paraguas
        "GB-TRANSFER-001",  # destino extranjero solo nunca es gap (art. 44A)
        "GB-IDENTIFY-001",  # art. 11 condicionado
        "GB-JOINT-001",  # art. 26 condicionado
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


_BASIS_RULE = _rule(
    "GB-BASIS-001",
    domain=("user_email", "personal_data", "lawful_basis"),
    pass_all=("lawful_basis",),
    pass_any=("purpose_basis_map", "recognised_legitimate_interest", "legitimate_interest_assessment"),
    fail=("no_lawful_basis",),
    na=("no_personal_data",),
    review=("basis_unknown",),
)


def _basis(files: Files) -> dict[str, Any]:
    """Art. 6(1)(ea) only holds with a concrete Annex 1 condition."""
    low = _low(files)
    if (
        not _hit(low, "no_personal_data")
        and _hit(low, "recognised_legitimate_interest")
        and not _hit(low, "annex1_condition")
    ):
        return _v("requires_review", "art. 6(1)(ea) without Annex 1 condition → review")
    return _BASIS_RULE(files)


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


_AD_TAGS = ("facebook_pixel", "google_ads", "doubleclick", "tiktok_pixel", "linkedin_insight")
_ANALYTICS_TAGS = ("gtag", "google_analytics", "hotjar", "mixpanel", "segment.track")
_CONSENT_GATE = ("cmp_loaded", "consent_mode", "block_until_consent", "tcf_api")


def _device(files: Files) -> dict[str, Any]:
    """PECR reg. 6 + Sch. A1: consent unless an exception applies."""
    low = _low(files)
    if _hit(low, "strictly_necessary_only"):
        return _v("not_applicable", "only strictly necessary storage/access (Sch. A1 para. 4)")
    ads = _any(low, _AD_TAGS)
    analytics = _any(low, _ANALYTICS_TAGS)
    if not (ads or analytics):
        return _v("requires_review", "no non-exempt tags observed")
    gated = _any(low, _CONSENT_GATE)
    if _hit(low, "fires_before_consent"):
        return _v("fail", "non-exempt storage/access fires before consent")
    if ads and not gated:
        return _v("fail", "advertising storage/access without prior consent gate")
    if analytics and not gated:
        if _all(low, ("cookie_info", "analytics_opt_out")):
            return _v("requires_review", "possible Sch. A1 para. 5 statistical exception → review")
        return _v("fail", "analytics without consent gate nor Sch. A1 para. 5 information/objection")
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
    "GB-INVENTORY-001": _rule(
        "GB-INVENTORY-001",
        domain=("user_email", "personal_data", "phone_number", "create table"),
        pass_all=("pii_inventory",),
        pass_any=("inventory_locations", "data_map"),
        fail=("declares_pii_no_store",),
        na=("no_personal_data",),
        review=("opaque_columns",),
    ),
    "GB-BASIS-001": _basis,
    "GB-CONSENT-001": _rule(
        "GB-CONSENT-001",
        domain=("consent", "consent_required"),
        pass_all=("consent_record", "consent_given_at"),
        pass_any=("per_purpose", "purpose_granular"),
        fail=("prechecked", "bundled_consent", "consent_without_record"),
        na=("no_consent_basis",),
        review=("offline_consent_only",),
    ),
    "GB-CONSENT-002": _rule(
        "GB-CONSENT-002",
        domain=("consent", "consent_record"),
        pass_all=("withdraw_consent",),
        pass_any=("consent_withdrawn_at", "stop_processing"),
        fail=("withdraw_missing", "sends_after_withdraw"),
        na=("no_consent_basis",),
        review=("marketing_channels_unknown",),
    ),
    "GB-SPECIAL-001": _rule(
        "GB-SPECIAL-001",
        domain=_HIGH_RISK + ("sexual_orientation", "trade_union"),
        pass_all=("restricted_acl",),
        pass_any=("art9_condition", "dpa_sch1_condition"),
        fail=("special_public", "special_no_acl"),
        na=("no_special_categories",),
        review=("ambiguous_category",),
    ),
    "GB-PURPOSE-001": _rule(
        "GB-PURPOSE-001",
        domain=("purpose", "purpose_code"),
        pass_all=("purpose_code",),
        pass_any=("purpose_bound", "compatibility_check", "annex2_condition"),
        fail=("purpose_reuse_unbound",),
        na=("no_personal_data",),
        review=("purpose_in_remote_cms",),
    ),
    "GB-MINIMIZE-001": _rule(
        "GB-MINIMIZE-001",
        domain=("user_email", "logger", "telemetry"),
        pass_all=("redact",),
        pass_any=("fields_limited", "mask_email"),
        fail=("pii_in_logs", "sdk_uploads_contacts"),
        na=("no_personal_data",),
        review=("optional_profile_field",),
    ),
    "GB-ACCURACY-001": _rule(
        "GB-ACCURACY-001",
        domain=("profile", "user_email"),
        pass_all=("update_profile",),
        pass_any=("validate_email", "sync_job"),
        fail=("no_update_path", "immutable_profile"),
        na=("no_personal_data",),
        review=("correction_via_ticket",),
    ),
    "GB-NOTICE-001": _rule(
        "GB-NOTICE-001",
        domain=("signup", "collect", "form"),
        pass_all=("privacy_notice",),
        pass_any=("controller_identity", "rights_listed", "retention_period"),
        fail=("notice_missing",),
        na=("no_direct_collection",),
        review=("notice_external_pdf",),
    ),
    "GB-ACCESS-001": _rule(
        "GB-ACCESS-001",
        domain=("dsar", "subject_access", "user_email"),
        pass_all=("export_subject_data",),
        pass_any=("verify_identity", "proportionate_search"),
        fail=("access_missing",),
        na=("no_data_subjects",),
        review=("rights_channel_unknown",),
    ),
    "GB-RECTIFY-001": _rule(
        "GB-RECTIFY-001",
        domain=("rectify", "user_email", "profile"),
        pass_all=("rectify_record",),
        fail=("rectify_missing",),
        na=("no_data_subjects",),
        review=("rectify_in_external_crm",),
    ),
    "GB-ERASURE-001": _rule(
        "GB-ERASURE-001",
        domain=("erase", "delete_account", "user_email"),
        pass_all=("erase_subject",),
        pass_any=("purge_replicas", "cascade_delete"),
        fail=("erasure_missing", "orphan_replicas"),
        na=("no_data_subjects",),
        review=("manual_erasure_only", "legal_hold"),
    ),
    "GB-RESTRICT-001": _rule(
        "GB-RESTRICT-001",
        domain=("accuracy_disputed", "objection_pending", "restriction_request"),
        pass_all=("restricted_processing",),
        pass_any=("exclude_from_jobs",),
        fail=("no_restriction_flag",),
        na=("no_restriction_grounds",),
        review=("manual_restriction_only",),
    ),
    "GB-PORTABILITY-001": _rule(
        "GB-PORTABILITY-001",
        domain=("portability", "export"),
        pass_all=("export_json",),
        pass_any=("machine_readable",),
        fail=("pdf_only_export",),
        na=("basis_legitimate_interest_only",),
        review=("direct_transmission_unfeasible",),
    ),
    "GB-OBJECT-001": _rule(
        "GB-OBJECT-001",
        domain=("legitimate_interest", "recognised_legitimate_interest", "objection"),
        pass_all=("object_flag",),
        pass_any=("stop_processing",),
        fail=("objection_ignored", "no_objection_flag"),
        na=("consent_basis_only",),
        review=("compelling_grounds_review",),
    ),
    "GB-ADM-001": _rule(
        "GB-ADM-001",
        domain=("automated_decision", "significant_decision", "credit_score", "auto_reject"),
        pass_all=("human_review", "contest_decision"),
        pass_any=("decision_explanation", "make_representations"),
        fail=("no_human_review", "adm_basis_recognised_li"),
        na=("no_automated_decisions",),
        review=("recommender_only", "special_category_adm"),
    ),
    "GB-CHANNEL-001": _rule(
        "GB-CHANNEL-001",
        domain=("data_subject_request", "rights", "user_email"),
        pass_all=("rights_request",),
        pass_any=("response_deadline", "verify_identity", "privacy_email"),
        fail=("no_rights_channel",),
        na=("no_data_subjects",),
        review=("third_party_channel",),
    ),
    "GB-RETENTION-001": _rule(
        "GB-RETENTION-001",
        domain=("user_email", "personal_data"),
        pass_all=("ttl",),
        pass_any=("purge_expired", "anonymize_after"),
        fail=("infinite_retention", "retention_jobs_no"),
        na=("no_personal_data",),
        review=("retention_jobs_unknown", "legal_hold"),
    ),
    "GB-DESIGN-001": _rule(
        "GB-DESIGN-001",
        domain=("profile_visibility", "sharing_default"),
        pass_all=("default_private",),
        fail=("default_public",),
        na=("no_personal_data",),
        review=("publication_service",),
    ),
    "GB-IAM-001": _rule(
        "GB-IAM-001",
        domain=("api", "user_email"),
        pass_all=("login_required",),
        pass_any=("authorize_resource", "rbac"),
        fail=("public_pii_route", "authn_without_authz"),
        na=("no_personal_data",),
        review=("external_idp",),
    ),
    "GB-SECURITY-001": _umbrella("GB-SECURITY-001"),
    "GB-LOGS-001": _rule(
        "GB-LOGS-001",
        domain=("admin", "export", "user_email"),
        pass_all=("audit_log",),
        pass_any=("access_event", "export_event"),
        fail=("no_audit_trail",),
        na=("no_personal_data",),
        review=("provider_logs_only",),
    ),
    "GB-EXFIL-001": _rule(
        "GB-EXFIL-001",
        domain=("export", "bulk_export", "csv"),
        pass_all=("export_guard",),
        pass_any=("rate_limit", "export_role"),
        fail=("unbounded_export",),
        na=("no_export",),
        review=("perimeter_dlp_only",),
    ),
    "GB-CRYPTO-001": _crypto,
    "GB-BACKUP-001": _rule(
        "GB-BACKUP-001",
        domain=("backup", "snapshot", "dump"),
        pass_all=("backup_retention",),
        pass_any=("backup_private", "encrypt_at_rest"),
        fail=("public_backup",),
        na=("no_backups",),
        review=("provider_backups_opaque",),
    ),
    "GB-PROCESSOR-001": _rule(
        "GB-PROCESSOR-001",
        domain=("vendor", "sdk", "processor"),
        pass_all=("processor_inventory",),
        pass_any=("dpa_ref",),
        fail=("unknown_processor_pii",),
        na=("no_processors",),
        review=("processor_role_ambiguous", "independent_controller"),
    ),
    "GB-PLATFORM-001": _rule(
        "GB-PLATFORM-001",
        domain=("saas", "cloud"),
        pass_all=("platform_inventory",),
        pass_any=("iam_policy",),
        fail=("bucket_no_acl",),
        na=("static_cdn_only",),
        review=("platform_unknown",),
    ),
    "GB-TRANSFER-001": _rule(
        "GB-TRANSFER-001",
        domain=("region", "egress"),
        pass_all=("transfer_mechanism",),
        pass_any=("uk_adequacy_regulations", "idta", "uk_addendum"),
        fail=("foreign_destination_unmapped",),
        na=("uk_only",),
        review=("region_unresolved", "eu_scc_only"),
    ),
    "GB-CHILDREN-001": _rule(
        "GB-CHILDREN-001",
        domain=("child", "minor", "kids", "under_13"),
        pass_all=("age_gate",),
        pass_any=("parental_consent",),
        fail=("child_consent_checkbox_only",),
        na=("adults_only",),
        review=("audience_unknown",),
    ),
    "GB-INCIDENT-001": _rule(
        "GB-INCIDENT-001",
        domain=("user_email", "personal_data", "security"),
        pass_all=("security_alert",),
        pass_any=("escalation_runbook", "commission_notification"),
        fail=("no_detection",),
        na=("no_personal_data",),
        review=("provider_ir_only",),
    ),
    "GB-STORAGE-001": _rule(
        "GB-STORAGE-001",
        domain=("db", "bucket", "database"),
        pass_all=("private_subnet",),
        pass_any=("restricted_sg", "block_public_access"),
        fail=("0.0.0.0/0", "public-read", "publicly_accessible"),
        na=("no_personal_data",),
        review=("console_acl_default",),
    ),
    "GB-SECRETS-001": _secrets,
    "GB-OPS-001": _rule(
        "GB-OPS-001",
        domain=("stage", "ci", "seed"),
        pass_all=("synthetic_seed",),
        pass_any=("masked_data",),
        fail=("prod_dump_in_stage",),
        na=("no_nonprod",),
        review=("partial_anonymization_stage",),
    ),
    "GB-INTEGRITY-001": _umbrella("GB-INTEGRITY-001"),
    "GB-COMPLAINTS-001": _rule(
        "GB-COMPLAINTS-001",
        domain=("complaint", "complaints", "data_subject_request", "user_email"),
        pass_all=("complaint_form",),
        pass_any=("complaint_ack_30d", "complaint_tracking"),
        fail=("no_complaint_channel",),
        na=("no_data_subjects",),
        review=("complaints_by_post_only",),
    ),
    "GB-DEVICE-001": _device,
    "GB-MARKETING-001": _rule(
        "GB-MARKETING-001",
        domain=("newsletter", "campaign", "marketing_email", "marketing_sms"),
        pass_all=("unsubscribe_link",),
        pass_any=("suppression_list", "marketing_consent"),
        fail=("no_unsubscribe", "sends_after_optout"),
        na=("transactional_only",),
        review=("soft_opt_in_claimed", "charity_soft_opt_in"),
    ),
    "GB-NOTICE-002": _rule(
        "GB-NOTICE-002",
        domain=("enrichment", "scraper", "data_broker", "third_party_import"),
        pass_all=("indirect_notice",),
        pass_any=("source_disclosed",),
        fail=("no_art14_notice",),
        na=("no_indirect_sources",),
        review=("indirect_sources_unknown", "art14_5_exemption"),
    ),
    "GB-RECIPIENT-001": _rule(
        "GB-RECIPIENT-001",
        domain=("webhook", "recipients", "integration"),
        pass_all=("propagate_erasure",),
        pass_any=("notify_recipients",),
        fail=("no_propagation",),
        na=("no_recipients",),
        review=("manual_propagation",),
    ),
    "GB-IDENTIFY-001": _rule(
        "GB-IDENTIFY-001",
        domain=("rights_request", "verify_identity"),
        pass_all=("session_verification",),
        fail=("passport_required",),
        na=("identified_users_only",),
        review=("pseudonymous_no_identifier",),
    ),
    "GB-JOINT-001": _rule(
        "GB-JOINT-001",
        domain=("joint_controller", "social_plugin"),
        pass_all=("joint_arrangement_notice",),
        pass_any=("contact_point",),
        fail=("joint_undisclosed",),
        na=("no_joint_controllers",),
        review=("role_ambiguous",),
    ),
    "GB-BREACH-001": _rule(
        "GB-BREACH-001",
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
    "GB-INVENTORY-001": _fx(
        {"schema.sql": "create table users (id int, user_email text);\n-- pii_inventory\n-- inventory_locations: users\n"},
        {"intake.yaml": "personal_data: true\ndeclares_pii_no_store: true\n"},
        {"schema.sql": "create table t (c1 text, c2 text);\n-- opaque_columns\n"},
    ),
    "GB-BASIS-001": _fx(
        {"basis.py": "lawful_basis = 'recognised_legitimate_interest'\nrecognised_legitimate_interest = True\nannex1_condition = 'safeguarding'\nuser_email = row\n"},
        {"app.py": "user_email = form.email\nno_lawful_basis = True\n"},
        {"basis.py": "lawful_basis = 'x'\nrecognised_legitimate_interest = True\n"},
    ),
    "GB-CONSENT-001": _fx(
        {"consent.py": "consent = True\nconsent_record = save(purpose, text_version)\nconsent_given_at = now()\nper_purpose = True\n"},
        {"consent.py": "consent = True\nprechecked = True\nbundled_consent = True\n"},
        {"consent.md": "consent = True\noffline_consent_only = True\n"},
    ),
    "GB-CONSENT-002": _fx(
        {"prefs.py": "consent_record = load(uid)\ndef withdraw_consent(uid):\n    consent_withdrawn_at = now()\n"},
        {"jobs.py": "consent_record = load(uid)\nwithdraw_missing = True\nsends_after_withdraw = True\n"},
        {"prefs.py": "consent = True\nmarketing_channels_unknown = True\n"},
    ),
    "GB-SPECIAL-001": _fx(
        {"health.py": "health = record.diagnosis\nrestricted_acl = True\ndpa_sch1_condition = 'para 2'\n"},
        {"bio.py": "biometric = face_template\nspecial_no_acl = True\n"},
        {"profile.py": "dietary_pref = row\nambiguous_category = True\n"},
    ),
    "GB-PURPOSE-001": _fx(
        {"jobs.py": "purpose_code = 'billing'\ncompatibility_check = 'art8A'\n"},
        {"jobs.py": "purpose = 'support'\npurpose_reuse_unbound = True\n"},
        {"jobs.py": "purpose = 'support'\npurpose_in_remote_cms = True\n"},
    ),
    "GB-MINIMIZE-001": _fx(
        {"log.py": "logger.info(redact(user_email))\nfields_limited = True\n"},
        {"log.py": "logger.info(user_email)\npii_in_logs = True\n"},
        {"signup.py": "user_email = form.email\noptional_profile_field = True\n"},
    ),
    "GB-ACCURACY-001": _fx(
        {"profile_api.py": "profile = get(uid)\ndef update_profile(uid, data):\n    validate_email(data)\n"},
        {"profile_api.py": "profile = get(uid)\nimmutable_profile = True\nno_update_path = True\n"},
        {"support.md": "user_email = row\ncorrection_via_ticket = True\n"},
    ),
    "GB-NOTICE-001": _fx(
        {"signup.html": "<form id=signup>\nprivacy_notice\ncontroller_identity\nrights_listed\n"},
        {"signup.html": "<form id=signup>\ncollect email\nnotice_missing\n"},
        {"signup.html": "<form id=signup>\nnotice_external_pdf\n"},
    ),
    "GB-ACCESS-001": _fx(
        {"dsar.py": "dsar = True\ndef export_subject_data(uid):\n    verify_identity(uid)\n    proportionate_search(uid)\n"},
        {"dsar.py": "user_email = row\naccess_missing = True\n"},
        {"intake.yaml": "user_email: true\nrights_channel_unknown: true\n"},
    ),
    "GB-RECTIFY-001": _fx(
        {"api.py": "profile = get(uid)\ndef rectify_record(uid, field):\n    pass\n"},
        {"api.py": "user_email = row\nrectify_missing = True\n"},
        {"api.py": "user_email = row\nrectify_in_external_crm = True\n"},
    ),
    "GB-ERASURE-001": _fx(
        {"erase.py": "def delete_account(uid):\n    erase_subject(uid)\n    cascade_delete(uid)\n"},
        {"erase.py": "user_email = row\nerasure_missing = True\norphan_replicas = True\n"},
        {"erase.py": "user_email = row\nlegal_hold = True\n"},
    ),
    "GB-RESTRICT-001": _fx(
        {"account.py": "accuracy_disputed = True\nrestricted_processing = True\nexclude_from_jobs = True\n"},
        {"account.py": "accuracy_disputed = True\nno_restriction_flag = True\n"},
        {"account.py": "objection_pending = True\nmanual_restriction_only = True\n"},
    ),
    "GB-PORTABILITY-001": _fx(
        {"export.py": "portability = True\nexport_json(uid)\nmachine_readable = True\n"},
        {"export.py": "portability = True\nbasis_consent = True\npdf_only_export = True\n"},
        {"export.py": "portability = True\nbasis_legitimate_interest_only = True\n"},
    ),
    "GB-OBJECT-001": _fx(
        {"rights.py": "recognised_legitimate_interest = True\nobject_flag = True\nstop_processing = True\n"},
        {"rights.py": "legitimate_interest = True\nobjection = True\nno_objection_flag = True\n"},
        {"rights.py": "objection = True\ncompelling_grounds_review = True\n"},
    ),
    "GB-ADM-001": _fx(
        {"credit.py": "significant_decision = True\ncredit_score = model(x)\nhuman_review = True\ncontest_decision = True\nmake_representations = True\n"},
        {"credit.py": "auto_reject = True\ncredit_score = model(x)\nno_human_review = True\n"},
        {"reco.py": "automated_decision = True\nrecommender_only = True\n"},
    ),
    "GB-CHANNEL-001": _fx(
        {"rights.py": "rights = True\ndef rights_request(uid):\n    verify_identity(uid)\n    response_deadline = relevant_time + one_month\n"},
        {"rights.py": "user_email = row\nno_rights_channel = True\n"},
        {"rights.md": "rights = True\nthird_party_channel = True\n"},
    ),
    "GB-RETENTION-001": _fx(
        {"retention.py": "user_email = row\nttl = '90d'\ndef purge_expired():\n    pass\n"},
        {"retention.py": "user_email = row\nretention_jobs_no = True\ninfinite_retention = True\n"},
        {"retention.py": "user_email = row\nretention_jobs_unknown = True\n"},
    ),
    "GB-DESIGN-001": _fx(
        {"defaults.py": "profile_visibility = 'private'\ndefault_private = True\n"},
        {"defaults.py": "profile_visibility = 'public'\ndefault_public = True\n"},
        {"defaults.py": "sharing_default = True\npublication_service = True\n"},
    ),
    "GB-IAM-001": _fx(
        {"api.py": "api = True\nuser_email = row\n@login_required\n@authorize_resource\n"},
        {"api.py": "api = True\nuser_email = row\npublic_pii_route = True\n"},
        {"api.py": "api = True\nexternal_idp = True\n"},
    ),
    "GB-SECURITY-001": _fx(
        {"infra.yaml": "login_required: true\ntls: true\naudit_log: true\nbackup_retention: 30d\n"},
        {"app.py": "user_email = row\n# no observable measure: umbrella stays review\n"},
        {"infra.md": "provider_managed_security\n"},
    ),
    "GB-LOGS-001": _fx(
        {"audit.py": "admin = True\naudit_log.write(access_event)\nno_siem = True\n"},
        {"admin.py": "admin = True\nexport = True\nno_audit_trail = True\n"},
        {"obs.md": "admin = True\nprovider_logs_only\n"},
    ),
    "GB-EXFIL-001": _fx(
        {"export.py": "bulk_export = True\nexport_guard = True\nrate_limit = '10/h'\n"},
        {"export.py": "bulk_export = True\ncsv = True\nunbounded_export = True\n"},
        {"export.md": "export = True\nperimeter_dlp_only\n"},
    ),
    "GB-CRYPTO-001": _fx(
        {"crypto.yaml": "user_email: true\ntls: true\nkms: arn-placeholder\n"},
        {"crypto.yaml": "health: true\nendpoint: http://api.example/records\n"},
        {"crypto.yaml": "user_email: true\nprovider_default_encryption: true\n"},
    ),
    "GB-BACKUP-001": _fx(
        {"backup.yaml": "snapshot: daily\nbackup_retention: 30d\nbackup_private: true\n"},
        {"backup.yaml": "dump: full\npublic_backup: true\n"},
        {"backup.md": "backup = True\nprovider_backups_opaque\n"},
    ),
    "GB-PROCESSOR-001": _fx(
        {"vendors.yaml": "vendor: mailer\nprocessor_inventory: true\ndpa_ref: contracts/mailer\n"},
        {"vendors.yaml": "sdk: analytics\nunknown_processor_pii: true\n"},
        {"vendors.yaml": "vendor: crm\nprocessor_role_ambiguous: true\n"},
    ),
    "GB-PLATFORM-001": _fx(
        {"cloud.yaml": "cloud: aws\nplatform_inventory: true\niam_policy: least\n"},
        {"cloud.yaml": "saas: storage\nbucket_no_acl: true\n"},
        {"cloud.yaml": "cloud: x\nplatform_unknown: true\n"},
    ),
    "GB-TRANSFER-001": _fx(
        {"regions.yaml": "region: us-east-1\ntransfer_mechanism: true\nidta: contracts/idta-2022\n"},
        {"regions.yaml": "region: ap-south-1\negress: true\nforeign_destination_unmapped: true\n"},
        {"regions.yaml": "region: us-east-1\ntransfer_mechanism: scc\neu_scc_only: true\n"},
    ),
    "GB-CHILDREN-001": _fx(
        {"onboarding.py": "kids = True\nage_gate = True\nunder_13 = parental_consent(uid)\n"},
        {"onboarding.py": "kids = True\nchild_consent_checkbox_only = True\n"},
        {"onboarding.py": "minor = None\naudience_unknown = True\n"},
    ),
    "GB-INCIDENT-001": _fx(
        {"ops.yaml": "personal_data: true\nsecurity_alert: anomalous_access\ncommission_notification: 72h\nno_siem: true\n"},
        {"ops.yaml": "personal_data: true\nno_detection: true\n"},
        {"ops.md": "security\nprovider_ir_only\n"},
    ),
    "GB-STORAGE-001": _fx(
        {"db.tf": "database = true\nprivate_subnet = true\nrestricted_sg = true\n"},
        {"db.tf": "database = true\ningress = \"0.0.0.0/0\"\npublicly_accessible = true\n"},
        {"db.md": "bucket\nconsole_acl_default\n"},
    ),
    "GB-SECRETS-001": _fx(
        {"config.py": "secret_name = 'DB_URL'\nsecrets_manager = True\nadmin_secret_separated = True\n"},
        {"config.py": "password = 'EXAMPLE_PLACEHOLDER'\napi_key = 'EXAMPLE_PLACEHOLDER'\n"},
        {"secrets.md": "secrets_provider_only\n"},
    ),
    "GB-OPS-001": _fx(
        {"ci.yaml": "ci: true\nseed: synthetic_seed\nmasked_data: true\n"},
        {"ci.yaml": "stage: true\nprod_dump_in_stage: true\n"},
        {"ci.md": "stage\npartial_anonymization_stage\n"},
    ),
    "GB-INTEGRITY-001": _fx(
        {"infra.yaml": "rbac: true\nencrypt_at_rest: true\nbackup_retention: 30d\n"},
        {"app.py": "user_email = row\n# umbrella principle: never auto gap\n"},
        {"infra.md": "provider_managed_security\n"},
    ),
    "GB-COMPLAINTS-001": _fx(
        {"complaints.py": "complaints = True\ncomplaint_form = ElectronicForm()\ncomplaint_ack_30d = True\ncomplaint_tracking = True\n"},
        {"privacy.py": "user_email = row\nno_complaint_channel = True\n"},
        {"privacy.md": "complaints\ncomplaints_by_post_only\n"},
    ),
    "GB-DEVICE-001": _fx(
        {"index.html": "<script>gtag('js')</script>\ncmp_loaded\nblock_until_consent\nreject_all\n"},
        {"index.html": "<script>facebook_pixel.init()</script>\nfires_before_consent\n"},
        {"index.html": "<script>gtag('js')</script>\nfirst_party_statistics\ncookie_info\nanalytics_opt_out\n"},
    ),
    "GB-MARKETING-001": _fx(
        {"mail.py": "newsletter = True\nunsubscribe_link = True\nsuppression_list = True\n"},
        {"mail.py": "campaign = True\nno_unsubscribe = True\n"},
        {"mail.py": "campaign = True\ncharity_soft_opt_in = True\n"},
    ),
    "GB-NOTICE-002": _fx(
        {"ingest.py": "enrichment = True\nindirect_notice = True\nsource_disclosed = True\n"},
        {"ingest.py": "scraper = True\nno_art14_notice = True\n"},
        {"ingest.py": "third_party_import = True\nart14_5_exemption = True\n"},
    ),
    "GB-RECIPIENT-001": _fx(
        {"sync.py": "webhook = True\npropagate_erasure = True\nnotify_recipients = True\n"},
        {"sync.py": "integration = True\nno_propagation = True\n"},
        {"sync.py": "integration = True\nmanual_propagation = True\n"},
    ),
    "GB-IDENTIFY-001": _fx(
        {"rights.py": "rights_request = True\nsession_verification = True\n"},
        {"rights.py": "rights_request = True\npassport_required = True\n"},
        {"rights.py": "rights_request = True\npseudonymous_no_identifier = True\n"},
    ),
    "GB-JOINT-001": _fx(
        {"notice.md": "joint_controller\njoint_arrangement_notice\ncontact_point\n"},
        {"page.html": "social_plugin\njoint_undisclosed\n"},
        {"page.html": "social_plugin\nrole_ambiguous\n"},
    ),
    "GB-BREACH-001": _fx(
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
