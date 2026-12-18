#!/usr/bin/env python3
"""CA-* inspection-check fixture runtime.

Synthetic +/-/edge trees only. Detectors report verdicts and path/identifier
names — never secret or PII values. A passing fixture suite does not certify
a product and does not change review_status.
"""

from __future__ import annotations

import re
from typing import Any, Callable

Files = dict[str, str]
Detector = Callable[[Files], dict[str, Any]]

SIGNAL_ONLY = frozenset([
    "CA-PURPOSE-002",
    "CA-NOTICE-002",
    "CA-XFER-001",
])


def _blob(files: Files) -> str:
    return "\n".join(f"{path}\n{text}" for path, text in files.items())


def _low(files: Files) -> str:
    return _blob(files).lower()


def _verdict(verdict: str, reason: str) -> dict[str, Any]:
    return {"verdict": verdict, "reason": reason}


def _any(low: str, *needles: str) -> bool:
    return any(n.lower() in low for n in needles)


def _all(low: str, *needles: str) -> bool:
    return all(n.lower() in low for n in needles)


def _has_token(low: str, token: str) -> bool:
    return re.search(r'(?<![a-z0-9_])' + token + r'(?![a-z0-9_])', low) is not None


_CLEAR_HTTP = re.compile(r"(?<!s)http://", re.I)


def d_inventory(files: Files) -> dict[str, Any]:
    low = _low(files)
    declared_only = _any(low, "declares_pii=true", "treats_personal_information=true")
    has_store = _any(low, "create table", "migration", "bucket=", "model ")
    has_field = _any(low, "user_email", "pii_field") or _has_token(low, "personal_information")
    if declared_only and not has_store and not has_field:
        return _verdict("fail", "declared digital pi without inventory signal")
    if has_field and has_store:
        return _verdict("pass", "pii locations inventoriable")
    return _verdict("requires_review", "opaque stores or unknown data_stores")


def d_purpose(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "purpose=", "purposes=", "purpose_id", "collection_purpose"):
        return _verdict("pass", "purpose identified before/at capture")
    if _any(low, "collect_email", "capture_phone") and not _any(low, "purpose"):
        return _verdict("fail", "capture without identifiable purpose")
    return _verdict("requires_review", "purpose surface unclear")


def d_purpose_appropriate(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "purpose_inventory" in low and _any(low, "requires_review", "human_review"):
        return _verdict("pass", "purposes listed with human review markers")
    if "purpose_unknown" in low or "unknown" in low:
        return _verdict("requires_review", "unknown purpose → requires_review")
    if "auto_illicit" in low or "gap_s53" in low:
        return _verdict("requires_review", "s.5(3) never auto-gap")
    return _verdict("requires_review", "appropriateness is human judgment")


def d_consent_capture(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "no_consent_path" in low or "lawful_without_consent" in low:
        return _verdict("not_applicable", "consent not the basis")
    if _all(low, "nature", "purpose", "consequences") and _any(
        low, "consent_event", "consent_record", "consent_flag"
    ):
        if "bundled_extra=true" in low or "service_blocked_without_marketing" in low:
            return _verdict("fail", "extra consent bundled as service condition")
        return _verdict("pass", "valid-consent surface + persistence")
    if "consent_checkbox" in low and not _any(low, "consent_event", "consent_record"):
        return _verdict("fail", "consent not persisted")
    return _verdict("requires_review", "consent flow inconclusive")


def d_consent_withdraw(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "no_consent" in low:
        return _verdict("not_applicable", "no withdrawable consent")
    if _any(low, "withdraw", "revoke_consent") and _any(
        low, "consent=false", "stop_downstream", "block_flag"
    ):
        return _verdict("pass", "withdrawal stops future consent-based uses")
    if _any(low, "withdraw", "revoke_consent") and "continues_after_withdraw" in low:
        return _verdict("fail", "uses continue after withdrawal")
    if not _any(low, "withdraw", "revoke_consent") and "consent=true" in low:
        return _verdict("fail", "no withdrawal channel")
    return _verdict("requires_review", "withdrawal effect unclear")


def d_marketing(files: Files) -> dict[str, Any]:
    low = _low(files)
    if not _any(low, "campaign", "marketing", "newsletter"):
        return _verdict("not_applicable", "no consent-based marketing")
    if "casl_only" in low and "pipeda_withdraw" not in low:
        return _verdict("requires_review", "casl unsubscribe ≠ pipeda gap")
    if _any(low, "suppression_list", "opt_out", "withdraw") and _any(
        low, "skip_campaign", "block_send"
    ):
        return _verdict("pass", "withdrawal blocks later campaign sends")
    if "campaign_ignores_withdraw" in low:
        return _verdict("fail", "campaign ignores pipeda withdrawal")
    return _verdict("requires_review", "marketing cutover unclear")


def d_collect(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "sdk_contacts", "indiscriminate=true", "telemetria_extra") and not _any(
        low, "purpose"
    ):
        return _verdict("fail", "indiscriminate capture without purpose")
    if "misleading_copy" in low and "real_purpose" in low:
        return _verdict("requires_review", "deceptive copy needs human review")
    if _any(low, "fields_limited", "purpose_aligned"):
        return _verdict("pass", "collection aligned to purposes")
    return _verdict("requires_review", "extra optional fields not auto-gap")


def d_use(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "secondary_use" in low and not _any(low, "consent", "exception_s7", "purpose_match"):
        return _verdict("fail", "use/disclosure off-purpose without mapped basis")
    if "exception_s7" in low:
        return _verdict("requires_review", "ss.7–7.4 exception mapped for review")
    if _any(low, "purpose_match", "use_flag"):
        return _verdict("pass", "use mapped to purpose")
    return _verdict("requires_review", "use path inconclusive")


def d_harvest(files: Files) -> dict[str, Any]:
    low = _low(files)
    if not _any(low, "email", "electronic_address", "scrape", "crawl", "computer_system"):
        return _verdict("not_applicable", "no address capture / system access")
    if _any(low, "email_generator", "harvest_bot", "designed_to_collect_addresses"):
        return _verdict("fail", "address-harvesting program signal")
    if "unauthorized_system_access" in low:
        return _verdict("fail", "collection via unlawful system access signal")
    if "partner_csv_import" in low:
        return _verdict("requires_review", "import origin needs review")
    return _verdict("pass", "no harvesting program signal")


def d_sensitive(files: Files) -> dict[str, Any]:
    low = _low(files)
    if not _any(low, "health", "income", "sensitive", "medical"):
        return _verdict("not_applicable", "no contextual sensitive categories")
    if _any(low, "public-read", "acl: public") and _any(low, "health", "medical"):
        return _verdict("fail", "contextual sensitive pi publicly exposed")
    if "express_consent_missing" in low:
        return _verdict("requires_review", "express consent is should, not auto-gap")
    if _any(low, "restricted_acl", "higher_safeguard"):
        return _verdict("pass", "higher safeguards for sensitive context")
    return _verdict("requires_review", "sensitivity context unclear")


def d_accuracy(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "update_profile", "patch_user", "correct_record"):
        return _verdict("pass", "technical correction/update path")
    if "used_to_decide" in low and _any(low, "immutable", "no_update"):
        return _verdict("fail", "decision pi without update path")
    if "historical_only" in low:
        return _verdict("not_applicable", "historical record not used to decide")
    return _verdict("requires_review", "update path unknown")


def d_notice(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "no_product_ui" in low:
        return _verdict("not_applicable", "no individual-facing product")
    if _any(low, "privacy_policy", "privacy_notice", "/privacy"):
        return _verdict("pass", "practices surface localizable")
    if _any(low, "accounts=true", "signup") and not _any(low, "privacy"):
        return _verdict("fail", "product toward individuals without notice surface")
    return _verdict("requires_review", "notice only in app store")


def d_xb_notice(files: Files) -> dict[str, Any]:
    low = _low(files)
    if not _any(low, "region=", "us-east", "outside_canada", "processor"):
        return _verdict("not_applicable", "no cross-border / processor signal")
    if "foreign_region_alone_gap" in low:
        return _verdict("requires_review", "foreign destination alone is not a gap")
    if _any(low, "privacy", "notice") and _any(low, "outside", "third party", "processor"):
        return _verdict("pass", "notice mentions third parties / possible offshore processing")
    if "region=" in low and "privacy" in low and "silence_on_transfer" in low:
        return _verdict("requires_review", "transfer transparency needs review")
    return _verdict("requires_review", "cross-border notice inconclusive")


def d_access(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "no_subject_pi" in low:
        return _verdict("not_applicable", "no subject pi to access")
    if _any(low, "export_subject", "access_export", "dsar_export") and _any(
        low, "sever_third_party", "exclude_third_party", "redact_third"
    ):
        return _verdict("pass", "access/export with third-party severing")
    if not _any(low, "export", "access_api", "dsar") and "custodies_pi=true" in low:
        return _verdict("fail", "no technical access/export channel")
    if "export_all" in low and "third_party_email" in low and "sever" not in low:
        return _verdict("fail", "export mixes separable third-party pi")
    return _verdict("requires_review", "access channel inconclusive")


def d_alt_format(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "no_access_channel" in low:
        return _verdict("not_applicable", "no access channel")
    if _any(low, "alt_format", "format=pdf", "format=audio", "format=plain"):
        return _verdict("pass", "alternative delivery format available")
    if "proprietary_only" in low and "no_conversion" in low:
        return _verdict("fail", "only proprietary format without conversion")
    return _verdict("requires_review", "alternative format capability unclear")


def d_correct(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "update_profile", "correct_record", "patch_user"):
        return _verdict("pass", "correction path present")
    if "challenge_unresolved_logged" in low:
        return _verdict("pass", "unresolved challenge recorded")
    if "immutable_account" in low and "no_correct" in low:
        return _verdict("fail", "no correction path")
    return _verdict("requires_review", "correction via support only")


def d_rights_channel(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "privacy_request", "rights_form", "dsar_form", "privacy@"):
        if "paywall_blocks_request" in low:
            return _verdict("fail", "channel blocked in practice")
        return _verdict("pass", "accessible rights/challenge channel")
    if "no_channel" in low:
        return _verdict("fail", "no technical rights channel")
    return _verdict("requires_review", "channel authenticity unclear")


def d_challenge(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "privacy_challenge", "challenge_ticket", "compliance_challenge"):
        return _verdict("pass", "challenge tickets recorded")
    if "no_tickets" in low and "no_challenge" in low:
        return _verdict("fail", "no challenge registration path")
    if "officer_missing" in low:
        return _verdict("requires_review", "officer designation is reminder")
    return _verdict("requires_review", "generic helpdesk without privacy label")


def d_retention(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "decision_purged_immediate" in low:
        return _verdict("fail", "decision pi purged before access window")
    if _any(low, "ttl=", "ttl_days", "purge_expired", "retention_job"):
        return _verdict("pass", "retention/purge mechanism present")
    if _any(low, "user_email", "pii_table") and not _any(low, "ttl=", "ttl_days", "purge_expired", "retention_job"):
        return _verdict("fail", "pi stores without retention/purge mechanism")
    return _verdict("requires_review", "retention only in external runbook")


def d_hold(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "no_access_request" in low:
        return _verdict("not_applicable", "no access requests")
    if "access_request_open" in low and _any(low, "hold", "skip_purge", "legal_hold"):
        return _verdict("pass", "open request blocks purge")
    if "access_request_open" in low and "purge_anyway" in low:
        return _verdict("fail", "purge deletes request subject pi")
    return _verdict("requires_review", "hold mechanism unclear")


def d_anon(files: Files) -> dict[str, Any]:
    low = _low(files)
    if not _any(low, "analytics_dataset", "derived_dataset", "end_of_purpose"):
        return _verdict("not_applicable", "no end-of-life / derived datasets")
    if "claimed_anonymous" in low and _any(low, "reidentification_key", "mapping_table"):
        return _verdict("fail", "claimed anonymization with reversible mapping")
    if "no_immediate_destroy" in low:
        return _verdict("requires_review", "immediate destroy is should")
    if _any(low, "irreversible_anon", "delete_derived"):
        return _verdict("pass", "irreversible anon or delete path")
    return _verdict("requires_review", "pseudonymization vs anonymization unclear")


def d_safeguard(files: Files) -> dict[str, Any]:
    low = _low(files)
    if not _any(low, "personal_information", "user_email", "pii"):
        return _verdict("not_applicable", "no digital pi")
    if _any(low, "public-read", "acl: public") and not _any(low, "auth", "iam", "tls"):
        return _verdict("fail", "pi without any technical safeguard")
    if "missing_encryption_only" in low:
        return _verdict("requires_review", "4.7.3 should list is not checklist gap")
    if _any(low, "auth", "acl", "tls", "iam"):
        return _verdict("pass", "technical safeguards observable")
    return _verdict("requires_review", "only org/physical safeguards declared")


def d_iam(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "public_pii_endpoint" in low or (
        "get_user" in low and not _any(low, "auth", "login", "authorize", "owner")
    ):
        return _verdict("fail", "pi accessible without authn/authz")
    if _any(low, "require_owner", "authorize_resource", "login_required"):
        if "missing_mfa_only" in low:
            return _verdict("requires_review", "missing mfa/idp is not auto-gap")
        return _verdict("pass", "authn/authz present")
    return _verdict("requires_review", "iam pattern inconclusive")


def d_crypto(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _CLEAR_HTTP.search(_blob(files)) and _any(low, "health", "medical", "sensitive"):
        return _verdict("fail", "sensitive pi over cleartext http")
    if "no_at_rest" in low and "low_sensitivity" in low:
        return _verdict("requires_review", "at-rest not absolute mandate")
    if _any(low, "https://", "tls", "encrypt"):
        return _verdict("pass", "technological protection signal")
    return _verdict("requires_review", "crypto posture inconclusive")


def d_logs(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "no_siem" in low and _any(low, "audit_log", "access_log"):
        return _verdict("pass", "audit traces present; siem not required")
    if "updates_pi" in low and not _any(low, "audit", "access_log", "log"):
        return _verdict("fail", "pi changes without any access/change trace")
    if _any(low, "audit_log", "access_log"):
        return _verdict("pass", "access/change traces present")
    return _verdict("requires_review", "logs only in external siem")


def d_exfil(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "csv_dump" in low and not _any(low, "auth", "login_required"):
        return _verdict("fail", "unauthenticated pi export")
    if "public_bucket_pi" in low:
        return _verdict("fail", "pi bucket publicly readable")
    if _any(low, "export") and _any(low, "auth_required", "login_required"):
        return _verdict("pass", "export requires authorization")
    return _verdict("requires_review", "export surface inconclusive")


def d_backup(files: Files) -> dict[str, Any]:
    low = _low(files)
    if not _any(low, "backup", "snapshot"):
        return _verdict("not_applicable", "no backups of pi systems")
    if _any(low, "backup", "snapshot") and _any(low, "public-read", "acl: public"):
        return _verdict("fail", "pi backups publicly accessible")
    if _any(low, "backup_iam", "private_backup", "restricted_snapshot"):
        return _verdict("pass", "backup access restricted")
    return _verdict("requires_review", "managed backup not in repo")


def d_disposal(files: Files) -> dict[str, Any]:
    low = _low(files)
    if not _any(low, "snapshot", "volume", "disk", "media"):
        return _verdict("not_applicable", "no disposable media/snapshots in scope")
    if "release_without_wipe" in low:
        return _verdict("fail", "media released without wipe/destroy")
    if _any(low, "wipe=true", "destroy_volume", "lifecycle_delete") or _has_token(low, "wipe"):
        return _verdict("pass", "secure disposal / lifecycle path")
    return _verdict("requires_review", "disposal only in external runbook")


def d_processor(files: Files) -> dict[str, Any]:
    low = _low(files)
    if not _any(low, "processor", "vendor", "saas"):
        return _verdict("not_applicable", "no processors")
    if "contract_missing_only" in low:
        return _verdict("requires_review", "contracts are reminder")
    if "foreign_processor" in low and "gap_geo" in low:
        return _verdict("requires_review", "foreign destination alone is not a gap")
    if _any(low, "scope_limited", "least_privilege_vendor", "processor_acl"):
        return _verdict("pass", "processor scopes/safeguards inventoriable")
    if "admin_vendor_key" in low and "unscoped" in low:
        return _verdict("fail", "processor with unscoped admin access to pi")
    return _verdict("requires_review", "processor inventory incomplete")


def d_saas(files: Files) -> dict[str, Any]:
    low = _low(files)
    if not _any(low, "saas", "cloud", "s3", "rds"):
        return _verdict("not_applicable", "no cloud/saas pi")
    if _any(low, "public-read", "publicly_accessible=true"):
        return _verdict("fail", "cloud/saas pi publicly exposed")
    if _any(low, "inventory_providers", "private_bucket", "restricted_role"):
        return _verdict("pass", "platforms inventoried with restricted access")
    return _verdict("requires_review", "saas config only in console")


def d_disclose(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "processor_webhook" in low and "disclosure" not in low:
        return _verdict("not_applicable", "processor transfer is use, not disclosure")
    if not _any(low, "disclosure", "cession", "partner_export", "broker"):
        return _verdict("not_applicable", "no third-party disclosures")
    if "disclosure" in low and not _any(low, "consent", "exception_s7"):
        return _verdict("fail", "disclosure without consent or mapped exception")
    if _any(low, "consent_flag", "exception_s7"):
        return _verdict("pass", "disclosure mapped to consent/exception")
    return _verdict("requires_review", "legal-order disclosure needs review")


def d_xb(files: Files) -> dict[str, Any]:
    low = _low(files)
    if not _any(low, "region=", "us-east", "eu-west", "outside_canada"):
        return _verdict("not_applicable", "no offshore processing/storage signal")
    if "foreign_alone_gap" in low:
        return _verdict("requires_review", "never gap for foreign destination alone")
    if "region=" in low and _any(low, "mapped", "requires_review", "inventory"):
        return _verdict("pass", "egress mapped for review")
    if "region=" in low and "unmapped" in low:
        return _verdict("fail", "declared offshore egress not mapped")
    return _verdict("requires_review", "unknown region")


def d_txn(files: Files) -> dict[str, Any]:
    low = _low(files)
    if not _any(low, "data_room", "due_diligence", "m&a", "business_transaction"):
        return _verdict("not_applicable", "no business transaction / data room")
    if _any(low, "data_room") and _any(low, "acl", "deal_team") and _any(
        low, "wipe", "return_data"
    ):
        return _verdict("pass", "data room scoped with wipe/return path")
    if "data_room" in low and "open_share" in low:
        return _verdict("fail", "data room without acl / wipe")
    return _verdict("requires_review", "transaction status unknown")


def d_children(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "minors=false" in low or "no_minors" in low:
        return _verdict("not_applicable", "no minors in scope")
    if "age_under_13_gap" in low:
        return _verdict("requires_review", "opc under-13 marker is guidance")
    if _any(low, "minors=true", "directed_to_children") and not _any(
        low, "parental", "minimize", "protective_default"
    ):
        return _verdict("fail", "child-directed product without protective signals")
    if _any(low, "parental_consent", "protective_default", "minimize_child"):
        return _verdict("pass", "child protective technical signals")
    return _verdict("requires_review", "minors_in_product unknown")


def d_incident(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "opc_filing_missing_only" in low:
        return _verdict("requires_review", "opc filing is reminder")
    if _any(low, "alert", "telemetry", "incident_channel", "anomaly"):
        return _verdict("pass", "detection/escalation capacity")
    if _any(low, "pii", "personal_information") and "no_detection" in low:
        return _verdict("fail", "pi systems with no detection/escalation signal")
    return _verdict("requires_review", "playbook only external")


def d_breach_records(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "breach_record", "incident_store") and _any(
        low, "ttl_24m", "retain_24_months", "months=24"
    ):
        return _verdict("pass", "breach records retained ≥ 24 months")
    if "chat_only_incidents" in low:
        return _verdict("fail", "breaches only in chat without retention")
    if "ttl_30d" in low and "breach_record" in low:
        return _verdict("fail", "breach record retention under 24 months")
    return _verdict("requires_review", "saas incident tool retention unclear")


def d_harden(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "public-read", "publicly_accessible=true") and _any(
        low, "database", "bucket", "rds", "s3"
    ):
        return _verdict("fail", "db/object store with pi publicly exposed")
    if _any(low, "private_subnet", "private_bucket", "restricted_sg"):
        return _verdict("pass", "storage access restricted")
    if "no_at_rest_only" in low:
        return _verdict("requires_review", "missing at-rest alone is not auto-gap")
    return _verdict("requires_review", "hardening only in console")


def d_secrets(files: Files) -> dict[str, Any]:
    low = _low(files)
    if re.search(r"(?i)(password|api_key|secret)\s*=\s*['\"][^'\"]+['\"]", _blob(files)):
        return _verdict("fail", "secret value pattern embedded in code/config")
    if "admin_runtime_role" in low and "daily_job" in low:
        return _verdict("fail", "daily runtime uses admin privilege over pi")
    if "no_sast" in low or "secret_name_only" in low:
        return _verdict("requires_review", "names-only / missing sast is not gap")
    if _any(low, "secrets_manager", "from_env", "role_separation"):
        return _verdict("pass", "secrets externalized / admin separated")
    return _verdict("requires_review", "secret posture inconclusive")


def d_pbd(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "no_pbd_label" in low:
        return _verdict("requires_review", "missing privacy-by-design label is not legal gap")
    if "default_public_share" in low or "telemetry_on_by_default" in low:
        return _verdict("fail", "defaults expose/collect unnecessary pi")
    if _any(low, "default_off", "opt_in_extra", "minimize_default"):
        return _verdict("pass", "protective defaults")
    return _verdict("requires_review", "defaults inconclusive")


def d_least_priv(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "cron_root_db" in low or ("daily_job" in low and "admin" in low and "pi" in low):
        return _verdict("fail", "daily ops privilege excessive over pi")
    if _any(low, "readonly_role", "least_privilege", "scoped_job"):
        return _verdict("pass", "ops access scoped")
    if "break_glass" in low:
        return _verdict("requires_review", "break-glass admin audited")
    return _verdict("requires_review", "iam only in console")


def d_employee(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "shared_admin" in low or "shared_support_account" in low:
        return _verdict("fail", "shared workforce account over pi")
    if _any(low, "named_accounts", "sso_user") and _any(low, "offboard", "deactivate"):
        return _verdict("pass", "named accounts + offboarding path")
    if "training_missing_only" in low:
        return _verdict("requires_review", "4.7.4 training is reminder")
    return _verdict("requires_review", "offboarding only in hr system")


DETECTORS: dict[str, Detector] = {
    "CA-INVENTORY-001": d_inventory,
    "CA-PURPOSE-001": d_purpose,
    "CA-PURPOSE-002": d_purpose_appropriate,
    "CA-CONSENT-001": d_consent_capture,
    "CA-CONSENT-002": d_consent_withdraw,
    "CA-MARKETING-001": d_marketing,
    "CA-COLLECT-001": d_collect,
    "CA-USE-001": d_use,
    "CA-HARVEST-001": d_harvest,
    "CA-SENSITIVE-001": d_sensitive,
    "CA-ACCURACY-001": d_accuracy,
    "CA-NOTICE-001": d_notice,
    "CA-NOTICE-002": d_xb_notice,
    "CA-ACCESS-001": d_access,
    "CA-ACCESS-002": d_alt_format,
    "CA-CORRECT-001": d_correct,
    "CA-RIGHTS-001": d_rights_channel,
    "CA-CHALLENGE-001": d_challenge,
    "CA-RETENTION-001": d_retention,
    "CA-RETENTION-002": d_hold,
    "CA-ANON-001": d_anon,
    "CA-SAFEGUARD-001": d_safeguard,
    "CA-IAM-001": d_iam,
    "CA-CRYPTO-001": d_crypto,
    "CA-LOG-001": d_logs,
    "CA-EXFIL-001": d_exfil,
    "CA-BACKUP-001": d_backup,
    "CA-DISPOSAL-001": d_disposal,
    "CA-PROCESSOR-001": d_processor,
    "CA-PROCESSOR-002": d_saas,
    "CA-DISCLOSE-001": d_disclose,
    "CA-XFER-001": d_xb,
    "CA-TXN-001": d_txn,
    "CA-CHILDREN-001": d_children,
    "CA-BREACH-001": d_incident,
    "CA-BREACH-002": d_breach_records,
    "CA-HARDEN-001": d_harden,
    "CA-SECRETS-001": d_secrets,
    "CA-PBD-001": d_pbd,
    "CA-PRIV-001": d_least_priv,
    "CA-EMPLOYEE-001": d_employee,
}


FIXTURES: dict[str, dict[str, Files]] = {
    "CA-INVENTORY-001": {
        "positive": {"schema.sql": "CREATE TABLE users (user_email text);\n# model User\n"},
        "negative": {"readme.md": "declares_pii=true\ntreats_personal_information=true\n# inventory_absent\n"},
        "edge": {"notes.md": "data_stores=unknown\nopaque_store=true\n"},
    },
    "CA-PURPOSE-001": {
        "positive": {"signup.py": "purpose='account'\ncollect_email=True\n"},
        "negative": {"signup.py": "collect_email=True\ncapture_phone=True\n"},
        "edge": {"cms.md": "purpose in remote cms only\n"},
    },
    "CA-PURPOSE-002": {
        "positive": {"purposes.json": "purpose_inventory=['billing']\nhuman_review=true\nrequires_review=true\n"},
        "negative": {"bad.py": "auto_illicit=true\ngap_s53=true\n"},
        "edge": {"q.md": "purpose_unknown\nunknown\n"},
    },
    "CA-CONSENT-001": {
        "positive": {"consent.py": "nature=True\npurpose=True\nconsequences=True\nconsent_event={'sid':1}\n"},
        "negative": {"consent.py": "consent_checkbox=True\nservice_blocked_without_marketing=true\n"},
        "edge": {"flow.py": "lawful_without_consent=true\nno_consent_path=true\n"},
    },
    "CA-CONSENT-002": {
        "positive": {"prefs.py": "withdraw()\nconsent=false\nstop_downstream=true\n"},
        "negative": {"prefs.py": "consent=true\ncontinues_after_withdraw=true\nwithdraw()\n"},
        "edge": {"prefs.py": "no_consent\n"},
    },
    "CA-MARKETING-001": {
        "positive": {"campaign.py": "marketing=True\nopt_out=True\nskip_campaign=True\n"},
        "negative": {"campaign.py": "campaign=True\ncampaign_ignores_withdraw=true\n"},
        "edge": {"m.md": "casl_only=true\n"},
    },
    "CA-COLLECT-001": {
        "positive": {"form.py": "fields_limited=True\npurpose_aligned=True\npurpose='account'\n"},
        "negative": {"sdk.py": "sdk_contacts=True\nindiscriminate=true\n"},
        "edge": {"form.py": "misleading_copy=True\nreal_purpose='ads'\n"},
    },
    "CA-USE-001": {
        "positive": {"job.py": "purpose_match=True\nuse_flag='product'\n"},
        "negative": {"job.py": "secondary_use=True\n"},
        "edge": {"job.py": "exception_s7=True\n"},
    },
    "CA-HARVEST-001": {
        "positive": {"import.py": "email from user form only\n"},
        "negative": {"bot.py": "email_generator=True\ndesigned_to_collect_addresses=True\n"},
        "edge": {"import.py": "partner_csv_import=True\nelectronic_address\n"},
    },
    "CA-SENSITIVE-001": {
        "positive": {"acl.yaml": "health: true\nrestricted_acl: true\nhigher_safeguard: true\n"},
        "negative": {"store.yaml": "medical=true\nacl: public\npublic-read: true\n"},
        "edge": {"notes.md": "express_consent_missing=true\nsensitive=true\n"},
    },
    "CA-ACCURACY-001": {
        "positive": {"api.py": "def update_profile():\n    patch_user()\n"},
        "negative": {"api.py": "used_to_decide=True\nimmutable=True\nno_update=True\n"},
        "edge": {"db.py": "historical_only=True\n"},
    },
    "CA-NOTICE-001": {
        "positive": {"routes.py": "path='/privacy'\nprivacy_policy=True\n"},
        "negative": {"app.py": "accounts=true\nsignup=True\n"},
        "edge": {"app.py": "no_product_ui=True\n"},
    },
    "CA-NOTICE-002": {
        "positive": {"privacy.md": "privacy notice: processors may process outside Canada\nregion=us-east\n"},
        "negative": {"x.md": "foreign_region_alone_gap=true\nregion=us-east\n"},
        "edge": {"infra.md": "region=unknown\nprocessor\n"},
    },
    "CA-ACCESS-001": {
        "positive": {"dsar.py": "export_subject()\nsever_third_party=True\n"},
        "negative": {"app.py": "custodies_pi=true\n"},
        "edge": {"app.py": "no_subject_pi=true\n"},
    },
    "CA-ACCESS-002": {
        "positive": {"export.py": "alt_format=True\nformat=pdf\n"},
        "negative": {"export.py": "proprietary_only=True\nno_conversion=True\n"},
        "edge": {"app.py": "no_access_channel=True\n"},
    },
    "CA-CORRECT-001": {
        "positive": {"api.py": "correct_record()\nupdate_profile()\n"},
        "negative": {"api.py": "immutable_account=True\nno_correct=True\n"},
        "edge": {"support.md": "email-only correction\n"},
    },
    "CA-RIGHTS-001": {
        "positive": {"ui.py": "privacy_request_form=True\nrights_form=True\n"},
        "negative": {"ui.py": "privacy_request=True\npaywall_blocks_request=True\n"},
        "edge": {"support.md": "generic helpdesk mailto only\nchannel authenticity unclear\n"},
    },
    "CA-CHALLENGE-001": {
        "positive": {"tickets.py": "privacy_challenge queue\nchallenge_ticket=True\n"},
        "negative": {"app.py": "no_tickets=True\nno_challenge=True\n"},
        "edge": {"notes.md": "officer_missing=True\n"},
    },
    "CA-RETENTION-001": {
        "positive": {"jobs.py": "ttl_days=30\ndef purge_expired():\n    delete()\n"},
        "negative": {"jobs.py": "decision_purged_immediate=True\n"},
        "edge": {"runbook.md": "retention only in external runbook\n"},
    },
    "CA-RETENTION-002": {
        "positive": {"purge.py": "access_request_open=True\nlegal_hold=True\nskip_purge=True\n"},
        "negative": {"purge.py": "access_request_open=True\npurge_anyway=True\n"},
        "edge": {"app.py": "no_access_request=True\n"},
    },
    "CA-ANON-001": {
        "positive": {"etl.py": "derived_dataset=True\nirreversible_anon=True\n"},
        "negative": {"etl.py": "analytics_dataset=True\nclaimed_anonymous=True\nreidentification_key=1\nmapping_table=True\n"},
        "edge": {"etl.py": "end_of_purpose=True\nno_immediate_destroy=True\n"},
    },
    "CA-SAFEGUARD-001": {
        "positive": {"sec.yaml": "pii=true\nauth=true\ntls=true\n"},
        "negative": {"store.yaml": "user_email=true\nacl: public\npublic-read: true\n"},
        "edge": {"notes.md": "personal_information=true\nmissing_encryption_only=true\n"},
    },
    "CA-IAM-001": {
        "positive": {"api.py": "login_required()\nrequire_owner(user_id)\n"},
        "negative": {"api.py": "def get_user():\n    return load()\npublic_pii_endpoint=True\n"},
        "edge": {"api.py": "login_required()\nmissing_mfa_only=True\n"},
    },
    "CA-CRYPTO-001": {
        "positive": {"cfg.yaml": "https://api\ntls=true\nencrypt=true\n"},
        "negative": {"cfg.yaml": "http://api/health\nmedical=true\nsensitive=true\n"},
        "edge": {"cfg.yaml": "low_sensitivity=true\nno_at_rest=true\n"},
    },
    "CA-LOG-001": {
        "positive": {"obs.yaml": "audit_log=true\nno_siem=true\n"},
        "negative": {"app.py": "updates_pi=True\n"},
        "edge": {"notes.md": "logs in external siem only\n"},
    },
    "CA-EXFIL-001": {
        "positive": {"export.py": "export()\nauth_required=True\n"},
        "negative": {"export.py": "csv_dump=True\n"},
        "edge": {"notes.md": "admin export without mfa\n"},
    },
    "CA-BACKUP-001": {
        "positive": {"backup.yaml": "snapshot=true\nprivate_backup=true\nbackup_iam=restricted\n"},
        "negative": {"backup.yaml": "backup=true\nacl: public\npublic-read: true\n"},
        "edge": {"app.py": "prod only\n"},
    },
    "CA-DISPOSAL-001": {
        "positive": {"ops.py": "volume=True\nwipe=True\ndestroy_volume=True\n"},
        "negative": {"ops.py": "disk=True\nrelease_without_wipe=True\n"},
        "edge": {"app.py": "no media\n"},
    },
    "CA-PROCESSOR-001": {
        "positive": {"vendors.yaml": "processor=email\nscope_limited=true\nprocessor_acl=true\n"},
        "negative": {"vendors.yaml": "processor=crm\nadmin_vendor_key=true\nunscoped=true\n"},
        "edge": {"vendors.yaml": "processor=x\ncontract_missing_only=true\nforeign_processor=true\ngap_geo=true\n"},
    },
    "CA-PROCESSOR-002": {
        "positive": {"iac.yaml": "s3=true\nprivate_bucket=true\ninventory_providers=true\n"},
        "negative": {"iac.yaml": "rds=true\npublicly_accessible=true\n"},
        "edge": {"notes.md": "saas in console only\ncloud\n"},
    },
    "CA-DISCLOSE-001": {
        "positive": {"share.py": "disclosure=partner\nconsent_flag=true\n"},
        "negative": {"share.py": "disclosure=broker\npartner_export=true\n"},
        "edge": {"share.py": "processor_webhook=true\n"},
    },
    "CA-XFER-001": {
        "positive": {"infra.yaml": "region=us-east\nmapped=true\ninventory=true\n"},
        "negative": {"infra.yaml": "region=us-east\nunmapped=true\n"},
        "edge": {"infra.yaml": "region=us-east\nforeign_alone_gap=true\n"},
    },
    "CA-TXN-001": {
        "positive": {"room.yaml": "data_room=true\nacl=deal_team\nwipe=true\n"},
        "negative": {"room.yaml": "data_room=true\nopen_share=true\n"},
        "edge": {"app.py": "ordinary product\n"},
    },
    "CA-CHILDREN-001": {
        "positive": {"onboard.py": "minors=true\nparental_consent=True\nminimize_child=True\n"},
        "negative": {"onboard.py": "directed_to_children=true\nminors=true\n"},
        "edge": {"notes.md": "age_under_13_gap=true\nminors=true\n"},
    },
    "CA-BREACH-001": {
        "positive": {"obs.yaml": "alert=true\ntelemetry=true\nincident_channel=true\n"},
        "negative": {"app.py": "personal_information=true\nno_detection=true\n"},
        "edge": {"notes.md": "opc_filing_missing_only=true\n"},
    },
    "CA-BREACH-002": {
        "positive": {"incidents.py": "breach_record=True\nretain_24_months=True\nttl_24m=True\n"},
        "negative": {"incidents.py": "breach_record=True\nttl_30d=True\n"},
        "edge": {"notes.md": "saas incident tool retention unclear\n"},
    },
    "CA-HARDEN-001": {
        "positive": {"iac.yaml": "database=true\nprivate_subnet=true\nrestricted_sg=true\n"},
        "negative": {"iac.yaml": "bucket=true\npublicly_accessible=true\npublic-read: true\n"},
        "edge": {"iac.yaml": "database=true\nno_at_rest_only=true\n"},
    },
    "CA-SECRETS-001": {
        "positive": {"app.py": "secret_name=DB_URL\nfrom_env=True\nsecrets_manager=True\nrole_separation=True\n"},
        "negative": {"app.py": "password='hunter2'\napi_key='abcd'\n"},
        "edge": {"notes.md": "no_sast=true\nsecret_name_only=true\n"},
    },
    "CA-PBD-001": {
        "positive": {"settings.py": "default_off=True\nopt_in_extra=True\nminimize_default=True\n"},
        "negative": {"settings.py": "default_public_share=True\ntelemetry_on_by_default=True\n"},
        "edge": {"notes.md": "no_pbd_label=true\n"},
    },
    "CA-PRIV-001": {
        "positive": {"jobs.yaml": "scoped_job=true\nreadonly_role=true\nleast_privilege=true\n"},
        "negative": {"jobs.yaml": "daily_job=true\nadmin=true\npi=true\ncron_root_db=true\n"},
        "edge": {"iam.md": "break_glass=true\n"},
    },
    "CA-EMPLOYEE-001": {
        "positive": {"iam.yaml": "named_accounts=true\nsso_user=true\noffboard=true\ndeactivate=true\n"},
        "negative": {"iam.yaml": "shared_support_account=true\nshared_admin=true\n"},
        "edge": {"notes.md": "training_missing_only=true\n"},
    },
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
    detector = DETECTORS[check_id]
    files = FIXTURES[check_id][case]
    result = detector(files)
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
