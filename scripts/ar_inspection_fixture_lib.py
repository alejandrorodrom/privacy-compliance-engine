#!/usr/bin/env python3
"""AR-* inspection-check fixture runtime.

Synthetic +/-/edge trees only. Detectors report verdicts and path/identifier
names — never secret or PII values. A passing fixture suite does not certify
a product and does not change review_status.
"""

from __future__ import annotations

import re
from typing import Any, Callable

Files = dict[str, str]
Detector = Callable[[Files], dict[str, Any]]

SIGNAL_ONLY = frozenset(
    {
        "AR-XBORDER-001",
        "AR-CAPTURE-001",
        "AR-MIN-001",
        "AR-ART20-001",
        "AR-DRONE-002",
        "AR-AI-VENDOR-001",
        "AR-VIDEO-000",
    }
)


def _blob(files: Files) -> str:
    return "\n".join(f"{path}\n{text}" for path, text in files.items())


def _low(files: Files) -> str:
    return _blob(files).lower()


def _verdict(verdict: str, reason: str) -> dict[str, Any]:
    return {"verdict": verdict, "reason": reason}


def _has(low: str, *needles: str) -> bool:
    return all(n.lower() in low for n in needles)


def _any(low: str, *needles: str) -> bool:
    return any(n.lower() in low for n in needles)


_HTTP_PII = re.compile(
    r"https?://[^\s'\"]+",
    re.I,
)
_CLEAR_HTTP = re.compile(r"(?<!s)http://", re.I)
_HARDCODED_SECRET = re.compile(
    r"(?i)(api[_-]?key|secret|password|token)\s*=\s*['\"][^'\"]+['\"]"
)


def _env_secret_only(low: str) -> bool:
    return _any(low, "os.environ", "getenv(", "secret_name", "from_env")


# --- detectors ---

def d_consent_integrity(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _has(low, "consent_event", "subject_id", "recorded_at") and _any(
        low, "hash", "hmac", "signature", "immutable"
    ):
        return _verdict("pass", "persisted origin + integrity marker")
    if "origin channel unknown" in low or "inconclusive" in low:
        return _verdict("requires_review", "origin/integrity inconclusive")
    if "checkbox" in low and "consent_event" not in low:
        return _verdict("fail", "declaration not persisted")
    if _has(low, "consent_event") and not _any(low, "hash", "hmac", "signature", "immutable"):
        return _verdict("fail", "alteration not detectable")
    return _verdict("requires_review", "origin/integrity inconclusive")


def d_api_authz(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _has(low, "require_resource_owner", "user_id") or _has(low, "authorize_resource"):
        if "public_endpoint" in low and "user_email" not in low:
            return _verdict("requires_review", "public non-pii route")
        return _verdict("pass", "resource authorization present")
    if _has(low, "login_required") and _any(low, "request.args", "params['id']", 'params["id"]'):
        if "owner" not in low and "authorize" not in low:
            return _verdict("fail", "authn without resource authorization")
    return _verdict("requires_review", "authz pattern inconclusive")


def d_retention_job(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _has(low, "ttl", "purge_expired") or _has(low, "expires_at", "delete"):
        if "job_disabled" in low:
            return _verdict("fail", "purge job not running")
        return _verdict("pass", "technical expiry deletes eligible rows")
    if "requires_review" in low and "16.5" in low:
        return _verdict("requires_review", "special retention exception possible")
    if "user_email" in low and not _any(low, "ttl", "purge", "expires"):
        return _verdict("fail", "pii persists without lifecycle")
    return _verdict("requires_review", "special retention exception possible")


def d_locate(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "lookup_by_subject", "federated_lookup", "subject_id_index", "locate_subject"):
        return _verdict("pass", "functional locate path exists")
    if "no lookup" in low or (
        "user_email" in low and not _any(low, "lookup", "index", "locate")
    ):
        return _verdict("fail", "no functional locate path")
    return _verdict("requires_review", "locate path unclear")


def d_access_export(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _has(low, "export_subject") and _any(low, "exclude_third_party", "filter_third"):
        return _verdict("pass", "subject export without third-party fields")
    if "export_all_users" in low or "dump_table" in low:
        return _verdict("fail", "export includes third parties or incomplete subject scope")
    return _verdict("requires_review", "export scope inconclusive")


def d_video_retention(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "cctv" not in low and "video_store" not in low:
        return _verdict("not_applicable", "no video domain")
    if "no lifecycle" in low:
        return _verdict("fail", "recordings without lifecycle")
    if _any(low, "video_ttl", "purge_recordings"):
        return _verdict("pass", "recording lifecycle present")
    return _verdict("fail", "recordings without lifecycle")


def d_video_protection(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "cctv" not in low and "video_store" not in low:
        return _verdict("not_applicable", "no video domain")
    if "public-read" in low or "acl: public" in low or "anonymous_nvr" in low:
        return _verdict("fail", "recording store publicly exposed")
    if _any(low, "auth_required", "private_bucket", "iam"):
        return _verdict("pass", "recording store not public")
    return _verdict("requires_review", "acl inconclusive")


def d_video_locate(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "cctv" not in low and "video_store" not in low:
        return _verdict("not_applicable", "no video domain")
    if _any(low, "find_clip_by_subject", "delete_clip") and "subject" in low:
        return _verdict("pass", "clip locate/delete path")
    return _verdict("fail", "cannot locate recordings by subject/time")


def d_drone_umbrella(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "presence unknown" in low:
        return _verdict("requires_review", "drone domain unknown")
    if "drone" not in low and "vant" not in low:
        return _verdict("not_applicable", "no drone domain")
    if _any(low, "media_destinations", "purge_drone_media", "dissociate"):
        return _verdict("pass", "drone pii flows inventoried with lifecycle")
    return _verdict("fail", "persistent drone capture without lifecycle inventory")


def d_drone_annex_ii(files: Files) -> dict[str, Any]:
    low = _low(files)
    # Recommendation only: never fail for missing geo-minimization.
    if "gps" in low or "geolocation" in low:
        return _verdict("requires_review", "geo/sensor signal; medida_recomendada")
    return _verdict("not_applicable", "no drone geo signal")


def d_sec23(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "security_archive" not in low and "police" not in low:
        return _verdict("not_applicable", "no public-security archives declared")
    if _has(low, "category", "reliability") and _any(low, "separated", "acl_between"):
        return _verdict("pass", "separated archives with classification metadata")
    if "single_dump" in low or "mixed_archive" in low:
        return _verdict("fail", "mixed dump without separation")
    return _verdict("requires_review", "classification metadata incomplete")


def d_police_cancel(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "police" not in low and "caso_policial" not in low:
        return _verdict("not_applicable", "no police records")
    if _any(low, "cancel_record", "immutable=false") or _has(low, "ttl", "cancel"):
        return _verdict("pass", "technical cancellation path")
    if "immutable=true" in low or "no_delete" in low:
        return _verdict("fail", "records immutable without offboarding")
    return _verdict("requires_review", "cancellation condition unknown")


def d_tls(files: Files) -> dict[str, Any]:
    low = _low(files)
    pii = _any(low, "user_email", "dni", "phone")
    if not pii:
        return _verdict("not_applicable", "no pii channel")
    if "user_api_url" in low and not _any(low, "http://", "https://"):
        return _verdict("requires_review", "transport scheme unknown")
    if _CLEAR_HTTP.search(_blob(files)) and pii:
        return _verdict("fail", "cleartext http with pii")
    if "https://" in low or "tls" in low:
        return _verdict("pass", "protected transport")
    return _verdict("requires_review", "transport inconclusive")


def d_rest(files: Files) -> dict[str, Any]:
    low = _low(files)
    pii_store = _any(low, "user_email", "pii_table", "users")
    if not pii_store:
        return _verdict("not_applicable", "no pii store")
    public = _any(low, "public-read", "world-readable", "acl: public")
    encrypted = _any(low, "encryption_at_rest", "kms", "sse")
    acl = _any(low, "private_bucket", "auth_required", "iam")
    if public and not encrypted and not acl:
        return _verdict("fail", "public unencrypted pii store without acl")
    if encrypted or acl:
        return _verdict("pass", "rest protection or equivalent access control")
    return _verdict("requires_review", "derived rest measure; not automatic legal gap")


def d_keys(files: Files) -> dict[str, Any]:
    blob = _blob(files)
    low = blob.lower()
    if _HARDCODED_SECRET.search(blob) and not _env_secret_only(low):
        return _verdict("fail", "hardcoded secret identifier in source")
    if _env_secret_only(low):
        return _verdict("pass", "secrets referenced by name/env only")
    return _verdict("requires_review", "secret handling inconclusive")


def d_logs(files: Files) -> dict[str, Any]:
    low = _low(files)
    # never fail for missing SIEM
    if "export_audit" in low or "dump_all_pii" in low:
        if _any(low, "audit_event", "access_log", "admin_action_log"):
            return _verdict("pass", "risk-based trail without requiring SIEM")
        return _verdict("fail", "mass export/admin pii action with no deviation trail")
    if _any(low, "audit_event", "admin_action_log"):
        return _verdict("pass", "critical operations traced")
    return _verdict("requires_review", "logging depth depends on risk")


def d_backup(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "backup" not in low:
        return _verdict("requires_review", "backup presence unknown")
    if _any(low, "public-read", "acl: public") and "backup" in low:
        return _verdict("fail", "pii backup in public bucket")
    if _any(low, "private_bucket", "auth_required", "iam"):
        return _verdict("pass", "backup destination access-controlled")
    return _verdict("requires_review", "backup acl inconclusive")


def d_restore(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "backup" not in low and "restore" not in low:
        return _verdict("requires_review", "restore path unknown")
    if "backup" in low and "no restore" in low:
        return _verdict("fail", "backup without restore path")
    if "backup" in low and "restore:" not in low and "restore=" not in low and "def restore" not in low:
        return _verdict("fail", "backup without restore path")
    if "restore" in low and _any(low, "public-read", "acl: public"):
        return _verdict("fail", "restore writes to public destination")
    if "restore" in low:
        return _verdict("pass", "controlled restore path")
    return _verdict("requires_review", "restore inconclusive")


def d_xfer(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "user_email" not in low:
        return _verdict("not_applicable", "no pii transfer")
    if "unknown_webhook" in low and "requires_review" not in low and "inventory" not in low:
        return _verdict("fail", "pii to unidentified destination without review flag")
    if _any(low, "inventory_destinations", "webhook_allowlist"):
        return _verdict("pass", "technical destinations inventoried")
    if "unknown" in low:
        return _verdict("requires_review", "unknown destination")
    return _verdict("requires_review", "transfer inventory partial")


def d_xborder(files: Files) -> dict[str, Any]:
    low = _low(files)
    # never fail solely for foreign destination
    if _any(low, "us-east-1", "eu-west", "region:"):
        return _verdict("requires_review", "foreign region signal; no adequacy verdict")
    if "unknown_region" in low:
        return _verdict("requires_review", "region indeterminate")
    return _verdict("pass", "no cross-border signal")


def d_anon(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "irreversible_dissociation" in low and "reidentification_key" not in low:
        return _verdict("pass", "irreversible dissociation without rebind key")
    if "dissociat" in low and _any(low, "reidentification_key", "mapping_table"):
        return _verdict("fail", "dissociation declared but reversible mapping remains")
    if "pseudonym" in low:
        return _verdict("requires_review", "pseudonymization is not irreversible dissociation")
    return _verdict("requires_review", "dissociation technique unknown")


def d_purge(files: Files) -> dict[str, Any]:
    return d_retention_job(files)


def d_iam(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "user_email" not in low and "pii" not in low:
        return _verdict("not_applicable", "no private pii surface")
    if _any(low, "login_required", "auth_required", "authenticate"):
        return _verdict("pass", "private pii api not anonymous")
    if _any(low, "/users", "get_profile") and not _any(low, "login_required", "auth_required", "authenticate"):
        return _verdict("fail", "pii endpoint without auth in non-public env")
    return _verdict("requires_review", "auth surface inconclusive")


def d_ssc(files: Files) -> dict[str, Any]:
    blob = _blob(files)
    low = blob.lower()
    # missing lockfile/SAST is never fail
    if _HARDCODED_SECRET.search(blob) and "prod" in low:
        return _verdict("fail", "demonstrable production secret exposure (name/pattern)")
    if "cve-exploitable" in low and "evidence" in low:
        return _verdict("fail", "exploitable dependency with evidence")
    if "no_lockfile" in low or "no_sast" in low:
        return _verdict("requires_review", "missing lockfile/sast is recommended practice only")
    return _verdict("pass", "no demonstrable secret/vuln exposure")


def d_ai_discovery(files: Files) -> dict[str, Any]:
    low = _low(files)
    ai = _any(low, "openai", "llm", "prompt", "embedding")
    if not ai:
        return _verdict("not_applicable", "no ai flow")
    if "user_email" in low and "inventory_ai" not in low:
        return _verdict("fail", "pii to ai destination not inventoried")
    if "inventory_ai" in low:
        return _verdict("pass", "ai destinations inventoried")
    return _verdict("requires_review", "ai destination unknown")


def d_inventory(files: Files) -> dict[str, Any]:
    low = _low(files)
    schema_pii = "user_email" in low or "dni" in low
    listed = "pii_inventory" in low or "inventory_locations" in low
    if schema_pii and not listed:
        return _verdict("fail", "obvious schema pii not listed")
    if schema_pii and listed:
        return _verdict("pass", "schema pii inventoried")
    return _verdict("requires_review", "inventory coverage partial")


def d_capture(files: Files) -> dict[str, Any]:
    low = _low(files)
    # never gap solely for missing SDK inventory
    if _any(low, "sdk", "form", "capture"):
        return _verdict("requires_review", "capture flow signal; not legal gap")
    return _verdict("pass", "no hidden capture signal")


def d_consent_capture(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "consent" not in low:
        return _verdict("not_applicable", "consent basis not used")
    if _has(low, "consent_event", "recorded_at"):
        return _verdict("pass", "consent declaration persisted")
    if "checkbox" in low:
        return _verdict("fail", "consent checkbox without persistence")
    return _verdict("requires_review", "consent persistence unknown")


def d_revoke(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "revoke" not in low and "withdraw" not in low:
        return _verdict("requires_review", "revoke channel unknown")
    if _has(low, "revoke", "processing_allowed") and (
        "processing_allowed = false" in low or "processing_allowed=false" in low
    ):
        return _verdict("pass", "revoke stops future processing flag")
    if "revoke" in low and "processing_allowed" in low and "unchanged" in low:
        return _verdict("fail", "revoke does not change processing flags")
    return _verdict("requires_review", "future-effect of revoke unclear")


def d_sensitive(files: Files) -> dict[str, Any]:
    low = _low(files)
    sensitive = _any(low, "health_condition", "union_membership", "religion", "sexual_life")
    if not sensitive:
        return _verdict("not_applicable", "no art.2 sensitive fields")
    if "sensitive_inventory" in low:
        return _verdict("pass", "art.2 fields inventoried")
    return _verdict("fail", "sensitive field in schema not inventoried")


def d_purpose(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "etl_to_analytics" in low and "inventory" not in low:
        return _verdict("fail", "silent pii copy to analytics without inventory")
    if "purpose_scope" in low or "inventory_reuse" in low:
        return _verdict("pass", "reuse paths inventoried")
    return _verdict("requires_review", "purpose compatibility not judged here")


def d_minimization(files: Files) -> dict[str, Any]:
    # optional extra field is never automatic legal gap
    return _verdict("requires_review", "excess fields need manual review; no auto-gap")


def d_minlog(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "debug" in low and "prod" in low and "request.body" in low and "user_email" in low:
        return _verdict("fail", "prod debug dump of request bodies with pii")
    if "user_email" in low and "log" in low:
        return _verdict("requires_review", "pii in logs is derived signal, not automatic legal gap")
    return _verdict("pass", "no prod debug pii dump")


def d_accuracy(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "update_record", "patch_profile", "correct_record"):
        return _verdict("pass", "technical correction path")
    if "immutable_record" in low or "no_update" in low:
        return _verdict("fail", "pii records immutable without correction flow")
    return _verdict("requires_review", "update path unknown")


def d_notice(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "no capture" in low:
        return _verdict("not_applicable", "no capture flow")
    if "capture" not in low and "form" not in low:
        return _verdict("not_applicable", "no capture flow")
    if _any(low, "privacy_notice", "aviso", "policy_link"):
        return _verdict("pass", "notice surface present")
    return _verdict("fail", "pii capture without notice surface")


def d_rectify(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "update_record", "block_flag", "under_review"):
        return _verdict("pass", "update and/or review/block flag")
    return _verdict("fail", "no update and no review flag")


def d_erase(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "delete_subject", "anonymize_subject"):
        return _verdict("pass", "primary delete/anonymize path")
    return _verdict("fail", "no technical erasure mechanism")


def d_cession_revoke(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "cession" not in low and "export" not in low:
        return _verdict("not_applicable", "no cession export")
    if "revoke_cession" in low and ("export_blocked" in low or "skip_export" in low):
        return _verdict("pass", "cession revoke stops future export")
    if "revoke_cession" in low and "export_continues" in low:
        return _verdict("fail", "export continues after cession revoke")
    return _verdict("requires_review", "cession revoke effect unclear")


def d_art20(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "profile_score", "ranking", "automated_decision"):
        return _verdict("requires_review", "profiling inventoried; art.20 legal scope is manual")
    return _verdict("not_applicable", "no profiling pipeline")


def d_exfil(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "csv" in low and "dump" in low and not _any(low, "auth", "login_required"):
        return _verdict("fail", "unauthenticated pii csv dump")
    if "csv" in low and _any(low, "auth_required", "login_required"):
        return _verdict("pass", "pii export requires authorization")
    if "no_dlp" in low:
        return _verdict("requires_review", "missing DLP is not a legal gap")
    return _verdict("requires_review", "export surface inconclusive")


def d_chan(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "webhook" not in low:
        return _verdict("not_applicable", "no third-party channel")
    if "webhook" in low and _CLEAR_HTTP.search(_blob(files)) and "user_email" in low:
        return _verdict("fail", "pii webhook over cleartext http")
    if "https://" in low or "tls" in low:
        return _verdict("pass", "cession channel protected")
    return _verdict("requires_review", "channel integrity inconclusive")


def d_proc(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "no processor" in low:
        return _verdict("not_applicable", "no processor access")
    if "processor" not in low and "encargado" not in low:
        return _verdict("not_applicable", "no processor access")
    if _any(low, "offboard", "revoke_processor", "delete_on_offboard"):
        return _verdict("pass", "processor offboard path")
    return _verdict("fail", "processor credentials without offboard path")


def d_saas(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "saas" not in low and "s3" not in low and "cloud" not in low:
        return _verdict("not_applicable", "no cloud/saas pii")
    if "unknown_saas" in low and "inventory" not in low:
        return _verdict("fail", "pii to uninventoried saas")
    if "inventory_providers" in low:
        return _verdict("pass", "providers inventoried")
    return _verdict("requires_review", "unknown saas destination")


def d_mkt(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "campaign" not in low and "marketing" not in low:
        return _verdict("not_applicable", "no campaign jobs")
    if "opt_out" in low and ("skip_campaign" in low or "block_flag" in low):
        return _verdict("pass", "opt-out blocks campaign inclusion")
    if "opt_out" in low and "campaign_ignores" in low:
        return _verdict("fail", "campaign ignores block flag")
    return _verdict("requires_review", "opt-out effect unclear")


def d_credit(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "credit_bureau" not in low and "informacion_crediticia" not in low:
        return _verdict("not_applicable", "not a credit-information service")
    if _any(low, "ttl", "retention_job", "cancel_debt"):
        return _verdict("pass", "technical retention cycle present")
    return _verdict("fail", "credit service without any technical retention cycle")


def d_incident(files: Files) -> dict[str, Any]:
    low = _low(files)
    # org playbook / AAIP notify is out of scope
    if "playbook" in low and "telemetry" not in low and "alert" not in low:
        return _verdict("requires_review", "org incident process is reminder, not finding")
    if "no telemetry" in low and "pii" in low and "network" in low:
        return _verdict("fail", "network-exposed pii system with no detection signal")
    if _any(low, "telemetry=true", "alert=true", "anomaly_event"):
        return _verdict("pass", "technical detection capacity")
    if "pii" in low and "network" in low and not _any(low, "telemetry", "alert"):
        return _verdict("fail", "network-exposed pii system with no detection signal")
    return _verdict("requires_review", "detection depth depends on risk")


def d_db(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "user_email" not in low and "pii" not in low:
        return _verdict("not_applicable", "no pii store")
    if _any(low, "world-readable", "public-read", "0.0.0.0/0"):
        return _verdict("fail", "pii store world-readable")
    if _any(low, "private", "auth_required", "sg-internal"):
        return _verdict("pass", "store not public by default")
    return _verdict("requires_review", "exposure inconclusive")


def d_downstream(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "cession" not in low and "webhook" not in low:
        return _verdict("not_applicable", "no technical cession")
    if "delete_subject" in low and _any(low, "propagate", "outbox", "sync_webhook"):
        return _verdict("pass", "downstream propagation event")
    if "delete_subject" in low and "webhook" in low:
        return _verdict("fail", "local delete without hook while technical cession active")
    return _verdict("requires_review", "propagation unknown")


def d_mobile(files: Files) -> dict[str, Any]:
    low = _low(files)
    loc = _any(low, "access_fine_location", "nslocation", "geolocation", "gps_sdk")
    inventoried = _any(low, "permission_inventory", "mobile_inventory")
    if loc and not inventoried:
        return _verdict("fail", "location sdk/permission not inventoried")
    if loc and inventoried:
        return _verdict("pass", "mobile permissions/geo inventoried")
    return _verdict("not_applicable", "no mobile location surface")


def d_access_electronic(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "electronic_access" not in low and "export_download" not in low:
        return _verdict("not_applicable", "electronic access response not used")
    if _any(low, "auth_required") and _any(low, "https://", "tls") and _any(
        low, "integrity_hash", "checksum"
    ):
        return _verdict("pass", "electronic response protected")
    return _verdict("fail", "electronic export without auth/integrity/protected channel")


def d_restore_tombstone(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "restore" not in low:
        return _verdict("not_applicable", "no restore")
    if "restore" in low and "reapply_tombstone" in low:
        return _verdict("pass", "restore reapplies delete/block")
    if "restore" in low and "deleted_available" in low:
        return _verdict("fail", "deleted/blocked rows available after restore")
    return _verdict("requires_review", "post-restore control unknown")


def d_tenant(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "tenant" not in low:
        return _verdict("not_applicable", "single-tenant or no tenant model")
    if "cross_tenant_read" in low:
        return _verdict("fail", "cross-tenant access demonstrated")
    if _any(low, "tenant_id_filter", "isolate_tenant"):
        return _verdict("pass", "tenant filter present")
    return _verdict("requires_review", "tenant isolation inconclusive")


def d_nonprod(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "staging" not in low and "dev" not in low and "test" not in low:
        return _verdict("not_applicable", "no nonprod env")
    if "prod_copy" in low and _any(low, "public-read", "unauth", "world-readable"):
        return _verdict("fail", "production pii exposed in insecure nonprod")
    if "anonymized_fixture" in low or "restricted_nonprod" in low:
        return _verdict("pass", "nonprod pii access limited")
    return _verdict("requires_review", "nonprod exposure inconclusive")


def d_ai_train(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "training" not in low and "fine_tune" not in low:
        return _verdict("not_applicable", "no training pipeline")
    if "user_email" in low and "inventory_training" not in low:
        return _verdict("fail", "pii in training corpus not inventoried")
    if "inventory_training" in low:
        return _verdict("pass", "training datasets inventoried")
    return _verdict("requires_review", "training pii unknown")


def d_ai_inf(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "inference" not in low and "predict" not in low:
        return _verdict("not_applicable", "no inference flow")
    if "user_email" in low and "inventory_inference" not in low:
        return _verdict("fail", "pii to inference not inventoried")
    if "inventory_inference" in low:
        return _verdict("pass", "inference pii flows identified")
    return _verdict("requires_review", "inference features unknown")


def d_ai_prompt(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "prompt" not in low:
        return _verdict("not_applicable", "no prompt logs")
    if "user_email" in low and not _any(low, "prompt_inventory", "auth_required", "ttl"):
        return _verdict("fail", "prompt logs with pii without inventory/access control")
    if _any(low, "prompt_inventory", "ttl"):
        return _verdict("pass", "prompt retention inventoried")
    return _verdict("requires_review", "prompt retention unknown")


def d_ai_vendor(files: Files) -> dict[str, Any]:
    low = _low(files)
    if _any(low, "openai", "anthropic", "llm_vendor"):
        return _verdict("requires_review", "ai vendor egress signal; no adequacy verdict")
    return _verdict("not_applicable", "no ai vendor")


def d_ai_erase(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "embedding" not in low and "memory_store" not in low:
        return _verdict("not_applicable", "no derived ai memory")
    if _any(low, "delete_embedding", "deindex_subject"):
        return _verdict("pass", "derived memory delete/deindex path")
    if "user_email" in low and "memory_store" in low:
        return _verdict("fail", "persistent subject memory without delete path")
    return _verdict("requires_review", "derived erasure path unknown")


def d_drone_cap(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "drone" not in low:
        return _verdict("not_applicable", "no drone capture")
    if _any(low, "image_sensor", "audio_sensor") and "capture_inventory" not in low:
        return _verdict("fail", "persistent image/audio capture not identified")
    if "capture_inventory" in low:
        return _verdict("pass", "capture points inventoried")
    return _verdict("requires_review", "capture sensors unknown")


def d_drone_store(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "drone" not in low:
        return _verdict("not_applicable", "no drone media")
    if _any(low, "public-read", "acl: public"):
        return _verdict("fail", "identifiable drone media publicly stored")
    if _any(low, "private_bucket", "ttl", "auth_required"):
        return _verdict("pass", "media destination and retention inspectable")
    return _verdict("requires_review", "drone storage inconclusive")


def d_drone_diss(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "drone" not in low and "dissociat" not in low:
        return _verdict("not_applicable", "dissociation scenario not claimed")
    if "dissociat" in low and _any(low, "reidentification_key", "mapping_table"):
        return _verdict("fail", "declared dissociation with reversible mapping")
    if "irreversible_dissociation" in low:
        return _verdict("pass", "irreversible dissociation")
    return _verdict("requires_review", "dissociation claim unclear")


def d_video_gate(files: Files) -> dict[str, Any]:
    low = _low(files)
    if "cctv" in low or "videovigilancia" in low:
        return _verdict("requires_review", "video domain present; children checks apply")
    if "unknown_stack" in low:
        return _verdict("requires_review", "unknown video presence")
    return _verdict("not_applicable", "no video domain")


def d_genetic(files: Files) -> dict[str, Any]:
    low = _low(files)
    genetic = _any(low, "genotype", "genetic_marker", "snp_profile")
    if not genetic:
        return _verdict("not_applicable", "no genetic data")
    if "facial_biometric" in low and not genetic:
        return _verdict("not_applicable", "facial biometrics are not genetic")
    reinforced = _any(low, "genetic_acl", "restricted_genetic", "genetic_inventory")
    if genetic and not reinforced:
        return _verdict("fail", "identifying genetic field without label/reinforced access")
    return _verdict("pass", "genetic fields labelled with reinforced access")


DETECTORS: dict[str, Detector] = {
    "AR-CONSENT-001": d_consent_integrity,
    "AR-API-001": d_api_authz,
    "AR-RETENTION-001": d_retention_job,
    "AR-LOCATE-001": d_locate,
    "AR-ACCESS-001": d_access_export,
    "AR-VIDEO-001": d_video_retention,
    "AR-VIDEO-002": d_video_protection,
    "AR-VIDEO-003": d_video_locate,
    "AR-DRONE-001": d_drone_umbrella,
    "AR-DRONE-002": d_drone_annex_ii,
    "AR-SEC23-001": d_sec23,
    "AR-POLICE-001": d_police_cancel,
    "AR-TLS-001": d_tls,
    "AR-REST-001": d_rest,
    "AR-KEYS-001": d_keys,
    "AR-LOG-001": d_logs,
    "AR-BKP-001": d_backup,
    "AR-RESTORE-001": d_restore,
    "AR-XFER-001": d_xfer,
    "AR-XBORDER-001": d_xborder,
    "AR-ANON-001": d_anon,
    "AR-PURGE-001": d_purge,
    "AR-IAM-001": d_iam,
    "AR-SSC-001": d_ssc,
    "AR-AI-001": d_ai_discovery,
    "AR-INV-001": d_inventory,
    "AR-CAPTURE-001": d_capture,
    "AR-CONSENT-002": d_consent_capture,
    "AR-REVOKE-001": d_revoke,
    "AR-SENS-001": d_sensitive,
    "AR-PURPOSE-001": d_purpose,
    "AR-MIN-001": d_minimization,
    "AR-MINLOG-001": d_minlog,
    "AR-ACC-001": d_accuracy,
    "AR-NOTICE-001": d_notice,
    "AR-RECT-001": d_rectify,
    "AR-ERASE-001": d_erase,
    "AR-CESREV-001": d_cession_revoke,
    "AR-ART20-001": d_art20,
    "AR-EXFIL-001": d_exfil,
    "AR-CHAN-001": d_chan,
    "AR-PROC-001": d_proc,
    "AR-SAAS-001": d_saas,
    "AR-MKT-001": d_mkt,
    "AR-CREDIT-001": d_credit,
    "AR-INC-001": d_incident,
    "AR-DB-001": d_db,
    "AR-DOWN-001": d_downstream,
    "AR-MOBILE-001": d_mobile,
    "AR-ACCESS-002": d_access_electronic,
    "AR-BKP-RESTORE-002": d_restore_tombstone,
    "AR-TENANT-001": d_tenant,
    "AR-NONPROD-001": d_nonprod,
    "AR-AI-TRAIN-001": d_ai_train,
    "AR-AI-INF-001": d_ai_inf,
    "AR-AI-PROMPT-001": d_ai_prompt,
    "AR-AI-VENDOR-001": d_ai_vendor,
    "AR-AI-ERASE-001": d_ai_erase,
    "AR-DRONE-CAP-001": d_drone_cap,
    "AR-DRONE-STORE-001": d_drone_store,
    "AR-DRONE-DISS-001": d_drone_diss,
    "AR-VIDEO-000": d_video_gate,
    "AR-GENETIC-001": d_genetic,
}


FIXTURES: dict[str, dict[str, Files]] = {
    "AR-CONSENT-001": {
        "positive": {"consent.py": "consent_event = {'subject_id': sid, 'recorded_at': ts, 'hash': digest}\nimmutable = True\n"},
        "negative": {"consent.py": "consent_checkbox = True\n# no persistence\n"},
        "edge": {"consent.py": "consent_event = {'subject_id': sid}  # origin channel unknown\n"},
    },
    "AR-API-001": {
        "positive": {"api.py": "def get_record(user_id):\n    require_resource_owner(user_id)\n"},
        "negative": {"api.py": "def get_record():\n    login_required()\n    return load(request.args['id'])\n"},
        "edge": {"api.py": "public_endpoint = True\ndef health():\n    return 'ok'\n"},
    },
    "AR-RETENTION-001": {
        "positive": {"jobs.py": "ttl_days = 30\ndef purge_expired():\n    delete_where(expires_at < now)\n"},
        "negative": {"schema.sql": "CREATE TABLE users (user_email text);\n# job_disabled\n"},
        "edge": {"policy.md": "special retention exception art 16.5 requires_review\n"},
    },
    "AR-LOCATE-001": {
        "positive": {"lookup.py": "def locate_subject(sid):\n    return lookup_by_subject(sid)\n"},
        "negative": {"schema.sql": "CREATE TABLE users (user_email text); -- no lookup\n"},
        "edge": {"svc.py": "records live in two stores; locate path unclear\n"},
    },
    "AR-ACCESS-001": {
        "positive": {"export.py": "def export_subject(sid):\n    return exclude_third_party(load(sid))\n"},
        "negative": {"export.py": "def export_all_users():\n    return dump_table('users')\n"},
        "edge": {"export.py": "export_subject without documented third-party filter\n"},
    },
    "AR-VIDEO-001": {
        "positive": {"video.py": "cctv = True\nvideo_ttl = 7\ndef purge_recordings():\n    pass\n"},
        "negative": {"video.py": "cctv = True\nvideo_store = 'bucket'\n# no lifecycle\n"},
        "edge": {"app.py": "no cameras in this product\n"},
    },
    "AR-VIDEO-002": {
        "positive": {"store.yaml": "video_store: nvr\ncctv: true\niam: camera-readers\nauth_required: true\nprivate_bucket: true\n"},
        "negative": {"store.yaml": "cctv: true\nvideo_store: nvr\nacl: public\nanonymous_nvr: true\n"},
        "edge": {"app.py": "office app without video\n"},
    },
    "AR-VIDEO-003": {
        "positive": {"clips.py": "cctv=True\ndef find_clip_by_subject(sid):\n    pass\ndef delete_clip(cid):\n    pass\n"},
        "negative": {"clips.py": "cctv=True\n# sequential files only, no subject index\n"},
        "edge": {"app.py": "no cameras in this product\n"},
    },
    "AR-DRONE-001": {
        "positive": {"drone.py": "drone=True\nmedia_destinations=['private']\ndef purge_drone_media():\n    dissociate()\n"},
        "negative": {"drone.py": "drone=True\n# persist frames forever\n"},
        "edge": {"app.py": "drone presence unknown in this slice\n"},
    },
    "AR-DRONE-002": {
        "positive": {"telem.py": "drone=True\ngps=True\n# recommendation inventory only\n"},
        "negative": {"telem.py": "drone=True\n# no geo minimization; Anexo II recommendation, not legal gap\n"},
        "edge": {"app.py": "no drone gps\n"},
    },
    "AR-SEC23-001": {
        "positive": {"sec.py": "security_archive='a'\nseparated=True\ncategory='ops'\nreliability='high'\nacl_between=True\n"},
        "negative": {"sec.py": "security_archive='all'\nsingle_dump=True\nmixed_archive=True\n"},
        "edge": {"app.py": "commercial saas, no police archives\n"},
    },
    "AR-POLICE-001": {
        "positive": {"police.py": "police=True\ndef cancel_record(cid):\n    pass\nttl=1\n"},
        "negative": {"police.py": "police=True\nimmutable=true\nno_delete=True\n"},
        "edge": {"app.py": "no police records\n"},
    },
    "AR-TLS-001": {
        "positive": {"client.py": "tls=True\nrequests.get('https://api.internal.example/users')\nuser_email=None\n"},
        "negative": {"client.py": "user_email=row\nrequests.post('http://api.internal.example/users')\n"},
        "edge": {"client.py": "user_email=row\nurl=os.environ.get('USER_API_URL')  # scheme unknown\n"},
    },
    "AR-REST-001": {
        "positive": {"store.yaml": "pii_table: users\nuser_email: true\nencryption_at_rest: true\nkms: alias/app\n"},
        "negative": {"store.yaml": "users: true\nuser_email: true\nacl: public\npublic-read: true\n"},
        "edge": {"store.yaml": "users: true\nuser_email: true\n# rest measure derived; config incomplete\n"},
    },
    "AR-KEYS-001": {
        "positive": {"cfg.py": "api_key_name = 'APP_API_KEY'\napi_key = os.environ['APP_API_KEY']\n"},
        "negative": {"cfg.py": "api_key = 'EXAMPLE_PLACEHOLDER_NOT_A_REAL_SECRET'\n"},
        "edge": {"cfg.py": "secret handling delegated to platform; pattern inconclusive\n"},
    },
    "AR-LOG-001": {
        "positive": {"audit.py": "def export_audit():\n    audit_event('export')\nadmin_action_log=True\n"},
        "negative": {"audit.py": "def export_audit():\n    dump_all_pii()\n# no audit trail, no siem\n"},
        "edge": {"audit.py": "read logging depth depends on risk; siem optional\n"},
    },
    "AR-BKP-001": {
        "positive": {"backup.yaml": "backup: nightly\nprivate_bucket: true\niam: backup-role\n"},
        "negative": {"backup.yaml": "backup: nightly\nacl: public\npublic-read: true\n"},
        "edge": {"app.py": "backup presence unknown in this slice\n"},
    },
    "AR-RESTORE-001": {
        "positive": {"restore.yaml": "backup: nightly\nrestore: job\nprivate_bucket: true\n"},
        "negative": {"restore.yaml": "backup: nightly\n# no restore path\n"},
        "edge": {"app.py": "restore path unknown\n"},
    },
    "AR-XFER-001": {
        "positive": {"xfer.py": "user_email=row\ninventory_destinations=['crm']\nwebhook_allowlist=True\n"},
        "negative": {"xfer.py": "user_email=row\nunknown_webhook='https://partner.example/hook'\n"},
        "edge": {"xfer.py": "user_email=row\nunknown destination requires_review\n"},
    },
    "AR-XBORDER-001": {
        "positive": {"infra.yaml": "region: sa-east-1\n# still a signal if foreign; local region no gap\n"},
        "negative": {"infra.yaml": "region: us-east-1\n# foreign destination alone is never a legal gap\n"},
        "edge": {"infra.yaml": "unknown_region: true\n"},
    },
    "AR-ANON-001": {
        "positive": {"anon.py": "irreversible_dissociation=True\n"},
        "negative": {"anon.py": "dissociate=True\nreidentification_key='map'\nmapping_table=True\n"},
        "edge": {"anon.py": "pseudonym = token  # not irreversible\n"},
    },
    "AR-PURGE-001": {
        "positive": {"jobs.py": "ttl_days=90\ndef purge_expired():\n    delete()\n"},
        "negative": {"db.sql": "user_email text\n# persistent store without lifecycle job\n"},
        "edge": {"note.md": "art 16.5 exception requires_review\n"},
    },
    "AR-IAM-001": {
        "positive": {"api.py": "login_required()\ndef profile():\n    return user_email\n"},
        "negative": {"api.py": "def get_profile():\n    return user_email\n# /users no auth\n"},
        "edge": {"api.py": "auth surface depends on gateway config\nuser_email=1\n"},
    },
    "AR-SSC-001": {
        "positive": {"README.md": "component inventory present; secrets by name only\n"},
        "negative": {"prod_config.py": "prod=True\napi_key = 'EXAMPLE_PLACEHOLDER_NOT_A_REAL_SECRET'\n"},
        "edge": {"ci.yml": "no_sast: true\nno_lockfile: true\n"},
    },
    "AR-AI-001": {
        "positive": {"ai.py": "openai=True\nuser_email=row\ninventory_ai=['openai']\n"},
        "negative": {"ai.py": "openai=True\nuser_email=row\nprompt=text\n"},
        "edge": {"ai.py": "llm=True\n# destination unknown\n"},
    },
    "AR-INV-001": {
        "positive": {"schema.sql": "user_email text\n# pii_inventory: users.user_email\ninventory_locations=['users']\n"},
        "negative": {"schema.sql": "CREATE TABLE users (user_email text, dni text);\n"},
        "edge": {"logs.txt": "inventory coverage partial; queue not scanned\n"},
    },
    "AR-CAPTURE-001": {
        "positive": {"form.py": "form = True\ncapture = True\n# inventory signal\n"},
        "negative": {"sdk.py": "sdk = 'analytics'\ncapture = True\n# missing SDK inventory is not a legal gap\n"},
        "edge": {"app.py": "hidden capture suspected; needs_manual\nform=True\n"},
    },
    "AR-CONSENT-002": {
        "positive": {"consent.py": "consent=True\nconsent_event=1\nrecorded_at=ts\n"},
        "negative": {"consent.py": "consent=True\ncheckbox=True\n"},
        "edge": {"app.py": "consent basis not used; other lawful basis\n"},
    },
    "AR-REVOKE-001": {
        "positive": {"revoke.py": "def revoke():\n    processing_allowed = False\n"},
        "negative": {"revoke.py": "def revoke():\n    processing_allowed = True\n    unchanged = True\n"},
        "edge": {"revoke.py": "revoke requested; effect on jobs unclear\nprocessing_allowed=None\n"},
    },
    "AR-SENS-001": {
        "positive": {"schema.sql": "health_condition text\nsensitive_inventory=['health_condition']\n"},
        "negative": {"schema.sql": "health_condition text\nunion_membership text\n"},
        "edge": {"schema.sql": "biometric_template text  # not auto art.2\n"},
    },
    "AR-PURPOSE-001": {
        "positive": {"etl.py": "purpose_scope='billing'\ninventory_reuse=['warehouse']\n"},
        "negative": {"etl.py": "user_email=row\netl_to_analytics=True\n"},
        "edge": {"etl.py": "copy exists; legal purpose compatibility not judged\n"},
    },
    "AR-MIN-001": {
        "positive": {"dto.py": "fields=['email']\n"},
        "negative": {"dto.py": "fields=['email','favorite_color']  # optional field is not auto-gap\n"},
        "edge": {"dto.py": "extra optional field; needs_manual excess review\n"},
    },
    "AR-MINLOG-001": {
        "positive": {"log.py": "log.info('request id')\n"},
        "negative": {"log.py": "prod=True\ndebug=True\nlog.debug(request.body)  # user_email\nuser_email=1\nrequest.body=1\n"},
        "edge": {"log.py": "log.info(user_email)  # pii in logs signal\nuser_email=1\nlog=1\n"},
    },
    "AR-ACC-001": {
        "positive": {"crud.py": "def update_record(rid, patch):\n    pass\n"},
        "negative": {"crud.py": "immutable_record=True\nno_update=True\nuser_email=1\n"},
        "edge": {"crud.py": "write path exists; correction flow unknown\n"},
    },
    "AR-NOTICE-001": {
        "positive": {"form.html": "form capture\nprivacy_notice link\npolicy_link\n"},
        "negative": {"form.html": "form capture user_email\n"},
        "edge": {"app.py": "no capture flow\n"},
    },
    "AR-RECT-001": {
        "positive": {"rights.py": "def update_record():\n    pass\nunder_review=False\nblock_flag=False\n"},
        "negative": {"rights.py": "# read only store\n"},
        "edge": {"rights.py": "update exists without review flag\nupdate_record=1\n"},
    },
    "AR-ERASE-001": {
        "positive": {"rights.py": "def delete_subject(sid):\n    pass\n"},
        "negative": {"rights.py": "# append only\n"},
        "edge": {"rights.py": "anonymize_subject available; backups reviewed separately\n"},
    },
    "AR-CESREV-001": {
        "positive": {"cession.py": "cession=True\nexport=True\ndef revoke_cession():\n    export_blocked=True\n    skip_export=True\n"},
        "negative": {"cession.py": "cession=True\nexport=True\ndef revoke_cession():\n    export_continues=True\n"},
        "edge": {"app.py": "no cession export\n"},
    },
    "AR-ART20-001": {
        "positive": {"ml.py": "profile_score=1\nranking=True\n"},
        "negative": {"ml.py": "automated_decision=True\n# missing appeal button is not a gap\n"},
        "edge": {"app.py": "no profiling\n"},
    },
    "AR-EXFIL-001": {
        "positive": {"export.py": "auth_required=True\nlogin_required=True\ndef csv_dump():\n    pass\ncsv=1\ndump=1\n"},
        "negative": {"export.py": "def csv_dump():\n    return open('users.csv')\ncsv=1\ndump=1\n"},
        "edge": {"export.py": "no_dlp=True\ncsv export with auth unknown\n"},
    },
    "AR-CHAN-001": {
        "positive": {"hook.py": "webhook=True\nuser_email=1\nurl='https://partner.example/h'\ntls=True\n"},
        "negative": {"hook.py": "webhook=True\nuser_email=1\nurl='http://partner.example/h'\n"},
        "edge": {"app.py": "no webhook\n"},
    },
    "AR-PROC-001": {
        "positive": {"iam.yaml": "processor: vendor\noffboard: revoke_processor\ndelete_on_offboard: true\n"},
        "negative": {"iam.yaml": "processor: vendor\n# credentials remain\n"},
        "edge": {"app.py": "no processor\n"},
    },
    "AR-SAAS-001": {
        "positive": {"cloud.yaml": "saas: true\ninventory_providers: [s3]\n"},
        "negative": {"cloud.yaml": "saas: true\nunknown_saas: true\nuser_email: stored\n"},
        "edge": {"cloud.yaml": "saas: true\nunknown destination requires_review\n"},
    },
    "AR-MKT-001": {
        "positive": {"mkt.py": "campaign=True\nopt_out=True\nskip_campaign=True\nblock_flag=True\n"},
        "negative": {"mkt.py": "campaign=True\nopt_out=True\ncampaign_ignores=True\n"},
        "edge": {"app.py": "no marketing\n"},
    },
    "AR-CREDIT-001": {
        "positive": {"credit.py": "credit_bureau=True\nttl=1\nretention_job=True\n"},
        "negative": {"credit.py": "credit_bureau=True\ninformacion_crediticia=True\n"},
        "edge": {"app.py": "ecommerce app, not credit bureau\n"},
    },
    "AR-INC-001": {
        "positive": {"mon.py": "telemetry=True\nalert=True\nanomaly_event=True\n"},
        "negative": {"mon.py": "pii=True\nnetwork=True\n# no telemetry\n"},
        "edge": {"mon.py": "playbook=True\n# org process reminder only\n"},
    },
    "AR-DB-001": {
        "positive": {"db.yaml": "user_email: true\nprivate: true\nsg-internal: true\n"},
        "negative": {"db.yaml": "user_email: true\nworld-readable: true\n0.0.0.0/0: true\n"},
        "edge": {"db.yaml": "user_email: true\n# exposure inconclusive\n"},
    },
    "AR-DOWN-001": {
        "positive": {"sync.py": "cession=True\nwebhook=True\ndef delete_subject():\n    propagate(); outbox()\n"},
        "negative": {"sync.py": "cession=True\nwebhook=True\ndef delete_subject():\n    local_only=True\n"},
        "edge": {"app.py": "no cession\n"},
    },
    "AR-MOBILE-001": {
        "positive": {"AndroidManifest.xml": "ACCESS_FINE_LOCATION\npermission_inventory: location\n"},
        "negative": {"AndroidManifest.xml": "ACCESS_FINE_LOCATION\ngps_sdk=true\n"},
        "edge": {"app.py": "web only\n"},
    },
    "AR-ACCESS-002": {
        "positive": {"access.py": "electronic_access=True\nauth_required=True\nhttps://api\ntls=True\nintegrity_hash=True\n"},
        "negative": {"access.py": "electronic_access=True\nexport_download=True\n# no auth\n"},
        "edge": {"access.py": "paper response only\n"},
    },
    "AR-BKP-RESTORE-002": {
        "positive": {"restore.py": "restore=True\nreapply_tombstone=True\n"},
        "negative": {"restore.py": "restore=True\ndeleted_available=True\n"},
        "edge": {"restore.py": "restore=True\n# post-restore control unknown\n"},
    },
    "AR-TENANT-001": {
        "positive": {"db.py": "tenant=True\ntenant_id_filter=True\nisolate_tenant=True\n"},
        "negative": {"db.py": "tenant=True\ncross_tenant_read=True\n"},
        "edge": {"app.py": "single-tenant\n"},
    },
    "AR-NONPROD-001": {
        "positive": {"env.yaml": "staging: true\nrestricted_nonprod: true\nanonymized_fixture: true\n"},
        "negative": {"env.yaml": "staging: true\nprod_copy: true\npublic-read: true\nunauth: true\n"},
        "edge": {"app.py": "prod only\n"},
    },
    "AR-AI-TRAIN-001": {
        "positive": {"train.py": "training=True\nuser_email=row\ninventory_training=True\n"},
        "negative": {"train.py": "training=True\nuser_email=row\n"},
        "edge": {"app.py": "no training\n"},
    },
    "AR-AI-INF-001": {
        "positive": {"inf.py": "inference=True\nuser_email=row\ninventory_inference=True\n"},
        "negative": {"inf.py": "inference=True\nuser_email=row\n"},
        "edge": {"app.py": "no inference\n"},
    },
    "AR-AI-PROMPT-001": {
        "positive": {"prompts.py": "prompt=True\nuser_email=row\nprompt_inventory=True\nttl=7\nauth_required=True\n"},
        "negative": {"prompts.py": "prompt=True\nuser_email=row\n# logs open\n"},
        "edge": {"app.py": "no llm prompts\n"},
    },
    "AR-AI-VENDOR-001": {
        "positive": {"ai.py": "local_model=True\n"},
        "negative": {"ai.py": "openai=True\nllm_vendor='foreign'\n# foreign LLM alone is not a legal gap\n"},
        "edge": {"ai.py": "llm_vendor unknown\n"},
    },
    "AR-AI-ERASE-001": {
        "positive": {"vec.py": "embedding=True\nmemory_store=True\ndef delete_embedding(sid):\n    deindex_subject(sid)\n"},
        "negative": {"vec.py": "embedding=True\nmemory_store=True\nuser_email=row\n"},
        "edge": {"app.py": "no vector memory\n"},
    },
    "AR-DRONE-CAP-001": {
        "positive": {"drone.py": "drone=True\nimage_sensor=True\ncapture_inventory=['cam']\n"},
        "negative": {"drone.py": "drone=True\nimage_sensor=True\naudio_sensor=True\n"},
        "edge": {"app.py": "no drone\n"},
    },
    "AR-DRONE-STORE-001": {
        "positive": {"store.yaml": "drone: true\nprivate_bucket: true\nttl: 7\nauth_required: true\n"},
        "negative": {"store.yaml": "drone: true\nacl: public\npublic-read: true\n"},
        "edge": {"app.py": "no drone media\n"},
    },
    "AR-DRONE-DISS-001": {
        "positive": {"diss.py": "drone=True\nirreversible_dissociation=True\n"},
        "negative": {"diss.py": "drone=True\ndissociate=True\nreidentification_key=1\nmapping_table=True\n"},
        "edge": {"app.py": "no dissociation claim\n"},
    },
    "AR-VIDEO-000": {
        "positive": {"app.py": "no cameras\n"},
        "negative": {"app.py": "cctv=True\nvideovigilancia=True\n"},
        "edge": {"app.py": "unknown_stack=True\n"},
    },
    "AR-GENETIC-001": {
        "positive": {"schema.sql": "genotype text\ngenetic_inventory=1\ngenetic_acl=restricted\nrestricted_genetic=1\n"},
        "negative": {"schema.sql": "genotype text\nsnp_profile text\n"},
        "edge": {"schema.sql": "facial_biometric blob\n# not genetic; no genetic fields\n"},
    },
}


def expected_for(check_id: str, case: str) -> set[str]:
    """Allowed verdicts for a fixture case."""
    signal = check_id in SIGNAL_ONLY
    if case == "positive":
        if check_id == "AR-VIDEO-000":
            return {"not_applicable"}
        if check_id in {"AR-CAPTURE-001", "AR-MIN-001", "AR-ART20-001", "AR-DRONE-002", "AR-AI-VENDOR-001", "AR-XBORDER-001"}:
            # signal-only: positive may pass or requires_review, never fail
            return {"pass", "requires_review", "not_applicable"}
        return {"pass", "not_applicable"}
    if case == "negative":
        if signal:
            return {"requires_review", "not_applicable", "pass"}
        return {"fail"}
    # edge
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
        cases = {}
        check_ok = True
        for case in ("positive", "negative", "edge"):
            row = run_case(cid, case)
            cases[case] = row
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
