#!/usr/bin/env python3
"""CO-* inspection-check fixture runtime.

Synthetic +/-/edge trees only. Detectors report verdicts and path/identifier
names — never secret or PII values. A passing fixture suite does not certify
a product, does not change review_status, and does not mark scanner coverage
as verified.

Colombia-specific anti-false-gap: inventory absence alone, foreign destination
alone, and simple cross-border transit never force fail on the − case.
"""

from __future__ import annotations

import re
from typing import Any, Callable

Files = dict[str, str]
Detector = Callable[[Files], dict[str, Any]]

SIGNAL_ONLY = frozenset(
    {
        "CO-INVENTORY-001",
        "CO-COLLECT-001",
        "CO-XBORDER-001",
        "CO-USE-001",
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


def _make_detector(
    *,
    pass_all: tuple[str, ...],
    pass_any: tuple[str, ...] = (),
    fail_any: tuple[str, ...],
    domain_any: tuple[str, ...],
    na_any: tuple[str, ...],
    signal_only: bool = False,
) -> Detector:
    def detect(files: Files) -> dict[str, Any]:
        low = _low(files)
        if _any(low, *na_any):
            return _verdict("not_applicable", "domain not active")
        if _has(low, *pass_all) and (not pass_any or _any(low, *pass_any)):
            return _verdict("pass", "control markers present")
        if signal_only:
            if _any(low, *domain_any):
                return _verdict("requires_review", "signal only; not an auto gap")
            return _verdict("requires_review", "signal inconclusive")
        if _any(low, *fail_any) and _any(low, *domain_any):
            return _verdict("fail", "demonstrable control absence in active domain")
        if _any(low, *domain_any) and not _has(low, *pass_all):
            if _any(low, *fail_any):
                return _verdict("fail", "demonstrable control absence in active domain")
            return _verdict("requires_review", "control inconclusive")
        return _verdict("requires_review", "control inconclusive")

    return detect


def _fx(
    positive: str,
    negative: str,
    edge: str,
    *,
    filename: str = "app.py",
) -> dict[str, Files]:
    return {
        "positive": {filename: positive},
        "negative": {filename: negative},
        "edge": {filename: edge},
    }


def _pair(
    *,
    pass_all: tuple[str, ...],
    pass_any: tuple[str, ...] = (),
    fail_any: tuple[str, ...],
    domain_any: tuple[str, ...],
    na_any: tuple[str, ...],
    positive: str,
    negative: str,
    edge: str,
    filename: str = "app.py",
    signal_only: bool = False,
) -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=pass_all,
            pass_any=pass_any,
            fail_any=fail_any,
            domain_any=domain_any,
            na_any=na_any,
            signal_only=signal_only,
        ),
        _fx(positive, negative, edge, filename=filename),
    )


_BUILDERS: dict[str, Callable[[], tuple[Detector, dict[str, Files]]]] = {
    "CO-INVENTORY-001": lambda: _pair(
        pass_all=("pii_inventory", "inventory_locations"),
        fail_any=("inventory_missing",),
        domain_any=("user_email", "dato_personal", "pii"),
        na_any=("no_pii",),
        signal_only=True,
        positive="user_email=row\npii=True\npii_inventory=True\ninventory_locations=['users']\n",
        negative="user_email=row\ndato_personal=True\n# missing inventory file is signal, not auto gap\n",
        edge="no_pii=True\n",
        filename="schema.sql",
    ),
    "CO-COLLECT-001": lambda: _pair(
        pass_all=("capture_route", "authorization_gate"),
        fail_any=("silent_capture", "forced_collection"),
        domain_any=("form", "collect", "user_email"),
        na_any=("no_capture", "art10_exception"),
        signal_only=True,
        positive="form=True\ncollect=True\nuser_email=row\ncapture_route='/signup'\nauthorization_gate=True\n",
        negative="form=True\ncollect=True\nuser_email=row\n# capture inventory only\n",
        edge="no_capture=True\nart10_exception=True\n",
        filename="forms.py",
    ),
    "CO-AUTH-001": lambda: _pair(
        pass_all=("authorization_capture", "prior_express"),
        fail_any=("silence_as_consent", "prechecked"),
        domain_any=("form", "authorization", "user_email"),
        na_any=("no_authorization_required",),
        positive=(
            "form=True\nuser_email=row\nauthorization=True\n"
            "authorization_capture=True\nprior_express=True\ninformed=True\n"
        ),
        negative="form=True\nuser_email=row\nauthorization=True\nsilence_as_consent=True\nprechecked=True\n",
        edge="art10_exception=True\n",
        filename="consent.py",
    ),
    "CO-AUTHPROOF-001": lambda: _pair(
        pass_all=("authorization_record", "notice_version"),
        fail_any=("no_authorization_proof", "notice_model_missing"),
        domain_any=("authorization", "user_email"),
        na_any=("no_authorization_required",),
        positive=(
            "authorization=True\nuser_email=row\nauthorization_record=True\n"
            "notice_version='2026-01'\npurposes=['billing']\n"
        ),
        negative="authorization=True\nuser_email=row\nno_authorization_proof=True\nnotice_model_missing=True\n",
        edge="art10_exception=True\n",
        filename="auth_store.py",
    ),
    "CO-REVOKE-001": lambda: _pair(
        pass_all=("revoke_endpoint", "stop_treatment_flag"),
        fail_any=("revoke_missing", "revoke_no_effect"),
        domain_any=("authorization", "user_email"),
        na_any=("no_authorization_required",),
        positive=(
            "authorization=True\nuser_email=row\nrevoke_endpoint='/revoke'\n"
            "stop_treatment_flag=True\n"
        ),
        negative="authorization=True\nuser_email=row\nrevoke_missing=True\nrevoke_no_effect=True\n",
        edge="no_authorization_required=True\n",
        filename="rights.py",
    ),
    "CO-SENSITIVE-001": lambda: _pair(
        pass_all=("sensitive_field", "facultative_notice"),
        fail_any=("sensitive_forced", "facultative_missing"),
        domain_any=("biometric", "health", "sensitive"),
        na_any=("no_sensitive",),
        positive=(
            "sensitive=True\nbiometric=True\nsensitive_field='fingerprint'\n"
            "facultative_notice=True\naccess_reinforced=True\n"
        ),
        negative="sensitive=True\nhealth=True\nsensitive_forced=True\nfacultative_missing=True\n",
        edge="no_sensitive=True\n",
        filename="profile.py",
    ),
    "CO-PURPOSE-001": lambda: _pair(
        pass_all=("purpose_bound", "purpose_code"),
        fail_any=("purpose_reuse", "purpose_drift"),
        domain_any=("user_email", "job", "purpose"),
        na_any=("no_pii",),
        positive="user_email=row\npurpose=True\npurpose_bound=True\npurpose_code='billing'\n",
        negative="user_email=row\npurpose=True\njob=marketing\npurpose_reuse=True\npurpose_drift=True\n",
        edge="no_pii=True\n",
        filename="jobs.py",
    ),
    "CO-MINIMIZE-001": lambda: _pair(
        pass_all=("fields_limited",),
        fail_any=("pii_in_logs", "debug_pii"),
        domain_any=("user_email", "log", "telemetry"),
        na_any=("no_pii",),
        positive="user_email=row\nfields_limited=True\ntelemetry=id_only\n",
        negative="user_email=row\nlog=True\ntelemetry=True\npii_in_logs=True\ndebug_pii=True\n",
        edge="no_pii=True\n",
        filename="logging.py",
    ),
    "CO-ACCURACY-001": lambda: _pair(
        pass_all=("update_api", "validation"),
        fail_any=("immutable_profile", "no_rectify_path"),
        domain_any=("user_email", "profile"),
        na_any=("no_pii",),
        positive="profile=True\nuser_email=row\nupdate_api=True\nvalidation=True\n",
        negative="profile=True\nuser_email=row\nimmutable_profile=True\nno_rectify_path=True\n",
        edge="no_pii=True\n",
        filename="profile_api.py",
    ),
    "CO-NOTICE-001": lambda: _pair(
        pass_all=("privacy_notice", "controller_contact"),
        pass_any=("rights_listed", "policy_link"),
        fail_any=("notice_missing",),
        domain_any=("form", "collect", "user_email"),
        na_any=("no_capture",),
        positive=(
            "form=True\ncollect=True\nuser_email=row\nprivacy_notice=True\n"
            "controller_contact=True\nrights_listed=True\npolicy_link='/privacy'\n"
        ),
        negative="form=True\ncollect=True\nuser_email=row\nnotice_missing=True\n",
        edge="no_capture=True\n",
        filename="privacy.html",
    ),
    "CO-CIRCULATION-001": lambda: _pair(
        pass_all=("access_control",),
        pass_any=("block_flag", "private_acl"),
        fail_any=("public_pii", "ignore_block"),
        domain_any=("user_email", "publish", "cdn"),
        na_any=("public_data_only", "no_pii"),
        positive="user_email=row\npublish=False\naccess_control=True\nprivate_acl=True\nblock_flag=True\n",
        negative="user_email=row\npublish=True\ncdn=True\npublic_pii=True\nignore_block=True\n",
        edge="public_data_only=True\n",
        filename="publish.py",
    ),
    "CO-ACCESS-001": lambda: _pair(
        pass_all=("access_channel", "identity_check"),
        fail_any=("access_missing", "no_identity_check", "monthly_paywall"),
        domain_any=("user_email", "dsar", "access"),
        na_any=("no_subjects",),
        positive=(
            "dsar=True\naccess=True\nuser_email=row\naccess_channel=True\n"
            "identity_check=True\nmonthly_free=True\n"
        ),
        negative=(
            "dsar=True\naccess=True\nuser_email=row\naccess_missing=True\n"
            "no_identity_check=True\nmonthly_paywall=True\n"
        ),
        edge="no_subjects=True\n",
        filename="dsar.py",
    ),
    "CO-RECTIFY-001": lambda: _pair(
        pass_all=("rectify_api", "claim_in_progress_flag"),
        fail_any=("rectify_missing", "no_claim_legend"),
        domain_any=("user_email", "claim", "rectify"),
        na_any=("no_subjects",),
        positive=(
            "rectify=True\nclaim=True\nuser_email=row\nrectify_api=True\n"
            "claim_in_progress_flag=True\n"
        ),
        negative="rectify=True\nclaim=True\nuser_email=row\nrectify_missing=True\nno_claim_legend=True\n",
        edge="no_subjects=True\n",
        filename="claims.py",
    ),
    "CO-DELETE-001": lambda: _pair(
        pass_all=("delete_job",),
        pass_any=("anonymize", "cascade_delete"),
        fail_any=("delete_missing", "orphan_replicas"),
        domain_any=("user_email", "erase", "delete"),
        na_any=("no_subjects",),
        positive="erase=True\ndelete=True\nuser_email=row\ndelete_job=True\ncascade_delete=True\n",
        negative="erase=True\ndelete=True\nuser_email=row\ndelete_missing=True\norphan_replicas=True\n",
        edge="legal_hold=True\n",
        filename="erase.py",
    ),
    "CO-USE-001": lambda: _pair(
        pass_all=("use_register", "inform_use_path"),
        fail_any=("use_opaque",),
        domain_any=("user_email", "purpose", "processing"),
        na_any=("no_use_register",),
        signal_only=True,
        positive=(
            "purpose=True\nprocessing=True\nuser_email=row\nuse_register=True\n"
            "inform_use_path=True\n"
        ),
        negative="purpose=True\nprocessing=True\nuser_email=row\n# uses may be reconstructed in ops\n",
        edge="no_use_register=True\n",
        filename="uses.py",
    ),
    "CO-CHANNEL-001": lambda: _pair(
        pass_all=("rights_channel", "ticket_trace"),
        fail_any=("channel_missing",),
        domain_any=("user_email", "claim", "query"),
        na_any=("no_subjects",),
        positive="claim=True\nquery=True\nuser_email=row\nrights_channel=True\nticket_trace=True\n",
        negative="claim=True\nquery=True\nuser_email=row\nchannel_missing=True\n",
        edge="no_subjects=True\n",
        filename="channel.py",
    ),
    "CO-RETENTION-001": lambda: _pair(
        pass_all=("ttl", "purge_expired"),
        fail_any=("infinite_retention", "no_purge"),
        domain_any=("user_email", "storage", "log"),
        na_any=("no_pii",),
        positive="storage=True\nuser_email=row\nttl=90d\npurge_expired=True\n",
        negative="storage=True\nuser_email=row\ninfinite_retention=True\nno_purge=True\n",
        edge="legal_hold=True\n",
        filename="retention.py",
    ),
    "CO-IAM-001": lambda: _pair(
        pass_all=("login_required", "authorize_resource"),
        fail_any=("authn_without_authz", "public_pii_route"),
        domain_any=("user_email", "api"),
        na_any=("no_pii",),
        positive="api=True\nuser_email=row\nlogin_required=True\nauthorize_resource=True\n",
        negative="api=True\nuser_email=row\nlogin_required=True\nauthn_without_authz=True\npublic_pii_route=True\n",
        edge="no_pii=True\n",
        filename="api.py",
    ),
    "CO-LOGS-001": lambda: _pair(
        pass_all=("audit_log",),
        pass_any=("access_event", "export_event"),
        fail_any=("no_audit_trail",),
        domain_any=("user_email", "admin", "export"),
        na_any=("no_pii",),
        positive="admin=True\nuser_email=row\naudit_log=True\naccess_event=True\n",
        negative="admin=True\nuser_email=row\nexport=True\nno_audit_trail=True\n",
        edge="no_pii=True\n",
        filename="audit.py",
    ),
    "CO-EXFIL-001": lambda: _pair(
        pass_all=("export_guard",),
        pass_any=("auth_required", "dlp"),
        fail_any=("open_csv_dump", "secret_in_repo"),
        domain_any=("export", "dump", "csv"),
        na_any=("no_export",),
        positive="export=True\ncsv=True\ndump=True\nexport_guard=True\nauth_required=True\n",
        negative="export=True\ncsv=True\ndump=True\nopen_csv_dump=True\nsecret_in_repo=True\n",
        edge="no_export=True\n",
        filename="export.py",
    ),
    "CO-ENCRYPT-001": lambda: _pair(
        pass_all=("tls",),
        pass_any=("at_rest_encryption", "kms"),
        fail_any=("cleartext_http", "unencrypted_disk"),
        domain_any=("user_email", "pii"),
        na_any=("no_pii",),
        positive="user_email=row\npii=True\ntls=True\nat_rest_encryption=True\nkms=True\n",
        negative="user_email=row\npii=True\ncleartext_http=True\nunencrypted_disk=True\n",
        edge="no_pii=True\n",
        filename="crypto.yaml",
    ),
    "CO-BACKUP-001": lambda: _pair(
        pass_all=("backup",),
        pass_any=("restore_tested", "snapshot"),
        fail_any=("no_backup",),
        domain_any=("user_email", "storage"),
        na_any=("no_pii",),
        positive="storage=True\nuser_email=row\nbackup=True\nrestore_tested=True\nsnapshot=True\n",
        negative="storage=True\nuser_email=row\nno_backup=True\n",
        edge="no_pii=True\n",
        filename="backup.yaml",
    ),
    "CO-TRANSFER-001": lambda: _pair(
        pass_all=("third_party_id", "integration_inventory"),
        fail_any=("unknown_recipient",),
        domain_any=("webhook", "sdk", "integration"),
        na_any=("no_integrations",),
        positive=(
            "integration=True\nwebhook=True\nsdk=True\nthird_party_id='vendor-a'\n"
            "integration_inventory=True\n"
        ),
        negative="integration=True\nwebhook=True\nsdk=True\nunknown_recipient=True\nuser_email=sent\n",
        edge="no_integrations=True\n",
        filename="integrations.yaml",
    ),
    "CO-XBORDER-001": lambda: _pair(
        pass_all=("destination_region", "egress_inventory"),
        fail_any=("foreign_dest_untracked",),
        domain_any=("region", "cloud", "egress"),
        na_any=("colombia_only", "transit_only"),
        signal_only=True,
        positive=(
            "cloud=True\negress=True\nregion='us-east-1'\ndestination_region=True\n"
            "egress_inventory=True\n"
        ),
        negative="cloud=True\negress=True\nregion='us-east-1'\n# foreign destination alone is not a gap\n",
        edge="transit_only=True\ncolombia_only=False\n",
        filename="regions.yaml",
    ),
    "CO-TRANSMIT-001": lambda: _pair(
        pass_all=("processor", "scoped_access"),
        fail_any=("processor_unscoped",),
        domain_any=("processor", "saas", "vendor"),
        na_any=("no_processor",),
        positive="processor=True\nsaas=True\nvendor=True\nscoped_access=True\noffboard=True\n",
        negative="processor=True\nsaas=True\nvendor=True\nprocessor_unscoped=True\n",
        edge="no_processor=True\n",
        filename="processor.yaml",
    ),
    "CO-SYNC-001": lambda: _pair(
        pass_all=("downstream_sync", "claim_flag_propagate"),
        fail_any=("no_downstream_sync", "local_only"),
        domain_any=("processor", "webhook", "encargado"),
        na_any=("no_processor",),
        positive=(
            "processor=True\nencargado=True\nwebhook=True\ndownstream_sync=True\n"
            "claim_flag_propagate=True\n"
        ),
        negative="processor=True\nencargado=True\nwebhook=True\nno_downstream_sync=True\nlocal_only=True\n",
        edge="no_processor=True\n",
        filename="sync.py",
    ),
    "CO-OUTSRC-001": lambda: _pair(
        pass_all=("saas", "offboard"),
        pass_any=("inventory_providers", "provider_acl"),
        fail_any=("unknown_saas", "no_offboard"),
        domain_any=("saas", "cloud"),
        na_any=("no_saas",),
        positive=(
            "saas=True\ncloud=True\ninventory_providers=['s3']\nprovider_acl=True\n"
            "offboard=True\n"
        ),
        negative="saas=True\ncloud=True\nunknown_saas=True\nno_offboard=True\nuser_email=stored\n",
        edge="no_saas=True\n",
        filename="cloud.yaml",
    ),
    "CO-LEASTPRIV-001": lambda: _pair(
        pass_all=("nonprod_sanitized", "ci_role_limited"),
        fail_any=("prod_dump_in_stage", "ci_pii_access"),
        domain_any=("stage", "ci", "seed"),
        na_any=("no_nonprod",),
        positive="stage=True\nci=True\nseed=synthetic\nnonprod_sanitized=True\nci_role_limited=True\n",
        negative="stage=True\nci=True\nseed=True\nprod_dump_in_stage=True\nci_pii_access=True\nuser_email=copied\n",
        edge="no_nonprod=True\n",
        filename="ci.yaml",
    ),
    "CO-MINORS-001": lambda: _pair(
        pass_all=("age_gate", "representative_auth"),
        fail_any=("nna_capture_unguarded",),
        domain_any=("minor", "nna", "child"),
        na_any=("adults_only", "no_nna"),
        positive="nna=True\nminor=True\nage_gate=True\nrepresentative_auth=True\nfacultative_notice=True\n",
        negative="nna=True\nchild=True\nnna_capture_unguarded=True\nuser_email=row\n",
        edge="adults_only=True\nno_nna=True\n",
        filename="onboarding.py",
    ),
    "CO-INCIDENT-001": lambda: _pair(
        pass_all=("incident_path",),
        pass_any=("security_alert", "incident_log"),
        fail_any=("no_incident_path",),
        domain_any=("user_email", "pii", "security"),
        na_any=("no_pii",),
        positive="pii=True\nuser_email=row\nsecurity=True\nincident_path=True\nsecurity_alert=True\n",
        negative="pii=True\nuser_email=row\nsecurity=True\nno_incident_path=True\n",
        edge="no_pii=True\n",
        filename="ops.py",
    ),
    "CO-ANON-001": lambda: _pair(
        pass_all=("anonymize_job",),
        pass_any=("dissociate", "identity_removed"),
        fail_any=("identity_retained",),
        domain_any=("analytics", "research", "historical"),
        na_any=("no_research_use",),
        positive=(
            "analytics=True\nresearch=True\nanonymize_job=True\ndissociate=True\n"
            "identity_removed=True\n"
        ),
        negative="analytics=True\nhistorical=True\nresearch=True\nidentity_retained=True\nuser_email=kept\n",
        edge="no_research_use=True\n",
        filename="analytics.py",
    ),
    "CO-DBHARDEN-001": lambda: _pair(
        pass_all=("private", "sg_internal"),
        fail_any=("0.0.0.0/0", "world_readable"),
        domain_any=("db", "bucket", "user_email"),
        na_any=("no_pii",),
        positive="db=True\nbucket=True\nuser_email=row\nprivate=True\nsg_internal=True\n",
        negative="db=True\nbucket=True\nuser_email=row\n0.0.0.0/0=True\nworld_readable=True\n",
        edge="no_pii=True\n",
        filename="db.yaml",
    ),
    "CO-SECRETS-001": lambda: _pair(
        pass_all=("secret_name", "admin_secret_separated"),
        fail_any=("hardcoded_secret", "shared_write_secret"),
        domain_any=("api", "prod", "user_email"),
        na_any=("no_pii",),
        positive=(
            "prod=True\napi=True\nuser_email=row\nsecret_name='DB_PASSWORD'\n"
            "from_env=True\nadmin_secret_separated=True\n"
        ),
        negative=(
            "prod=True\napi=True\nuser_email=row\nhardcoded_secret=True\n"
            "shared_write_secret=True\npassword='EXAMPLE_PLACEHOLDER'\n"
        ),
        edge="no_pii=True\n",
        filename="config.py",
    ),
    "CO-POLICYCHG-001": lambda: _pair(
        pass_all=("policy_version", "change_notice"),
        pass_any=("recapture_authorization",),
        fail_any=("purpose_change_silent",),
        domain_any=("policy", "purpose", "user_email"),
        na_any=("policy_frozen",),
        positive=(
            "policy=True\npurpose=True\nuser_email=row\npolicy_version='2026-02'\n"
            "change_notice=True\nrecapture_authorization=True\n"
        ),
        negative="policy=True\npurpose=True\nuser_email=row\npurpose_change_silent=True\n",
        edge="policy_frozen=True\n",
        filename="policy.py",
    ),
}


# ---------------------------------------------------------------------------
# Realistic layer: natural identifiers (Flask/Express/React/Terraform/CloudFormation
# naming, English and Spanish, snake_case and camelCase).
#
# Applied ONLY when the synthetic-marker detector is inconclusive, so the
# +/-/edge fixture contract is unchanged. Rules:
#   - pass  : every pass group has at least one match (AND of ORs), domain active.
#   - fail  : an explicit anti-pattern is present in an active domain. Signal-only
#             checks have no fail patterns.
#   - both  : requires_review (mixed signals) — never an automatic verdict.
# Missing evidence is never fail. Regexes only test for presence; they never
# capture or echo matched text (secret/PII values stay unread).
#
# Pattern shorthand: `~` means an optional separator ([_ -]?), so one pattern
# covers snake_case, kebab-case, spaced and camelCase (text is lower-cased).
# ---------------------------------------------------------------------------


def _x(*patterns: str) -> tuple[str, ...]:
    return tuple(p.replace("~", "[_ -]?") for p in patterns)


def _route(*methods: str) -> str:
    """Route registration: Flask decorators and Express/Fastify-style calls."""
    verbs = "|".join(methods)
    return rf"(?:@\w+|\b\w*(?:app|router|bp|api|blueprint))\.(?:{verbs})\("


_ANY_ROUTE = _route("get", "post", "put", "patch", "delete")

_PII = _x(
    r"e~mail|correo|phone|tel[eé]fono|celular|cedula|full~name|nombre~completo|"
    r"fecha~(de~)?nacimiento|birth~date|home~address|direcci[oó]n"
)
_SENSITIVE = (
    r"biometr|huella|fingerprint|health~(condition|data|record|info)|medical|salud|diagnos|"
    r"religi|etnia|ethnic|orientaci[oó]n~sexual|sexual~orientation|condici[oó]n~m[eé]dica"
)
_AUTH_STRICT = _x(
    r"login~required|jwt~required|requires?~auth|requiere~auth|auth~required|@authenticated|"
    r"authenticate\(|autenticar\(|depends\(get~current|passport\.authenticate|is~authenticated|"
    r"permission~classes|@roles~required|ensure~auth|auth~middleware|verify~token|verificar~token"
)
# Broad markers only cancel an anti-pattern (avoid false fails); never prove a control.
_AUTH_MARKER = _AUTH_STRICT + (r"current~user|authorize|req\.user",)
_UPDATE_ROUTE = (
    _route("put", "patch"),
    r"methods=\[[^\]]*(put|patch)",
    r"(def|function)\s+\w*(update|rectif|edit|actualizar|rectificar|editar)\w*"
    r"(profile|user|account|me|perfil|usuario|cuenta)\b",
)
_PLACEHOLDER = r"(?!example|placeholder|changeme|change_me|xxx|your[_-]|dummy|test|<|\$\{|\{\{)"
_PII_LOG_ARGS = (
    r"\.(email|correo|phone|telefono|celular|cedula|password|contrasena)\b|"
    r"\[[\"'](email|correo|phone|telefono|celular|cedula|password|contrasena)[\"']\]|"
    r"\b(email|correo|phone|telefono|celular|cedula|password|contrasena)\s*[,)]|"
    r"request\.(form|json|values)\b|req\.(body|query)\b"
)


def _admin_route_without_auth(low: str) -> bool:
    admin = re.search(_ANY_ROUTE + r"""\s*["']/admin""", low)
    return bool(admin) and not any(re.search(p, low) for p in _AUTH_MARKER)


def _dump_without_auth(low: str) -> bool:
    return bool(re.search(r"dump~?all\w*|export~?all\w*|volcar\w*todos", low.replace("_", ""))) and not any(
        re.search(p, low) for p in _AUTH_MARKER
    )


def _hardcoded_secret(low: str) -> bool:
    # Presence test only: the matched literal is never captured or reported.
    return bool(
        re.search(
            r"""(password|passwd|secret|api~?key|clave~?api|token|private~?key|contrase[nñ]a)\w*"""
            r"""\s*[:=]\s*["']""".replace("~", "[_-]?") + _PLACEHOLDER + r"""[a-z0-9_\-/+=]{12,}["']""",
            low,
        )
    )


_REAL_RAW: dict[str, dict[str, Any]] = {
    "CO-INVENTORY-001": {
        "pass_groups": (
            (
                r"data~inventory|pii~inventory|data~map|data~catalog|inventario~de~datos|"
                r"registro~de~actividades~de~tratamiento|\brnbd\b",
            ),
        ),
    },
    "CO-COLLECT-001": {
        "pass_groups": (
            (r"request\.form|req\.body|<form|signup|register|registro",),
            (r"consent|autoriz|accept~privacy|accept~terms|habeas|pol[ií]tica~de",),
        ),
    },
    "CO-AUTH-001": {
        "pass_groups": (
            (r"consent|autoriz|accept~(privacy|terms|policy)|habeas|aceptar~pol|acepto",),
            (
                r"if\s+not\s+[^\n]*(accept|consent|autoriz)",
                r"if\s*\(\s*!\s*[^\n)]*(accept|consent|autoriz)",
                r"(consent|accept|autoriz)\w*[^\n]*(required|obligatori|must)",
                r"required[^\n]*(consent|accept|autoriz)",
            ),
        ),
        "fail": (
            r"<input(?=[^>\n]*type=[\"']checkbox[\"'])"
            r"(?=[^>\n]*(consent|accept|autoriz|marketing|newsletter|terms|privacy|politica))"
            r"[^>\n]*\bchecked\b(?!=\{?false)",
            r"<input(?=[^>\n]*(consent|accept|autoriz|marketing|newsletter|terms|privacy|politica))"
            r"[^>\n]*(defaultchecked|checked=\{true\})",
            r"(consent|autoriz)\w*\s*=\s*column\([^)\n]*default\s*=\s*true",
        ),
    },
    "CO-AUTHPROOF-001": {
        "pass_groups": (
            (
                r"(class|model|interface)\s+\w*(consent|autoriz)",
                r"create\s+table\s+\w*(consent|autoriz)",
                r"(consent|autoriz)\w*[_ -](log|record|history)",
            ),
            (
                r"policy~version|notice~version|granted~at|accepted~at|authorized~at|"
                r"version~(de~)?pol[ií]tica|version~aviso|(otorgad|aceptad|autorizad)[ao]~en",
            ),
        ),
    },
    "CO-REVOKE-001": {
        "pass_groups": (
            (
                r"(def|function)\s+\w*(revoke|withdraw|revocar|unsubscribe|opt~out)",
                _ANY_ROUTE + r"\s*[\"'][^\"'\n]*(revoke|withdraw|revoc|unsubscribe|opt-?out)",
            ),
            (
                r"revoked~at|revocad[ao]~en|stop~(processing|treatment)|detener~tratamiento|"
                r"suspender~tratamiento|suppress|opt~out\s*=|consent\w*\s*=\s*false",
            ),
        ),
    },
    "CO-SENSITIVE-001": {
        "domain": (_SENSITIVE,),
        "pass_groups": (
            (
                r"sensitive|sensible|facultativ|optional|opcional|explicit~consent|"
                r"consentimiento~expreso|sensitive~consent",
            ),
            (r"encrypt|cifr|kms|mask|enmascar|access~log|audit",),
        ),
        "fail": (
            rf"({_SENSITIVE})\w*\s*=\s*column\([^)\n]*nullable\s*=\s*false",
            rf"<input[^>\n]*name=[\"'][^\"'\n]*({_SENSITIVE})[^\"'\n]*[\"'][^>\n]*\brequired\b",
            rf"({_SENSITIVE})\w*\s+string\b(?!\?)",
        ),
    },
    "CO-PURPOSE-001": {
        "pass_groups": (
            (
                r"\bpurposes?\s*[:=\[(]|finalidad(es)?\s*[:=\[(]|purpose~bound|purpose~code|"
                r"allowed~purposes|finalidad~(del~tratamiento|de~uso)",
            ),
        ),
    },
    "CO-MINIMIZE-001": {
        "pass_groups": (
            (
                r"data~minimi|minimi[sz]|fields~limited|id~only|load~only|exclude=|only=\[|"
                r"pseudonymi|seudonimiz|datos~m[ií]nimos",
            ),
        ),
        "fail": (
            r"(log(ging|ger)?\.(info|debug|warning|warn|error|exception)|"
            r"console\.(log|info|debug|warn|error)|\bprint)\([^\n]*(" + _PII_LOG_ARGS + r")",
        ),
    },
    "CO-ACCURACY-001": {
        "pass_groups": (
            _UPDATE_ROUTE,
            (
                r"validat|pydantic|basemodel|\bzod\b|z\.object|\bjoi\b|marshmallow|wtforms|isinstance|"
                r"serializer|class~validator|\byup\b|valida(r|dor)",
            ),
        ),
    },
    "CO-NOTICE-001": {
        "pass_groups": (
            (r"privacy~(policy|notice)|pol[ií]tica~de~(privacidad|tratamiento)|aviso~de~privacidad",),
            (r"href|_url|url\s*=|" + _ANY_ROUTE + r"|route|redirect|link|render",),
        ),
    },
    "CO-CIRCULATION-001": {
        "pass_groups": (
            (r"block~public|acl\s*[:=]\s*[\"']private|signed~url|presign|url~firmada",),
        ),
        "fail": (
            r"acl\s*[:=]\s*[\"']public-read|publicreadaccess|allusers|access~control\s*:\s*publicread|"
            r"allow~origins\s*=\s*\[\s*[\"']\*",
        ),
    },
    "CO-ACCESS-001": {
        "pass_groups": (
            (
                _route("get", "post") + r"[^\n]*(export|dsar|my~data|mis~datos|access~request|download|"
                r"exportar|descargar|consulta)",
                r"(def|function)\s+\w*(export|dsar|download|exportar|descargar)\w*",
            ),
            _AUTH_STRICT + _x(r"verify~identity|verificar~identidad|identity~check|req\.user"),
        ),
    },
    "CO-RECTIFY-001": {
        "pass_groups": (
            _UPDATE_ROUTE,
            (
                r"reclamo~en~tr[aá]mite|claim~in~progress|claim~legend|leyenda~(de~)?reclamo|"
                r"rectification~(claim|request)|solicitud~de~rectificaci[oó]n|en_tramite",
            ),
        ),
    },
    "CO-DELETE-001": {
        "pass_groups": (
            (
                _route("delete"),
                r"(def|function)\s+\w*(delete|erase|purge|anonymi[sz]e|eliminar|suprimir|borrar)\w*"
                r"(user|account|data|me|usuario|cuenta|datos)",
                r"delete~user|erase~user|supresi[oó]n|derecho~al~olvido",
            ),
            (
                r"cascade|ondelete|anonymi|anonimi|delete~where|hard~delete|soft~delete|erase|purge|"
                r"eliminar|suprimir|supresi[oó]n",
            ),
        ),
    },
    "CO-USE-001": {
        "pass_groups": (
            (
                r"processing~activities|use~register|uses~registry|register~of~processing|informar~uso|"
                r"data~uses|usos?~de~datos|actividades~de~tratamiento|registro~de~usos",
            ),
        ),
    },
    "CO-CHANNEL-001": {
        "pass_groups": (
            (
                r"(privacidad|privacy|dpo|datos|support)@|rights~requests?|"
                r"solicitud(es)?~(de~)?derechos|\bpqr\b|reclamos?\b",
            ),
            (r"ticket|case~id|radicado|reference~number|due~date|vence~en|fecha~l[ií]mite",),
        ),
    },
    "CO-RETENTION-001": {
        "pass_groups": (
            (
                r"retention|retenci[oó]n|\bttl\b|expire|purge|purgar|older~than|max~age|conserv|"
                r"vencid",
            ),
            (
                r"purge|purgar|cleanup|delete~where|delete~expired|cron|celery|schedule|expire~at|"
                r"lifecycle|\bttl\b|programad",
            ),
        ),
        "fail": (
            r"retention\w*\s*[:=]\s*(none|forever|infinite)|never~expire|no~ttl|"
            r"retenci[oó]n\w*\s*[:=]\s*(null|nunca|infinit)",
        ),
    },
    "CO-IAM-001": {
        "pass_groups": (_AUTH_STRICT,),
        "fail_fn": _admin_route_without_auth,
    },
    "CO-LOGS-001": {
        "pass_groups": (
            (
                r"audit~(log|trail|logger|event)|getlogger\([\"']audit|access~log|auditlog|"
                r"auditor[ií]a|audit\.(log|info|record)",
            ),
            (r"access|read|export|erase|delete|admin|login|event|acceso|exportar|eliminar|evento",),
        ),
    },
    "CO-EXFIL-001": {
        "pass_groups": (
            (
                _route("get", "post") + r"[^\n]*(export|dump|download|exportar|descargar)",
                r"(def|function)\s+\w*(export|dump|download|exportar|descargar)\w*",
            ),
            _AUTH_STRICT + _x(r"rate~limit|dlp|permission|permiso"),
        ),
        "fail_fn": _dump_without_auth,
    },
    "CO-ENCRYPT-001": {
        "pass_groups": (
            (
                r"sslmode\s*=\s*(require|verify)|\bssl\s*[:=]\s*(true|\{)|database~ssl|\btls\b|"
                r"session~cookie~secure|hsts|force~https|require~ssl|secure\s*[:=]\s*true|"
                r"rejectunauthorized\s*:\s*true",
            ),
            (r"encrypt|\bkms\b|fernet|\baes\b|\bsse\b|at~rest|cifr",),
        ),
        "fail": (
            r"sslmode\s*=\s*(disable|allow)|verify\s*=\s*false|\bssl\s*=\s*false|"
            r"storage~?encrypted\s*[:=]\s*false|rejectunauthorized\s*:\s*false",
        ),
    },
    "CO-BACKUP-001": {
        "pass_groups": (
            (r"backup|snapshot|pg~dump|point~in~time|pitr|copia~de~seguridad",),
            (r"encrypt|\bkms\b|restore|retention|rotation|schedule|cron|restaur",),
        ),
        "fail": (r"backup~?retention(~?period)?\s*[:=]\s*0\b",),
    },
    "CO-TRANSFER-001": {
        "domain": _x(
            r"webhook|sdk|third~part|integration|integraci[oó]n|segment|mixpanel|hubspot|sendgrid|"
            r"twilio|stripe|subprocessor|subencargado|vendor|proveedor"
        ),
        "pass_groups": (
            (
                r"subprocessors?\s*:|vendor~(list|registry|inventory)|integration~(list|registry|inventory)|"
                r"third~parties\s*[:=]|(sub)?encargados\s*:|proveedores\s*:|registro~de~proveedores|"
                r"inventario~de~(proveedores|integraciones)",
            ),
        ),
    },
    "CO-XBORDER-001": {
        "pass_groups": (
            (
                r"data~residency|allowed~regions?|region~allowlist|transfer~mechanism|"
                r"international~transfers?|transferencias?~internacionales?|standard~contractual|"
                r"cl[aá]usulas~modelo|declaraci[oó]n~de~conformidad|adequacy",
            ),
        ),
    },
    "CO-TRANSMIT-001": {
        "domain": _x(r"processor|encargado|subprocessor|vendor|proveedor|\bdpa\b"),
        "pass_groups": (
            (
                r"processor|encargado|\bdpa\b|data~processing~agreement|contrato~de~transmisi[oó]n|"
                r"subprocessors?",
            ),
            (
                r"access~scope|scoped|least~privilege|m[ií]nimo~privilegio|alcance~de~acceso|"
                r"iam|\brole\b|permission|permisos|\bacl\b|allowlist",
            ),
        ),
    },
    "CO-SYNC-001": {
        "domain": _x(r"processor|encargado|subprocessor|vendor|webhook|crm"),
        "pass_groups": (
            (
                # a propagation verb acting on / next to processors (encargados)
                r"(propagat|propagar|sync|sincroniz|notif|dispatch|fan~?out|enqueue|encolar)\w*"
                r"[^\n]{0,60}(processor|encargado)",
                r"(processor|encargado)s?\w*[^\n]{0,60}(propagat|propagar|sync|sincroniz|notif|dispatch)",
            ),
            (r"rectif|updat|actualiz|delet|elimin|erase|supres|revok|revoc|reclamo|claim~(in~progress|legend)",),
        ),
    },
    "CO-OUTSRC-001": {
        "domain": _x(r"saas|vendor|proveedor|subprocessor|subencargado|cloud|aws_|provider"),
        "pass_groups": (
            (
                r"(provider|vendor|saas)s?~(inventory|registry|list)|subprocessors?\s*:|"
                r"proveedores?~(inventario|registro|lista)|registro~de~proveedores|subencargados\s*:",
            ),
            (
                r"offboard|revoke~access|deprovision|scim|access~scope|baja~de~proveedor|"
                r"revocar~(acceso|llaves)|alcance~de~acceso",
            ),
        ),
    },
    "CO-LEASTPRIV-001": {
        "domain": _x(r"stag(e|ing)|nonprod|\bseed|sembr|\bci\b|fixture"),
        "pass_groups": (
            (
                r"anonymi[sz]|anonimiz|sanitiz|scrub|\bmask|enmascar|synthetic|sint[eé]tic|faker|"
                r"obfuscat|ofusc",
            ),
            (r"stag(e|ing)|\bdev\b|\bci\b|nonprod|\bseed|sembr",),
        ),
        "fail": (
            r"(restore|load|import|copy|restaurar|cargar)[_ -]?(from[_ -]?)?prod(uction|uccion)?[_ -]?"
            r"(dump|snapshot|db|data)",
        ),
    },
    "CO-MINORS-001": {
        "domain": _x(
            r"\bminors?\b|\bnna\b|\bchildren\b|\bmenores?\b|ni[nñ]os?\b|is~minor|es~menor|under~18|"
            r"fecha~(de~)?nacimiento|birth~date"
        ),
        "pass_groups": (
            (
                r"is~minor|es~menor|\bage~(gate|check|verification)|under~18|menores?~de~edad|\bnna\b|"
                r"representante~legal|parental~consent|guardian~consent|es~mayor~de~edad|is~adult",
            ),
            (
                r"representante|guardian|parental|tutor(?!ial)|inter[eé]s~superior|"
                r"autorizaci[oó]n~del~representante",
            ),
        ),
    },
    "CO-INCIDENT-001": {
        "domain": _PII + (r"security|seguridad|incident|brecha|breach",),
        "pass_groups": (
            (
                r"incident|breach|brecha|security~event|csirt|pagerduty|opsgenie|sentry|alertmanager",
            ),
            (r"notif|alert|escalat|escalar|runbook|playbook|on~call|guardia|report",),
        ),
    },
    "CO-ANON-001": {
        "domain": _x(
            r"analytics|anal[ií]tica|research|historical|hist[oó]rico|dataset|etl|pipeline|export|"
            r"estad[ií]stic|eventos?"
        ),
        "pass_groups": (
            (
                r"anonymi[sz]|anonimiz|pseudonymi|seudonimiz|dissociat|disociac|k~anonym|de~?identif",
            ),
            (r"job|task|tarea|pipeline|etl|export|dataset|def\s|function\b|=>|cron",),
        ),
    },
    "CO-DBHARDEN-001": {
        "domain": (
            r"aws_db|aws::rds|rds|\bdb\b|database|base~de~datos|bucket|aws_s3|aws::s3|postgres|mysql|mongo",
        ),
        "pass_groups": (
            (
                r"publicly~accessible\s*[:=]\s*false|private~(subnet|network|link)|\bvpc|"
                r"security~group|block~public|pg~hba",
            ),
            (r"ingress|cidr|allowed|inbound|source~ranges|block~public",),
        ),
        "fail": (
            r"(ingress|cidr|source~ranges|allowed~ips|inbound)[^\n]*0\.0\.0\.0/0",
            r"0\.0\.0\.0/0[^\n]*(5432|3306|27017|6379|1433)",
            r"publicly~accessible\s*[:=]\s*true",
            r"acl\s*[:=]\s*[\"']public-read|access~control\s*:\s*publicread",
        ),
    },
    "CO-SECRETS-001": {
        "domain": _x(r"password|secret|api~key|clave|token|credential|contrase[nñ]a|environ|getenv|process\.env"),
        "pass_groups": (
            (r"os\.environ|os\.getenv|process\.env|secret~?manager|secrets~manager|\bvault\b|\bssm\b|dotenv",),
            (r"secret|password|token|api~key|contrase[nñ]a",),
        ),
        "fail_fn": _hardcoded_secret,
    },
    "CO-POLICYCHG-001": {
        "pass_groups": (
            (
                r"policy~version|privacy~version|notice~version|terms~version|version~(de~)?pol[ií]tica|"
                r"version~aviso",
            ),
            (
                r"re~consent|re~accept|reaceptar|recapture|reautoriza|nueva~autorizaci|"
                r"policy~(updated|changed)|cambio~(de~)?pol[ií]tica|change~notice",
            ),
        ),
    },
}


def _normalize(entry: dict[str, Any]) -> dict[str, Any]:
    out = dict(entry)
    if "domain" in out:
        out["domain"] = _x(*out["domain"])
    if "pass_groups" in out:
        out["pass_groups"] = tuple(_x(*group) for group in out["pass_groups"])
    if "fail" in out:
        out["fail"] = _x(*out["fail"])
    return out


_REAL: dict[str, dict[str, Any]] = {cid: _normalize(e) for cid, e in _REAL_RAW.items()}


def _re_any(patterns: tuple[str, ...], low: str) -> bool:
    return any(re.search(p, low) for p in patterns)


def _with_real(base: Detector, real: dict[str, Any] | None, *, signal_only: bool) -> Detector:
    """Layer realistic-identifier patterns over a synthetic-marker detector."""
    if not real:
        return base
    domain = real.get("domain", _PII)
    pass_groups = real.get("pass_groups", ())
    fail_patterns = () if signal_only else real.get("fail", ())
    fail_fn = None if signal_only else real.get("fail_fn")

    def detect(files: Files) -> dict[str, Any]:
        result = base(files)
        if result["verdict"] != "requires_review":
            return result
        low = _low(files)
        if not _re_any(domain, low):
            return result
        passed = bool(pass_groups) and all(_re_any(group, low) for group in pass_groups)
        failed = _re_any(fail_patterns, low) or bool(fail_fn and fail_fn(low))
        if passed and failed:
            return _verdict("requires_review", "mixed control and anti-pattern signals")
        if failed:
            return _verdict("fail", "explicit anti-pattern in active domain")
        if passed:
            return _verdict("pass", "control patterns present")
        return result

    return detect


DETECTORS: dict[str, Detector] = {}
FIXTURES: dict[str, dict[str, Files]] = {}
for _cid, _builder in _BUILDERS.items():
    _det, _fxs = _builder()
    DETECTORS[_cid] = _with_real(_det, _REAL.get(_cid), signal_only=_cid in SIGNAL_ONLY)
    FIXTURES[_cid] = _fxs


def expected_for(check_id: str, case: str) -> set[str]:
    signal = check_id in SIGNAL_ONLY
    if case == "positive":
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
