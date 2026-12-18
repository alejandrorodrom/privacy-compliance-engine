#!/usr/bin/env python3
"""BR-* inspection-check fixture & realistic-pattern runtime (Brazil LGPD + ECA Digital).

Two detector layers:
  1. Synthetic +/-/edge markers validating each check's contract.
  2. Realistic multi-stack code/infra patterns (Python/Flask/SQLAlchemy/Terraform
     and TypeScript/Express/Prisma/CloudFormation, in Portuguese and English) that
     only run when layer (1) returns `requires_review`.

Detectors report verdicts and path/identifier names — never secret or PII values.
A passing fixture suite does not certify a product, does not change review_status,
and does not mark scanner coverage as verified.

Brazil-specific anti-false-gap:
- Inventory absence, foreign destination alone, missing legal-hypothesis markers,
  portability absence (pending ANPD regulation), automated-decision review,
  security-by-design architecture, ROPA registers, health data sharing and
  art. 18 §2º opposition never force `fail` (`SIGNAL_ONLY`).
- ECA Digital controls only fire when an NNA / age-assurance domain is active.
"""

from __future__ import annotations

import re
from typing import Any, Callable

Files = dict[str, str]
Detector = Callable[[Files], dict[str, Any]]

# Checks whose negative case (and any realistic tree) can never emit `fail`.
SIGNAL_ONLY = frozenset(
    {
        "BR-INVENTORY-001",
        "BR-BASIS-001",
        "BR-PORTABILITY-001",
        "BR-ADM-001",
        "BR-PBDESIGN-001",
        "BR-XFER-001",
        "BR-RECORDS-001",
        "BR-HEALTH-001",
        "BR-OPPOSE-001",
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
            return _verdict("requires_review", "control inconclusive")
        return _verdict("requires_review", "control inconclusive")

    return detect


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
    detector = _make_detector(
        pass_all=pass_all,
        pass_any=pass_any,
        fail_any=fail_any,
        domain_any=domain_any,
        na_any=na_any,
        signal_only=signal_only,
    )
    fixtures = {
        "positive": {filename: positive},
        "negative": {filename: negative},
        "edge": {filename: edge},
    }
    return detector, fixtures


_BUILDERS: dict[str, Callable[[], tuple[Detector, dict[str, Files]]]] = {
    "BR-INVENTORY-001": lambda: _pair(
        pass_all=("pii_inventory", "inventory_locations"),
        fail_any=("inventory_missing",),
        domain_any=("cpf", "user_email", "dado_pessoal", "pii"),
        na_any=("no_pii",),
        signal_only=True,
        positive="cpf=row\npii=True\npii_inventory=True\ninventory_locations=['users']\n",
        negative="cpf=row\ndado_pessoal=True\n# missing inventory file is a signal, not an auto gap\n",
        edge="no_pii=True\n",
        filename="schema.sql",
    ),
    "BR-BASIS-001": lambda: _pair(
        pass_all=("lawful_basis", "art7_hypothesis"),
        fail_any=("basis_unmapped",),
        domain_any=("purpose", "user_email", "cpf"),
        na_any=("no_pii",),
        signal_only=True,
        positive="purpose=True\nuser_email=row\nlawful_basis='consent'\nart7_hypothesis='I'\n",
        negative="purpose=True\nuser_email=row\nbasis_unmapped=True\n# legal hypothesis is human review\n",
        edge="no_pii=True\n",
        filename="processing.py",
    ),
    "BR-CONSENT-001": lambda: _pair(
        pass_all=("consent_capture", "granular_purposes", "consent_proof"),
        fail_any=("prechecked_consent", "generic_consent", "proof_missing"),
        domain_any=("consent", "form_field", "user_email"),
        na_any=("no_consent_basis",),
        positive=(
            "consent=True\nform_field=True\nuser_email=row\nconsent_capture=True\n"
            "granular_purposes=True\nconsent_proof=True\n"
        ),
        negative=(
            "consent=True\nform_field=True\nuser_email=row\nprechecked_consent=True\n"
            "generic_consent=True\nproof_missing=True\n"
        ),
        edge="no_consent_basis=True\n",
        filename="signup.py",
    ),
    "BR-CONSENT-002": lambda: _pair(
        pass_all=("revoke_endpoint", "stop_processing_flag"),
        fail_any=("revoke_missing", "revoke_no_effect"),
        domain_any=("consent", "user_email"),
        na_any=("no_consent_basis",),
        positive="consent=True\nuser_email=row\nrevoke_endpoint='/revoke'\nstop_processing_flag=True\n",
        negative="consent=True\nuser_email=row\nrevoke_missing=True\nrevoke_no_effect=True\n",
        edge="no_consent_basis=True\n",
        filename="rights.py",
    ),
    "BR-SENSITIVE-001": lambda: _pair(
        pass_all=("sensitive_field", "hypothesis_mapped", "access_reinforced"),
        fail_any=("sensitive_unprotected", "hypothesis_unmapped"),
        domain_any=("biometric", "health", "saude", "dado_sensivel", "sensitive"),
        na_any=("no_sensitive",),
        positive=(
            "sensitive=True\nbiometric=True\nsensitive_field='fingerprint'\n"
            "hypothesis_mapped=True\naccess_reinforced=True\n"
        ),
        negative="sensitive=True\nsaude=True\nsensitive_unprotected=True\nhypothesis_unmapped=True\n",
        edge="no_sensitive=True\n",
        filename="profile.py",
    ),
    "BR-PURPOSE-001": lambda: _pair(
        pass_all=("purpose_bound", "purpose_code"),
        fail_any=("purpose_reuse", "purpose_drift"),
        domain_any=("purpose", "job_runner", "user_email"),
        na_any=("no_pii",),
        positive="user_email=row\npurpose=True\npurpose_bound=True\npurpose_code='billing'\n",
        negative="user_email=row\npurpose=True\njob_runner=marketing\npurpose_reuse=True\npurpose_drift=True\n",
        edge="no_pii=True\n",
        filename="jobs.py",
    ),
    "BR-MINIMIZE-001": lambda: _pair(
        pass_all=("fields_limited",),
        fail_any=("pii_in_logs", "debug_pii"),
        domain_any=("user_email", "logger", "telemetry", "cpf"),
        na_any=("no_pii",),
        positive="user_email=row\nfields_limited=True\ntelemetry=id_only\n",
        negative="user_email=row\nlogger=True\ntelemetry=True\npii_in_logs=True\ndebug_pii=True\n",
        edge="no_pii=True\n",
        filename="telemetry.py",
    ),
    "BR-QUALITY-001": lambda: _pair(
        pass_all=("update_api", "input_validation"),
        fail_any=("immutable_profile", "rectify_path_missing"),
        domain_any=("profile", "user_email"),
        na_any=("no_pii",),
        positive="profile=True\nuser_email=row\nupdate_api=True\ninput_validation=True\n",
        negative="profile=True\nuser_email=row\nimmutable_profile=True\nrectify_path_missing=True\n",
        edge="no_pii=True\n",
        filename="profile_api.py",
    ),
    "BR-NOTICE-001": lambda: _pair(
        pass_all=("privacy_notice", "controller_contact", "purpose_listed"),
        pass_any=("rights_listed", "policy_link"),
        fail_any=("notice_missing",),
        domain_any=("form_field", "collect", "user_email"),
        na_any=("no_capture",),
        positive=(
            "form_field=True\ncollect=True\nuser_email=row\nprivacy_notice=True\n"
            "controller_contact=True\npurpose_listed=True\nrights_listed=True\npolicy_link='/privacidade'\n"
        ),
        negative="form_field=True\ncollect=True\nuser_email=row\nnotice_missing=True\n",
        edge="no_capture=True\n",
        filename="privacidade.html",
    ),
    "BR-ACCESS-001": lambda: _pair(
        pass_all=("access_channel", "identity_check"),
        fail_any=("access_missing", "identity_check_absent"),
        domain_any=("dsar", "access_request", "user_email"),
        na_any=("no_subjects",),
        positive="dsar=True\naccess_request=True\nuser_email=row\naccess_channel=True\nidentity_check=True\n",
        negative="dsar=True\naccess_request=True\nuser_email=row\naccess_missing=True\nidentity_check_absent=True\n",
        edge="no_subjects=True\n",
        filename="dsar.py",
    ),
    "BR-CORRECT-001": lambda: _pair(
        pass_all=("correct_route",),
        pass_any=("propagate_correction", "no_shared_use_active"),
        fail_any=("correct_missing",),
        domain_any=("rectify", "correct", "user_email"),
        na_any=("no_subjects",),
        positive="rectify=True\nuser_email=row\ncorrect_route=True\npropagate_correction=True\n",
        negative="rectify=True\nuser_email=row\ncorrect_missing=True\n",
        edge="no_subjects=True\n",
        filename="correct.py",
    ),
    "BR-ERASE-001": lambda: _pair(
        pass_all=("erase_job",),
        pass_any=("anonymize_step", "block_processing", "cascade_delete"),
        fail_any=("erase_missing", "orphan_replicas"),
        domain_any=("erase", "delete_request", "user_email"),
        na_any=("no_subjects",),
        positive="erase=True\ndelete_request=True\nuser_email=row\nerase_job=True\ncascade_delete=True\n",
        negative="erase=True\ndelete_request=True\nuser_email=row\nerase_missing=True\norphan_replicas=True\n",
        edge="legal_hold_art16=True\n",
        filename="erase.py",
    ),
    "BR-PORTABILITY-001": lambda: _pair(
        pass_all=("export_route", "portable_format"),
        fail_any=("portability_claimed_no_export",),
        domain_any=("portability", "export_request", "user_email"),
        na_any=("no_consent_or_contract_basis", "anpd_regulation_pending"),
        signal_only=True,
        positive="portability=True\nuser_email=row\nexport_route=True\nportable_format='json'\n",
        negative="portability=True\nuser_email=row\nportability_claimed_no_export=True\n# no ANPD regulation yet: not a gap\n",
        edge="anpd_regulation_pending=True\n",
        filename="portability.py",
    ),
    "BR-SHAREDINFO-001": lambda: _pair(
        pass_all=("recipients_list", "recipient_query"),
        fail_any=("recipients_opaque",),
        domain_any=("shared_use", "webhook", "sdk_vendor"),
        na_any=("no_shared_use",),
        positive="shared_use=True\nwebhook=True\nrecipients_list=True\nrecipient_query=True\n",
        negative="shared_use=True\nwebhook=True\nsdk_vendor=True\nrecipients_opaque=True\n",
        edge="no_shared_use=True\n",
        filename="sharing.py",
    ),
    "BR-CHANNEL-001": lambda: _pair(
        pass_all=("rights_channel", "ticket_trace"),
        fail_any=("channel_missing",),
        domain_any=("titular_request", "query_request", "user_email"),
        na_any=("no_subjects",),
        positive="titular_request=True\nquery_request=True\nuser_email=row\nrights_channel=True\nticket_trace=True\n",
        negative="titular_request=True\nquery_request=True\nuser_email=row\nchannel_missing=True\n",
        edge="no_subjects=True\n",
        filename="channel.py",
    ),
    "BR-ADM-001": lambda: _pair(
        pass_all=("adm_inventory", "review_path"),
        pass_any=("explain_criteria", "human_review"),
        fail_any=("adm_without_review",),
        domain_any=("scoring", "automated_decision", "credit_score"),
        na_any=("no_adm",),
        signal_only=True,
        positive=(
            "automated_decision=True\nscoring=True\nadm_inventory=True\n"
            "review_path=True\nexplain_criteria=True\n"
        ),
        negative="automated_decision=True\nscoring=True\nadm_without_review=True\n# ADM judgment is human review\n",
        edge="no_adm=True\n",
        filename="scoring.py",
    ),
    "BR-RETENTION-001": lambda: _pair(
        pass_all=("ttl", "purge_expired"),
        fail_any=("infinite_retention", "purge_missing"),
        domain_any=("storage", "user_email", "logger"),
        na_any=("no_pii",),
        positive="storage=True\nuser_email=row\nttl=90d\npurge_expired=True\n",
        negative="storage=True\nuser_email=row\ninfinite_retention=True\npurge_missing=True\n",
        edge="legal_hold_art16=True\n",
        filename="retention.py",
    ),
    "BR-ANON-001": lambda: _pair(
        pass_all=("anonymize_job", "additional_info_isolated"),
        pass_any=("salted_hash", "k_anonymity", "tokenization"),
        fail_any=("reversible_hash", "unsalted_hash"),
        domain_any=("anonymization", "pseudonym", "profiling"),
        na_any=("no_anonymization",),
        positive=(
            "pseudonym=True\nanonymize_job=True\nadditional_info_isolated=True\n"
            "salted_hash=True\n"
        ),
        negative="pseudonym=True\nanonymization=True\nreversible_hash=True\nunsalted_hash=True\n",
        edge="no_anonymization=True\n",
        filename="anon.py",
    ),
    "BR-CHILDREN-001": lambda: _pair(
        pass_all=("parental_consent", "age_verification_effort"),
        fail_any=("child_capture_unguarded",),
        domain_any=("crianca", "adolescente", "minor", "nna"),
        na_any=("adults_only", "no_nna"),
        positive=(
            "nna=True\nminor=True\nparental_consent=True\nage_verification_effort=True\n"
        ),
        negative="nna=True\ncrianca=True\nchild_capture_unguarded=True\nuser_email=row\n",
        edge="adults_only=True\n",
        filename="onboarding.py",
    ),
    "BR-IAM-001": lambda: _pair(
        pass_all=("login_required", "authorize_resource"),
        fail_any=("authn_without_authz", "public_pii_route"),
        domain_any=("api_route", "user_email"),
        na_any=("no_pii",),
        positive="api_route=True\nuser_email=row\nlogin_required=True\nauthorize_resource=True\n",
        negative="api_route=True\nuser_email=row\nlogin_required=True\nauthn_without_authz=True\npublic_pii_route=True\n",
        edge="no_pii=True\n",
        filename="routes.py",
    ),
    "BR-PBDESIGN-001": lambda: _pair(
        pass_all=("secure_defaults", "private_by_default"),
        fail_any=("public_by_default",),
        domain_any=("profile_default", "user_email", "default_visibility"),
        na_any=("no_pii",),
        signal_only=True,
        positive="profile_default=True\nuser_email=row\nsecure_defaults=True\nprivate_by_default=True\n",
        negative="profile_default=True\nuser_email=row\npublic_by_default=True\n# design judgment is human review\n",
        edge="no_pii=True\n",
        filename="defaults.py",
    ),
    "BR-LOGS-001": lambda: _pair(
        pass_all=("audit_log",),
        pass_any=("access_event", "export_event", "change_event"),
        fail_any=("audit_trail_absent",),
        domain_any=("admin_panel", "user_email", "export_job"),
        na_any=("no_pii",),
        positive="admin_panel=True\nuser_email=row\naudit_log=True\naccess_event=True\n",
        negative="admin_panel=True\nuser_email=row\nexport_job=True\naudit_trail_absent=True\n",
        edge="no_pii=True\n",
        filename="audit.py",
    ),
    "BR-EXFIL-001": lambda: _pair(
        pass_all=("export_guard",),
        pass_any=("auth_required", "dlp"),
        fail_any=("open_csv_dump", "secret_in_repo"),
        domain_any=("export_job", "dump_job", "csv_export"),
        na_any=("no_export",),
        positive="export_job=True\ncsv_export=True\ndump_job=True\nexport_guard=True\nauth_required=True\n",
        negative="export_job=True\ncsv_export=True\ndump_job=True\nopen_csv_dump=True\nsecret_in_repo=True\n",
        edge="no_export=True\n",
        filename="export.py",
    ),
    "BR-CRYPTO-001": lambda: _pair(
        pass_all=("tls",),
        pass_any=("at_rest_encryption", "kms"),
        fail_any=("cleartext_http", "unencrypted_disk", "public_bucket_no_encryption"),
        domain_any=("user_email", "pii", "cpf"),
        na_any=("no_pii",),
        positive="user_email=row\npii=True\ntls=True\nat_rest_encryption=True\nkms=True\n",
        negative="user_email=row\npii=True\ncleartext_http=True\nunencrypted_disk=True\n",
        edge="no_pii=True\n",
        filename="crypto.yaml",
    ),
    "BR-BACKUP-001": lambda: _pair(
        pass_all=("backup_enabled", "access_controlled_backup"),
        pass_any=("retention_inventoried", "snapshot_retention"),
        fail_any=("backup_public", "backup_unprotected"),
        domain_any=("storage", "user_email", "cpf"),
        na_any=("no_pii",),
        positive=(
            "storage=True\nuser_email=row\nbackup_enabled=True\n"
            "access_controlled_backup=True\nretention_inventoried=True\n"
        ),
        negative="storage=True\nuser_email=row\nbackup_public=True\nbackup_unprotected=True\n",
        edge="no_pii=True\n",
        filename="backup.yaml",
    ),
    "BR-SHARED-001": lambda: _pair(
        pass_all=("recipient_inventory", "sharing_basis"),
        fail_any=("sharing_without_basis",),
        domain_any=("webhook", "sdk_vendor", "shared_use", "integration"),
        na_any=("no_shared_use",),
        positive=(
            "integration=True\nwebhook=True\nshared_use=True\nrecipient_inventory=True\n"
            "sharing_basis='consent_specific'\n"
        ),
        negative="integration=True\nwebhook=True\nshared_use=True\nsharing_without_basis=True\nuser_email=sent\n",
        edge="no_shared_use=True\n",
        filename="integrations.yaml",
    ),
    "BR-XFER-001": lambda: _pair(
        pass_all=("destination_region", "egress_inventory"),
        fail_any=("foreign_dest_untracked",),
        domain_any=("region", "cloud", "egress"),
        na_any=("brazil_only", "transit_only"),
        signal_only=True,
        positive=(
            "cloud=True\negress=True\nregion='us-east-1'\ndestination_region=True\n"
            "egress_inventory=True\n"
        ),
        negative="cloud=True\negress=True\nregion='us-east-1'\n# foreign destination alone is not a gap\n",
        edge="transit_only=True\nbrazil_only=False\n",
        filename="regions.yaml",
    ),
    "BR-OPERATOR-001": lambda: _pair(
        pass_all=("operator_scoped_access", "controller_instructions"),
        fail_any=("operator_unscoped",),
        domain_any=("processor", "operador", "vendor_access", "saas_vendor"),
        na_any=("no_operator",),
        positive=(
            "processor=True\nsaas_vendor=True\noperator_scoped_access=True\n"
            "controller_instructions=True\n"
        ),
        negative="processor=True\nvendor_access=True\noperator_unscoped=True\n",
        edge="no_operator=True\n",
        filename="processor.yaml",
    ),
    "BR-CLOUD-001": lambda: _pair(
        pass_all=("provider_inventory", "provider_acl", "offboard_path"),
        fail_any=("unknown_cloud", "offboard_absent"),
        domain_any=("cloud", "saas", "paas"),
        na_any=("no_cloud",),
        positive="cloud=True\nsaas=True\nprovider_inventory=True\nprovider_acl=True\noffboard_path=True\n",
        negative="cloud=True\nsaas=True\nunknown_cloud=True\noffboard_absent=True\nuser_email=stored\n",
        edge="no_cloud=True\n",
        filename="cloud.yaml",
    ),
    "BR-OPS-001": lambda: _pair(
        pass_all=("nonprod_sanitized", "ci_role_limited"),
        fail_any=("prod_dump_in_stage", "ci_pii_access"),
        domain_any=("stage_env", "ci_pipeline", "seed_data"),
        na_any=("no_nonprod",),
        positive="stage_env=True\nci_pipeline=True\nseed_data=synthetic\nnonprod_sanitized=True\nci_role_limited=True\n",
        negative="stage_env=True\nci_pipeline=True\nseed_data=True\nprod_dump_in_stage=True\nci_pii_access=True\n",
        edge="no_nonprod=True\n",
        filename="ci.yaml",
    ),
    "BR-INCIDENT-001": lambda: _pair(
        pass_all=("incident_path",),
        pass_any=("security_alert", "incident_log"),
        fail_any=("incident_path_absent",),
        domain_any=("user_email", "pii", "security_event"),
        na_any=("no_pii",),
        positive="pii=True\nuser_email=row\nsecurity_event=True\nincident_path=True\nincident_log=True\n",
        negative="pii=True\nuser_email=row\nsecurity_event=True\nincident_path_absent=True\n",
        edge="no_pii=True\n",
        filename="ops.py",
    ),
    "BR-STORAGE-001": lambda: _pair(
        pass_all=("private_storage", "sg_internal"),
        fail_any=("0.0.0.0/0", "world_readable"),
        domain_any=("database", "bucket", "user_email"),
        na_any=("no_pii",),
        positive="database=True\nbucket=True\nuser_email=row\nprivate_storage=True\nsg_internal=True\n",
        negative="database=True\nbucket=True\nuser_email=row\n0.0.0.0/0=True\nworld_readable=True\n",
        edge="no_pii=True\n",
        filename="storage.yaml",
    ),
    "BR-SECRETS-001": lambda: _pair(
        pass_all=("secret_name", "admin_secret_separated"),
        fail_any=("hardcoded_secret", "shared_write_secret"),
        domain_any=("api_route", "prod_env", "user_email"),
        na_any=("no_pii",),
        positive=(
            "prod_env=True\napi_route=True\nuser_email=row\nsecret_name='DB_PASSWORD'\n"
            "from_env=True\nadmin_secret_separated=True\n"
        ),
        negative=(
            "prod_env=True\napi_route=True\nuser_email=row\nhardcoded_secret=True\n"
            "shared_write_secret=True\n"
        ),
        edge="no_pii=True\n",
        filename="config.py",
    ),
    "BR-RECORDS-001": lambda: _pair(
        pass_all=("processing_register",),
        pass_any=("processing_log", "ropa_signal"),
        fail_any=("register_signal_absent",),
        domain_any=("user_email", "processing", "purpose"),
        na_any=("no_processing",),
        signal_only=True,
        positive="processing=True\npurpose=True\nuser_email=row\nprocessing_register=True\nprocessing_log=True\n",
        negative="processing=True\npurpose=True\nuser_email=row\nregister_signal_absent=True\n# ROPA is documental\n",
        edge="no_processing=True\n",
        filename="records.py",
    ),
    "BR-HEALTH-001": lambda: _pair(
        pass_all=("health_egress_inventory", "health_review_flag"),
        fail_any=("health_shared_untracked",),
        domain_any=("health", "saude", "plano_saude"),
        na_any=("no_health_data",),
        signal_only=True,
        positive=(
            "health=True\nshared_use=True\nhealth_egress_inventory=True\n"
            "health_review_flag=True\n"
        ),
        negative="health=True\nshared_use=True\nhealth_shared_untracked=True\n# economic advantage is human judgment\n",
        edge="no_health_data=True\n",
        filename="health.py",
    ),
    "BR-OPPOSE-001": lambda: _pair(
        pass_all=("opposition_flag", "stop_processing_job"),
        fail_any=("opposition_path_absent",),
        domain_any=("legitimate_interest", "consent_waiver", "dispensa_consentimento"),
        na_any=("consent_only_basis",),
        signal_only=True,
        positive=(
            "legitimate_interest=True\nconsent_waiver=True\nopposition_flag=True\n"
            "stop_processing_job=True\n"
        ),
        negative="legitimate_interest=True\nconsent_waiver=True\nopposition_path_absent=True\n# LGPD breach judgment is human\n",
        edge="consent_only_basis=True\n",
        filename="opposition.py",
    ),
    "BR-ECA-DEFAULTS-001": lambda: _pair(
        pass_all=("eca_defaults_private",),
        fail_any=("public_profile_default", "wide_sharing_default"),
        domain_any=("nna", "minor", "crianca", "eca_product"),
        na_any=("adults_only", "no_nna"),
        positive="nna=True\neca_product=True\neca_defaults_private=True\n",
        negative="nna=True\neca_product=True\npublic_profile_default=True\nwide_sharing_default=True\n",
        edge="adults_only=True\n",
        filename="eca_defaults.py",
    ),
    "BR-ECA-AGE-001": lambda: _pair(
        pass_all=("age_assurance", "no_id_retention"),
        fail_any=("self_declared_only_18plus", "id_document_retained"),
        domain_any=("age_gate", "adult_content", "nna", "eca_product"),
        na_any=("adults_only", "no_age_duty"),
        positive="adult_content=True\nage_gate=True\nage_assurance=True\nno_id_retention=True\n",
        negative="adult_content=True\nage_gate=True\nself_declared_only_18plus=True\nid_document_retained=True\n",
        edge="no_age_duty=True\n",
        filename="age_gate.py",
    ),
    "BR-ECA-PARENTAL-001": lambda: _pair(
        pass_all=("parental_tools", "guardian_link_u16"),
        fail_any=("parental_tools_absent",),
        domain_any=("nna", "minor", "crianca", "eca_product"),
        na_any=("adults_only", "no_nna"),
        positive="nna=True\neca_product=True\nparental_tools=True\nguardian_link_u16=True\n",
        negative="nna=True\neca_product=True\nparental_tools_absent=True\n",
        edge="no_nna=True\n",
        filename="parental.py",
    ),
    "BR-ECA-ADS-001": lambda: _pair(
        pass_all=("nna_ads_blocked", "no_behavioral_profile_nna"),
        fail_any=("nna_behavioral_ads", "age_data_reused_for_ads"),
        domain_any=("ad_targeting", "audience_segment", "ads_profile"),
        na_any=("no_ads_stack", "adults_only"),
        positive=(
            "ad_targeting=True\naudience_segment=True\nnna_ads_blocked=True\n"
            "no_behavioral_profile_nna=True\n"
        ),
        negative=(
            "ad_targeting=True\naudience_segment=True\nnna_behavioral_ads=True\n"
            "age_data_reused_for_ads=True\n"
        ),
        edge="no_ads_stack=True\n",
        filename="ads.py",
    ),
    "BR-COOKIES-001": lambda: _pair(
        pass_all=("cmp_operable", "tags_blocked_until_consent"),
        fail_any=("tags_before_consent", "cmp_absent", "ignore_refusal"),
        domain_any=("gtag", "tracking_tag", "pixel_tag", "analytics_sdk"),
        na_any=("no_tags", "essential_only"),
        positive=(
            "gtag=True\ntracking_tag=True\ncmp_operable=True\n"
            "tags_blocked_until_consent=True\n"
        ),
        negative="gtag=True\ntracking_tag=True\ntags_before_consent=True\ncmp_absent=True\nignore_refusal=True\n",
        edge="essential_only=True\n",
        filename="tags.js",
    ),
}


# ---------------------------------------------------------------------------
# Realistic multi-stack code/infra patterns (layer 2)
# ---------------------------------------------------------------------------


def _x(*patterns: str) -> tuple[str, ...]:
    return tuple(p.replace("~", "[_ -]?") for p in patterns)


def _route(*methods: str) -> str:
    verbs = "|".join(methods)
    return rf"(?:@\w+|\b\w*(?:app|router|bp|api|blueprint))\.(?:{verbs})\("


_ANY_ROUTE = _route("get", "post", "put", "patch", "delete")

_PII = _x(
    r"e~mail|\bcpf\b|\bcnpj\b|phone|telefone|celular|full~name|nome~completo|"
    r"data~(de~)?nascimento|birth~date|endere[cç]o|home~address"
)
_SENSITIVE = (
    r"biometr|impress[aã]o~digital|fingerprint|health~(condition|data|record|info)|"
    r"dados?~de~sa[uú]de|condi[cç][aã]o~m[eé]dica|prontu[aá]rio|cid~?10|diagnos|"
    r"origem~racial|religi|orienta[cç][aã]o~sexual|dado~sens[ií]vel"
)
# Health domain excludes bare `/health` healthcheck endpoints and generic `wellness_score`.
_HEALTH_DOMAIN = (
    r"health[_ -](condition|data|record|info|plan|profile)|dados?[_ -]de[_ -]sa[uú]de|"
    r"condi[cç][aã]o[_ -]m[eé]dica|prontu[aá]rio|cid[_ -]?10|plano[_ -]de[_ -]sa[uú]de|"
    r"operadora[_ -]de[_ -]sa[uú]de|perfil[_ -]?sa[uú]de|healthprofile|perfilsaude"
)
_AUTH_STRICT = _x(
    r"login~required|jwt~required|requires?~auth|requer~auth|auth~required|@authenticated|"
    r"authenticate\(|autenticar\(|depends\(get~current|passport\.authenticate|is~authenticated|"
    r"permission~classes|@roles~required|ensure~auth|auth~middleware|verify~token|verificar~token|"
    r"exigir~autentica"
)
_AUTH_MARKER = _AUTH_STRICT + (r"current[_ -]?user|authorize|req\.user|usuario[_ -]?atual",)
_UPDATE_ROUTE = (
    _route("put", "patch"),
    r"methods=\[[^\]]*(put|patch)",
    r"(def|function)\s+\w*(update|rectif|correct|edit|atualizar|corrigir|retificar|editar)\w*"
    r"(profile|user|account|me|perfil|usuario|conta|cadastro)\b",
)
_PLACEHOLDER = r"(?!example|placeholder|changeme|change_me|xxx|your[_-]|sua[_-]|dummy|test|<|\$\{|\{\{)"
_PII_LOG_ARGS = (
    r"\.(email|cpf|phone|telefone|celular|password|senha)\b|"
    r"\[[\"'](email|cpf|phone|telefone|celular|password|senha)[\"']\]|"
    r"\b(email|cpf|phone|telefone|celular|password|senha)\s*[,)]|"
    r"request\.(form|json|values)\b|req\.(body|query)\b"
)
_NNA_DOMAIN = _x(
    r"\bcrian[cç]as?\b|\badolescentes?\b|\bminors?\b|\bnna\b|\bchildren\b|"
    r"menor~de~idade|is~minor|eh~menor|under~16|under~18|eca~digital|faixa~et[aá]ria"
)


def _admin_route_without_auth(low: str) -> bool:
    admin = re.search(_ANY_ROUTE + r"""\s*["']/admin""", low)
    return bool(admin) and not any(re.search(p, low) for p in _AUTH_MARKER)


def _dump_without_auth(low: str) -> bool:
    norm = low.replace("_", "")
    has_dump = bool(
        re.search(r"dumpall\w*|exportall\w*|exportartodos\w*|volcartodos\w*", norm)
    )
    return has_dump and not any(re.search(p, low) for p in _AUTH_MARKER)


def _hardcoded_secret(low: str) -> bool:
    return bool(
        re.search(
            r"""(password|passwd|secret|api~?key|chave~?api|clave~?api|token|private~?key|senha)\w*"""
            r"""\s*[:=]\s*["']""".replace("~", "[_-]?")
            + _PLACEHOLDER
            + r"""[a-z0-9_\-/+=]{12,}["']""",
            low,
        )
    )


def _open_db_ingress(low: str) -> bool:
    if re.search(r"publicly[_ -]?accessible\s*[:=]\s*true", low):
        return True
    if re.search(r"acl\s*[:=]\s*[\"']public-read|access[_ -]?control\s*:\s*publicread", low):
        return True
    # Match 0.0.0.0/0 only inside ingress / DB port blocks, never Terraform egress blocks.
    for m in re.finditer(r"ingress\s*\{[^}]{0,300}\}", low):
        if "0.0.0.0/0" in m.group(0):
            return True
    if re.search(r"securitygroupingress[\s\S]{0,240}cidr\w*\s*:\s*0\.0\.0\.0/0", low):
        return True
    return False


def _unconsented_tracking_tags(low: str) -> bool:
    explicit_bad = re.search(
        r"(analytics|tracking|cookies?|marketing)[_ -]?consent\w*\s*[:=]\s*true\b|"
        r"load[_ -]?tags[_ -]?before[_ -]?consent|sem[_ -]?consentimento[_ -]?de[_ -]?cookies",
        low,
    )
    if explicit_bad:
        return True
    fires_pixel = re.search(r"\b(gtag|fbq)\s*\(\s*[\"'](config|init)[\"']", low)
    has_guard = re.search(
        r"cookie~?(consent|banner|preferences)|consentimento~?(de~?)?cookies|"
        r"has~?(analytics|cookie|marketing)~?consent|aceitou~?cookies|cmp",
        low.replace("_", ""),
    )
    return bool(fires_pixel and not has_guard and re.search(r"<script|window\.dataLayer|fbq\(", low))


_REAL_RAW: dict[str, dict[str, Any]] = {
    "BR-INVENTORY-001": {
        "pass_groups": (
            (
                r"data~inventory|pii~inventory|data~map|data~catalog|"
                r"invent[aá]rio~de~dados|mapa~de~dados~pessoais",
            ),
        ),
    },
    # 1 of 6 elevated controls: explicit art. 7º legal-basis mapping per purpose.
    "BR-BASIS-001": {
        "pass_groups": (
            (
                r"legal~basis|lawful~basis|base~legal|hip[oó]tese~legal|artigo~7|art~?7~?lgpd",
            ),
            (
                r"consent(imento)?|execu[cç][aã]o~de~contrato|contract|leg[ií]timo~interesse|"
                r"legitimate~interest|obriga[cç][aã]o~legal|legal~obligation|prote[cç][aã]o~do~cr[eé]dito",
            ),
            (r"purpose|finalidade",),
        ),
    },
    "BR-CONSENT-001": {
        "pass_groups": (
            (
                r"consent(imento)?|accept~privacy|aceitar?~(pol[ií]tica|privacidade|termos)|"
                r"concorda~privacidade",
            ),
            (
                r"if\s+not\s+[^\n]*(accept|consent|concord|aceit)",
                r"if\s*\(\s*!\s*[^\n)]*(accept|consent|concord|aceit)",
                r"(consent|accept|aceit)\w*[^\n]*(required|obrigat[oó]ri|must)",
                r"required[^\n]*(consent|accept|aceit)",
            ),
            (
                r"policy~version|vers[aã]o~(da~)?pol[ií]tica|granted~at|concedido~em|"
                r"consent~(proof|record|log)|registro~de~consentimento",
            ),
        ),
        "fail": (
            r"<input(?=[^>\n]*type=[\"']checkbox[\"'])"
            r"(?=[^>\n]*(consent|accept|aceit|marketing|newsletter|terms|privacy|privacidade))"
            r"[^>\n]*\bchecked\b(?!=\{?false)",
            r"<input(?=[^>\n]*(consent|accept|aceit|marketing|newsletter|terms|privacy|privacidade))"
            r"[^>\n]*(defaultchecked|checked=\{true\})",
            r"consent\w*\s*=\s*column\([^)\n]*default\s*=\s*true",
        ),
    },
    "BR-CONSENT-002": {
        "pass_groups": (
            (
                r"(def|function)\s+\w*(revoke|withdraw|revogar|unsubscribe|descadastrar|opt~out)",
                _ANY_ROUTE + r"\s*[\"'][^\"'\n]*(revoke|withdraw|revog|unsubscribe|opt-?out)",
            ),
            (
                r"revoked~at|revogado~em|stop~(processing|treatment)|interromper~tratamento|"
                r"parar~tratamento|consent\w*\s*=\s*false",
            ),
        ),
    },
    "BR-SENSITIVE-001": {
        "domain": (_SENSITIVE,),
        "pass_groups": (
            (
                r"dado~sens[ií]vel|sensitive~(data|consent)|consentimento~(espec[ií]fico|destacado)|"
                r"art~?11|hip[oó]tese~sens[ií]vel|nullable\s*=\s*true",
            ),
            (r"encrypt|cifr|criptograf|\bkms\b|access~reinforced|audit",),
        ),
        "fail": (
            rf"({_SENSITIVE})\w*\s*=\s*column\([^)\n]*nullable\s*=\s*false",
            rf"<input[^>\n]*name=[\"'][^\"'\n]*({_SENSITIVE})[^\"'\n]*[\"'][^>\n]*\brequired\b",
            r"(biometric~template|impressao~digital|dado~biometrico)\s+string\b(?!\?)",
        ),
    },
    "BR-PURPOSE-001": {
        "pass_groups": (
            (
                r"\bpurposes?\s*[:=\[(]|finalidades?\s*[:=\[(]|purpose~bound|purpose~code|"
                r"allowed~purposes|finalidade~(espec[ií]fica|declarada|do~tratamento)",
            ),
        ),
    },
    "BR-MINIMIZE-001": {
        "pass_groups": (
            (
                r"data~minimi|minimi[sz]a|fields~limited|id~only|load~only|exclude=|only=\[|"
                r"pseudonymi|pseudonimiz|dados~m[ií]nimos|campos~necess[aá]rios",
            ),
        ),
        "fail": (
            r"(log(ging|ger)?\.(info|debug|warning|warn|error|exception)|"
            r"console\.(log|info|debug|warn|error)|\bprint)\([^\n]*(" + _PII_LOG_ARGS + r")",
        ),
    },
    "BR-QUALITY-001": {
        "pass_groups": (
            _UPDATE_ROUTE,
            (
                r"validat|pydantic|basemodel|\bzod\b|z\.object|\bjoi\b|marshmallow|wtforms|"
                r"serializer|class~validator|\byup\b|valida(r|dor|[cç][aã]o)",
            ),
        ),
    },
    # 2 of 6 elevated controls: art. 9º notice with controller/DPO contact + purpose & rights.
    "BR-NOTICE-001": {
        "pass_groups": (
            (
                r"privacy~(policy|notice)|pol[ií]tica~de~privacidade|aviso~de~privacidade",
            ),
            (
                r"encarregado|\bdpo\b|dpo@|privacidade@|privacy@|controlador|controller",
            ),
            (
                r"direitos~do~titular|data~subject~rights|acesso.*corre[cç][aã]o.*elimina[cç][aã]o|"
                r"access.*correct.*delet",
            ),
        ),
    },
    "BR-ACCESS-001": {
        "pass_groups": (
            (
                _route("get", "post") + r"[^\n]*(export|dsar|my~data|meus~dados|access~request|"
                r"confirmar~tratamento|exportar|download)",
                r"(def|function)\s+\w*(export|dsar|meus~dados|confirm~processing|exportar)\w*",
            ),
            _AUTH_STRICT + _x(r"verify~identity|verificar~identidade|req\.user"),
        ),
    },
    "BR-CORRECT-001": {
        "pass_groups": (
            _UPDATE_ROUTE,
            (
                r"propagat|propagar|sync|notificar~(operadores|destinat[aá]rios)|"
                r"atualizar~cadastro|save~profile|aplicar~altera",
            ),
        ),
    },
    "BR-ERASE-001": {
        "pass_groups": (
            (
                _route("delete"),
                r"(def|function)\s+\w*(delete|erase|purge|anonymi[sz]e|eliminar|excluir|anonimizar)\w*"
                r"(user|account|data|me|usuario|conta|dados|titular)",
            ),
            (
                r"cascade|ondelete|anonymi|anonimiz|block~processing|bloquear~tratamento|"
                r"delete~where|hard~delete|eliminar~dados|excluir~dados",
            ),
        ),
    },
    "BR-PORTABILITY-001": {
        "pass_groups": (
            (
                _route("get", "post") + r"[^\n]*(portab|export)",
                r"(def|function)\s+\w*(portab|exportar~portabilidade|export~portable)\w*",
            ),
            (r"application/json|text/csv|formato~estruturado|structured~format|json\.dumps|res\.json",),
        ),
    },
    "BR-SHAREDINFO-001": {
        "pass_groups": (
            (
                _route("get") + r"[^\n]*(shared~use|compartilhamento|recipients|destinat[aá]rios|terceiros)",
                r"(def|function)\s+\w*(shared~entities|listar~compartilhamento|list~recipients)\w*",
            ),
            (r"uso~compartilhado|shared~entities|recipients|destinat[aá]rios|entidades~p[uú]blicas~e~privadas",),
        ),
    },
    "BR-CHANNEL-001": {
        "pass_groups": (
            (
                r"(privacidade|privacy|dpo|encarregado|dados)@|rights~requests?|"
                r"requerimento(s)?~(do~)?titular|solicita[cç][oõ]es~lgpd|canal~do~titular",
            ),
            (r"protocolo|ticket|request~id|case~id|prazo|due~date",),
        ),
    },
    # 3 of 6 elevated controls: art. 20 automated decisions + review / criteria explanation.
    "BR-ADM-001": {
        "domain": _x(
            r"automated~decision|decis[aã]o~automatizada|credit~score|score~de~cr[eé]dito|"
            r"risk~scoring|avaliacao~automatizada|perfil~comportamental"
        ),
        "pass_groups": (
            (
                r"automated~decision|decis[aã]o~automatizada|credit~score|score~de~cr[eé]dito|"
                r"risk~scoring",
            ),
            (
                r"request~review|solicitar~revis[aã]o|revis[aã]o~(de~decis[aã]o|humana)|"
                r"human~review|explain~criteria|explicar~crit[eé]rios|crit[eé]rios~(da~)?decis[aã]o",
            ),
        ),
    },
    "BR-RETENTION-001": {
        "pass_groups": (
            (
                r"retention|reten[cç][aã]o|\bttl\b|expire|purge|expurgo|older~than|"
                r"t[eé]rmino~do~tratamento|prazo~de~guarda",
            ),
            (
                r"\bpurge\b|expurgar|cleanup|delete~where|delete~expired|\bcron\b|celery|schedule|"
                r"lifecycle|eliminar~vencidos|purgar~vencidos",
            ),
        ),
        "fail": (
            r"retention\w*\s*[:=]\s*(none|forever|infinite)|never~expire|no~ttl|"
            r"reten(ci[oó]n|[cç][aã]o)\w*\s*[:=]\s*(none|null|nunca|infinit)",
        ),
    },
    "BR-ANON-001": {
        "domain": _x(
            r"analytics|anal[ií]tica|pseudonym|pseudonimiz|anonymi[sz]|anonimiz|dataset|etl|pipeline"
        ),
        "pass_groups": (
            (r"anonymi[sz]|anonimiz|pseudonymi|pseudonimiz|k~anonym|salted~hash|hmac",),
            (
                r"secret~salt|chave~separada|separate~key|isolated~salt|kms|"
                r"informa[cç][aã]o~adicional~separada",
            ),
        ),
    },
    "BR-CHILDREN-001": {
        "domain": _NNA_DOMAIN,
        "pass_groups": (
            (
                r"parental~consent|consentimento~(espec[ií]fico|parental|dos~pais|do~respons[aá]vel)|"
                r"respons[aá]vel~legal|guardian~consent",
            ),
            (
                r"verify~parent|verifica[cç][aã]o~(do~)?respons[aá]vel|esfor[cç]os~razo[aá]veis|"
                r"melhor~interesse|best~interest",
            ),
        ),
    },
    "BR-IAM-001": {
        "pass_groups": (_AUTH_STRICT,),
        "fail_fn": _admin_route_without_auth,
    },
    # 4 of 6 elevated controls: art. 46 §2º / art. 49 security & privacy by design defaults.
    "BR-PBDESIGN-001": {
        "domain": _PII + _x(r"user~settings|prefer[eê]ncias~de~privacidade|privacy~settings"),
        "pass_groups": (
            (
                r"default~visibility\s*[:=]\s*[\"']private[\"']|"
                r"visibilidade~padr[aã]o\s*[:=]\s*[\"']privad[ao][\"']|"
                r"perfil~p[uú]blico\s*[:=]\s*false|"
                r"profile~public\s*[:=]\s*(false|column\([^)\n]*default\s*=\s*false)|"
                r"compartilhamento~padr[aã]o\s*[:=]\s*false",
            ),
            (
                r"session~cookie~secure\s*[:=]\s*true|httponly\s*[:=]\s*true|"
                r"samesite\s*[:=]\s*[\"'](strict|lax)[\"']",
            ),
        ),
    },
    "BR-LOGS-001": {
        "pass_groups": (
            (
                r"audit~(log|trail|logger|event)|getlogger\([\"']audit|log~de~auditoria|"
                r"auditoria\.(info|log|registrar)|registrar~auditoria",
            ),
            (r"access|export|erase|delete|admin|acesso|exportar|excluir|altera[cç][aã]o",),
        ),
    },
    "BR-EXFIL-001": {
        "pass_groups": (
            (
                _route("get", "post")
                + r"[^\n]*(export|dump|download|exportar|baixar|meus~dados|portabilidade)",
                r"(def|function)\s+\w*(export|dump|download|exportar)\w*",
            ),
            _AUTH_STRICT + _x(r"rate~limit|dlp|permission|permiss[aã]o"),
        ),
        "fail_fn": _dump_without_auth,
    },
    "BR-CRYPTO-001": {
        "pass_groups": (
            (
                r"sslmode\s*=\s*(require|verify)|\bssl\s*[:=]\s*(true|\{)|database~ssl|\btls\b|"
                r"session~cookie~secure|hsts|force~https|rejectunauthorized\s*:\s*true",
            ),
            (r"encrypt|\bkms\b|fernet|\baes\b|\bsse\b|at~rest|criptograf",),
        ),
        "fail": (
            r"sslmode\s*=\s*(disable|allow)|verify\s*=\s*false|\bssl\s*=\s*false|"
            r"storage~?encrypted\s*[:=]\s*false|rejectunauthorized\s*:\s*false",
        ),
    },
    "BR-BACKUP-001": {
        "pass_groups": (
            (r"backup|snapshot|pg~dump|point~in~time|pitr|c[oó]pia~de~seguran[cç]a",),
            (r"storage~encrypted\s*[:=]\s*true|kms_key_id|kmskeyid|block~public",),
        ),
        "fail": (
            r"backup~?retention(~?period)?\s*[:=]\s*0\b|"
            r"storage~?encrypted\s*[:=]\s*false",
        ),
    },
    "BR-SHARED-001": {
        "domain": _x(
            r"webhook|sdk|third~part|integration|integra[cç][aã]o|uso~compartilhado|"
            r"shared~use|parceiro|partner|sendgrid|stripe|hubspot"
        ),
        "pass_groups": (
            (
                r"shared~use~(inventory|registry|list)|uso~compartilhado|destinat[aá]rios\s*[:=]|"
                r"recipient~inventory|parceiros~compartilhamento",
            ),
            (
                r"base~legal|legal~basis|sharing~basis|consentimento~espec[ií]fico|"
                r"finalidade~compartilhamento",
            ),
        ),
    },
    "BR-XFER-001": {
        "pass_groups": (
            (
                r"international~transfers?|transfer[eê]ncias?~internacionais?|"
                r"cl[aá]usulas~padr[aã]o|standard~contractual|resolu[cç][aã]o~19|"
                r"decis[aã]o~de~adequa[cç][aã]o|adequacy~decision",
            ),
        ),
    },
    "BR-OPERATOR-001": {
        "domain": _x(r"processor|operador|suboperador|subprocessor|vendor|fornecedor|\bdpa\b"),
        "pass_groups": (
            (
                r"\boperador(es)?\b|processor|\bdpa\b|contrato~de~operador|"
                r"instru[cç][oõ]es~do~controlador|controller~instructions",
            ),
            (
                r"access~scope|escopo~de~acesso|least~privilege|privil[eé]gio~m[ií]nimo|"
                r"scoped|send-only|somente~envio",
            ),
        ),
    },
    "BR-CLOUD-001": {
        "domain": _x(r"saas|cloud|fornecedor|vendor|subprocessor|suboperador|aws_|aws::"),
        "pass_groups": (
            (
                r"(provider|vendor|fornecedor)\w*~?(inventory|registry|list|registro|invent[aá]rio)|"
                r"(invent[aá]rio|registro|lista)~?(de~?)?(fornecedor|provedor|operador)\w*|"
                r"subprocessors?\s*:|operadores\s*:",
            ),
            (
                r"offboard|revoke~access|deprovision|desligamento~(de~)?fornecedor|"
                r"revogar~(acesso|chaves)|encerramento~contratual",
            ),
        ),
    },
    "BR-OPS-001": {
        "domain": _x(r"stag(e|ing)|homologa[cç][aã]o|nonprod|\bseed|\bci\b"),
        "pass_groups": (
            (
                r"anonymi[sz]|anonimiz|sanitiz|scrub|\bmask|mascar|synthetic|sint[eé]tic|faker",
            ),
            (r"stag(e|ing)|homologa[cç][aã]o|\bdev\b|\bci\b|nonprod|\bseed",),
        ),
        "fail": (
            r"(restore|load|import|copy|restaurar|copiar)[_ -]?(from[_ -]?)?prod(uction|ucao)?[_ -]?"
            r"(dump|snapshot|db|data)",
        ),
    },
    "BR-INCIDENT-001": {
        "domain": _PII + (r"security|seguran[cç]a|incident|incidente|breach|viola[cç][aã]o",),
        "pass_groups": (
            (
                r"incident|incidente|breach|security~event|pagerduty|opsgenie|alertmanager|"
                r"comunica[cç][aã]o~de~incidente",
            ),
            (
                r"anpd|5~anos|5~years|1825|five~years|reten[cç][aã]o~(de~)?incidentes|"
                r"incident~retention|resolu[cç][aã]o~15",
            ),
        ),
    },
    "BR-STORAGE-001": {
        "domain": (
            r"aws_db|aws::rds|rds|\bdb\b|database|banco~de~dados|bucket|aws_s3|aws::s3|postgres|mysql|mongo",
        ),
        "pass_groups": (
            (r"publicly~accessible\s*[:=]\s*false|private~(subnet|network)",),
            (r"block~public|10\.0\.0\.0/16",),
        ),
        "fail_fn": _open_db_ingress,
    },
    "BR-SECRETS-001": {
        "domain": _x(
            r"password|secret|api~key|chave~api|token|credential|senha|environ|getenv|process\.env"
        ),
        "pass_groups": (
            (
                r"os\.environ|os\.getenv|process\.env|secret~?manager|secrets~manager|\bvault\b|\bssm\b",
            ),
            (
                r"admin~?(api~?key|secret|token)|read~?only~?key|chave~?admin|chave~?leitura|"
                r"separate~?admin|escopo~?separado",
            ),
        ),
        "fail_fn": _hardcoded_secret,
    },
    # 5 of 6 elevated controls: art. 37 ROPA / registro de operações de tratamento.
    "BR-RECORDS-001": {
        "pass_groups": (
            (
                r"\bropa\b|registro~de~opera[cç][oõ]es(~de~tratamento)?|"
                r"record~of~processing~activities|processing~activities~register|"
                r"relat[oó]rio~de~opera[cç][oõ]es~art~?37",
            ),
            (r"finalidade|purpose",),
            (r"base~legal|legal~basis|reten[cç][aã]o|retention",),
        ),
    },
    # 6 of 6 elevated controls: art. 11 §§4–5 health data sharing guard.
    "BR-HEALTH-001": {
        "domain": (_HEALTH_DOMAIN,),
        "pass_groups": (
            (_HEALTH_DOMAIN,),
            (
                r"prohibit~economic~sharing|vedado~compartilhamento~econ[oô]mico|"
                r"allow~economic~health~sharing\s*[:=]\s*false|"
                r"compartilhamento~vantagem~economica\s*[:=]\s*false|"
                r"finalidade~assistencial~apenas|assistential~only\s*[:=]\s*true|art~?11~?par~?4",
            ),
        ),
    },
    "BR-OPPOSE-001": {
        "domain": _x(
            r"legitimate~interest|leg[ií]timo~interesse|dispensa~de~consentimento|"
            r"consent~waiver|oposi[cç][aã]o~ao~tratamento|object~to~processing"
        ),
        "pass_groups": (
            (
                _ANY_ROUTE + r"[^\n]*(oppos|oposi[cç][aã]o|object)",
                r"(def|function)\s+\w*(oppose|registrar~oposicao|register~opposition|object~processing)\w*",
            ),
            (
                r"opposition~flag|flag~oposicao|oposi[cç][aã]o~registrada|"
                r"suspend~on~opposition|suspender~por~oposicao|stop~nonconsented",
            ),
        ),
    },
    "BR-ECA-DEFAULTS-001": {
        "domain": _NNA_DOMAIN,
        "pass_groups": (
            (
                r"teen~default~private|padrao~adolescente~privado|minor~profile~private|"
                r"eca~high~privacy~default|configuracao~mais~protetora",
            ),
            (
                r"geolocation~default\s*[:=]\s*false|geolocalizacao~padrao\s*[:=]\s*false|"
                r"public~search\s*[:=]\s*false|busca~publica\s*[:=]\s*false",
            ),
        ),
    },
    "BR-ECA-AGE-001": {
        "domain": _NNA_DOMAIN + _x(r"age~assurance|aferi[cç][aã]o~de~idade|18\+|conteudo~adulto"),
        "pass_groups": (
            (
                r"age~assurance|aferi[cç][aã]o~de~idade|verificar~faixa~et[aá]ria|"
                r"age~verification~token|sinal~de~idade",
            ),
            (
                r"discard~id~document|descartar~documento|no~document~retention|"
                r"reter~documento\s*[:=]\s*false|store~id~image\s*[:=]\s*false",
            ),
        ),
    },
    "BR-ECA-PARENTAL-001": {
        "domain": _NNA_DOMAIN,
        "pass_groups": (
            (
                r"parental~supervision|supervis[aã]o~parental|parental~controls|"
                r"ferramentas~parentais|painel~do~respons[aá]vel",
            ),
            (
                r"under~16~guardian|menor~16~vinculado|vincular~respons[aá]vel|"
                r"guardian~account~id|responsavel~id",
            ),
        ),
    },
    "BR-ECA-ADS-001": {
        "domain": _NNA_DOMAIN + _x(r"ad~targeting|publicidade~infantil|segmenta[cç][aã]o~an[uú]ncios"),
        "pass_groups": (
            (
                r"block~minor~ads~profiling|vedar~perfilamento~infantil|"
                r"allow~behavioral~ads~minors\s*[:=]\s*false|"
                r"publicidade~comportamental~menores\s*[:=]\s*false",
            ),
            (
                r"reuse~age~data~for~ads\s*[:=]\s*false|"
                r"usar~dados~idade~para~anuncios\s*[:=]\s*false",
            ),
        ),
    },
    "BR-COOKIES-001": {
        "domain": _x(
            r"cookie~?(banner|consent|preferences)|banner~?cookies|prefer[eê]ncias~de~cookies|"
            r"consentimento~de~cookies|\bgtag\b|\bfbq\b|googletagmanager|analytics~consent|"
            r"cookies~n[aã]o~essenciais|aceitou~cookies"
        ),
        "pass_groups": (
            (
                r"cookie~?(banner|consent|preferences)|banner~?cookies|consentimento~de~cookies|"
                r"prefer[eê]ncias~de~cookies|cmp",
            ),
            (
                r"if\s*\(?[^\n]*(analytics~consent|cookie~consent|aceitou~cookies|consent\.analytics)|"
                r"reject~non~essential|rejeitar~n[aã]o~essenciais|block~until~consent",
            ),
        ),
        "fail_fn": _unconsented_tracking_tags,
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
