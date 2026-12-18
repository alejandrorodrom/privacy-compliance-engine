#!/usr/bin/env python3
"""CL-* inspection-check fixture runtime.

Synthetic +/-/edge trees only. Detectors report verdicts and path/identifier
names — never secret or PII values. A passing fixture suite does not certify
a product and does not change review_status.

Dual-track: ley_21719 edge fixtures may return not_applicable when the track
is not open. Foreign destination alone never becomes an automatic legal gap.
"""

from __future__ import annotations

from typing import Any, Callable

Files = dict[str, str]
Detector = Callable[[Files], dict[str, Any]]

# Foreign egress / inventory signal alone must never force fail on the − case.
SIGNAL_ONLY = frozenset(
    {
        "CL-XFER-001",
        "CL-INVENTORY-001",
        "CL-INVENTORY-002",
        "CL-LAWFUL-001",
        "CL-LAWFUL-002",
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
            return _verdict("not_applicable", "domain or track not active")
        if _has(low, *pass_all) and (not pass_any or _any(low, *pass_any)):
            return _verdict("pass", "control markers present")
        if signal_only:
            if _any(low, *domain_any):
                return _verdict("requires_review", "signal only; not an auto gap")
            return _verdict("requires_review", "signal inconclusive")
        if _any(low, *fail_any) and _any(low, *domain_any):
            return _verdict("fail", "demonstrable control absence in active domain")
        if _any(low, *domain_any) and not _has(low, *pass_all):
            # Weak absence with domain still needs review unless fail markers fire.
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


# --- family helpers ---------------------------------------------------------

def _inv(cid: str) -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("pii_inventory", "inventory_locations"),
            fail_any=("inventory_missing",),
            domain_any=("user_email", "dato_personal", "pii"),
            na_any=("no_pii", "track_not_open"),
            signal_only=cid in SIGNAL_ONLY,
        ),
        _fx(
            "user_email=row\npii_inventory=True\ninventory_locations=['users']\n",
            "user_email=row\ndato_personal=True\n# missing inventory is signal, not auto gap\n",
            "track_not_open=True\nno_pii=True\n",
        ),
    )


def _lawful(cid: str) -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("lawful_basis", "basis_recorded"),
            fail_any=("basis_missing", "forced_checkbox"),
            domain_any=("user_email", "collect", "form"),
            na_any=("no_pii", "track_not_open"),
            signal_only=cid in SIGNAL_ONLY,
        ),
        _fx(
            "form=True\ncollect=True\nuser_email=row\nlawful_basis='consent'\nbasis_recorded=True\n",
            "form=True\ncollect=True\nuser_email=row\n# lawful basis signal alone\n",
            "no_pii=True\ntrack_not_open=True\n",
        ),
    )


def _notice() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("privacy_notice", "purpose_informed"),
            fail_any=("notice_missing",),
            domain_any=("form", "collect", "user_email"),
            na_any=("no_capture", "track_not_open"),
        ),
        _fx(
            "form=True\ncollect=True\nuser_email=row\nprivacy_notice=True\npurpose_informed=True\n",
            "form=True\ncollect=True\nuser_email=row\nnotice_missing=True\n",
            "no_capture=True\n",
            filename="form.html",
        ),
    )


def _consent_capture() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("consent_event", "recorded_at"),
            pass_any=("written", "electronic_equivalent", "affirmative_act"),
            fail_any=("checkbox_only", "consent_not_persisted"),
            domain_any=("consent", "authorize", "form"),
            na_any=("no_consent_flow", "track_not_open"),
        ),
        _fx(
            "consent=True\nform=True\nconsent_event=1\nrecorded_at=ts\nwritten=True\nelectronic_equivalent=True\n",
            "consent=True\nform=True\ncheckbox_only=True\nconsent_not_persisted=True\n",
            "no_consent_flow=True\n",
            filename="consent.py",
        ),
    )


def _consent_revoke() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("revoke", "processing_allowed=false"),
            fail_any=("revoke_ignored", "processing_allowed=true"),
            domain_any=("consent", "revoke"),
            na_any=("no_consent_flow", "track_not_open"),
        ),
        _fx(
            "consent=True\ndef revoke():\n    processing_allowed=False\nrevoke=True\n",
            "consent=True\ndef revoke():\n    processing_allowed=True\nrevoke_ignored=True\n",
            "no_consent_flow=True\n",
            filename="revoke.py",
        ),
    )


def _sensitive() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("sensitive_inventory", "sensitive_acl"),
            fail_any=("sensitive_unlabeled",),
            domain_any=("health", "sensitive", "biometric", "union"),
            na_any=("no_sensitive", "track_not_open"),
        ),
        _fx(
            "health_condition=text\nsensitive=True\nsensitive_inventory=['health']\nsensitive_acl=restricted\n",
            "health_condition=text\nsensitive=True\nsensitive_unlabeled=True\n",
            "no_sensitive=True\n",
            filename="schema.sql",
        ),
    )


def _purpose() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("purpose_scope",),
            fail_any=("purpose_drift", "reuse_without_scope"),
            domain_any=("user_email", "etl", "warehouse"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "user_email=row\netl=True\npurpose_scope='billing'\n",
            "user_email=row\netl=True\npurpose_drift=True\nreuse_without_scope=True\n",
            "no_pii=True\n",
            filename="etl.py",
        ),
    )


def _risk() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("objective_morosity_only",),
            fail_any=("risk_score_from_pii", "commercial_prediction"),
            domain_any=("credit", "risk", "morosity"),
            na_any=("no_credit_product", "track_not_open"),
        ),
        _fx(
            "credit=True\nrisk=True\nmorosity=True\nobjective_morosity_only=True\n",
            "credit=True\nrisk=True\ncommercial_prediction=True\nrisk_score_from_pii=True\n",
            "no_credit_product=True\n",
            filename="risk.py",
        ),
    )


def _quality() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("update_record",),
            fail_any=("immutable_stale", "no_update"),
            domain_any=("user_email", "profile"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "user_email=row\nprofile=True\ndef update_record():\n    pass\n",
            "user_email=row\nprofile=True\nimmutable_stale=True\nno_update=True\n",
            "no_pii=True\n",
            filename="crud.py",
        ),
    )


def _survey() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("survey", "optional_flag", "purpose_informed"),
            fail_any=("survey_no_notice",),
            domain_any=("survey", "poll"),
            na_any=("no_survey", "track_not_open"),
        ),
        _fx(
            "survey=True\npoll=True\noptional_flag=True\npurpose_informed=True\n",
            "survey=True\npoll=True\nsurvey_no_notice=True\n",
            "no_survey=True\n",
            filename="survey.py",
        ),
    )


def _marketing() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("opt_out", "skip_campaign"),
            fail_any=("campaign_ignores",),
            domain_any=("campaign", "marketing"),
            na_any=("no_marketing", "track_not_open"),
        ),
        _fx(
            "campaign=True\nmarketing=True\nopt_out=True\nskip_campaign=True\n",
            "campaign=True\nmarketing=True\nopt_out=True\ncampaign_ignores=True\n",
            "no_marketing=True\n",
            filename="mkt.py",
        ),
    )


def _rights_access() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("access_subject",),
            fail_any=("access_denied_hardcoded", "no_access_path"),
            domain_any=("user_email", "rights"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "rights=True\nuser_email=row\ndef access_subject(sid):\n    return row\n",
            "rights=True\nuser_email=row\nno_access_path=True\naccess_denied_hardcoded=True\n",
            "no_pii=True\n",
            filename="rights.py",
        ),
    )


def _rights_copy() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("export_subject", "copy_registry"),
            fail_any=("no_copy_path",),
            domain_any=("user_email", "rights"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "rights=True\nuser_email=row\ndef export_subject():\n    pass\ncopy_registry=True\n",
            "rights=True\nuser_email=row\nno_copy_path=True\n",
            "no_pii=True\n",
            filename="copy.py",
        ),
    )


def _rights_rectify() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("update_record",),
            fail_any=("no_rectify_path", "immutable_record"),
            domain_any=("user_email", "rights"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "rights=True\nuser_email=row\ndef update_record():\n    pass\n",
            "rights=True\nuser_email=row\nno_rectify_path=True\nimmutable_record=True\n",
            "no_pii=True\n",
            filename="rectify.py",
        ),
    )


def _rights_erase() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("delete_subject",),
            fail_any=("no_erase_path", "append_only"),
            domain_any=("user_email", "rights"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "rights=True\nuser_email=row\ndef delete_subject(sid):\n    pass\n",
            "rights=True\nuser_email=row\nno_erase_path=True\nappend_only=True\n",
            "no_pii=True\n",
            filename="erase.py",
        ),
    )


def _rights_block() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("block_flag",),
            fail_any=("no_block_path",),
            domain_any=("user_email", "rights", "block"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "rights=True\nblock=True\nuser_email=row\nblock_flag=True\n",
            "rights=True\nblock=True\nuser_email=row\nno_block_path=True\n",
            "no_pii=True\n",
            filename="block.py",
        ),
    )


def _rights_channel() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("rights_channel",),
            pass_any=("email_inbox", "contact_form", "electronic_equivalent"),
            fail_any=("no_rights_channel",),
            domain_any=("user_email", "rights"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "rights=True\nuser_email=row\nrights_channel=True\ncontact_form=True\nelectronic_equivalent=True\n",
            "rights=True\nuser_email=row\nno_rights_channel=True\n",
            "no_pii=True\n",
            filename="channel.py",
        ),
    )


def _retention() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("ttl", "purge_expired"),
            fail_any=("no_lifecycle", "job_disabled"),
            domain_any=("user_email", "pii"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "user_email=row\npii=True\nttl=90\ndef purge_expired():\n    delete()\n",
            "user_email=row\npii=True\nno_lifecycle=True\njob_disabled=True\n",
            "no_pii=True\n",
            filename="jobs.py",
        ),
    )


def _confidentiality() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("auth_required", "acl"),
            fail_any=("public_read", "world_readable"),
            domain_any=("user_email", "pii"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "user_email=row\npii=True\nauth_required=True\nacl=private\n",
            "user_email=row\npii=True\npublic_read=True\nworld_readable=True\n",
            "no_pii=True\n",
            filename="acl.yaml",
        ),
    )


def _security() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("security_controls",),
            pass_any=("iam", "encryption", "backup"),
            fail_any=("security_absent", "open_store"),
            domain_any=("user_email", "pii"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "user_email=row\npii=True\nsecurity_controls=True\niam=True\nencryption=True\n",
            "user_email=row\npii=True\nsecurity_absent=True\nopen_store=True\n",
            "no_pii=True\n",
            filename="sec.yaml",
        ),
    )


def _iam() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("login_required", "authorize_resource"),
            fail_any=("authn_without_authz",),
            domain_any=("user_email", "api"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "api=True\nuser_email=row\nlogin_required=True\nauthorize_resource=True\n",
            "api=True\nuser_email=row\nlogin_required=True\nauthn_without_authz=True\n",
            "no_pii=True\n",
            filename="api.py",
        ),
    )


def _encrypt() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("tls",),
            pass_any=("at_rest_encryption", "kms"),
            fail_any=("cleartext_http", "unencrypted_disk"),
            domain_any=("user_email", "pii"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "user_email=row\npii=True\ntls=True\nat_rest_encryption=True\nkms=True\nhttps://api\n",
            "user_email=row\npii=True\ncleartext_http=True\nunencrypted_disk=True\nhttp://api\n",
            "no_pii=True\n",
            filename="crypto.yaml",
        ),
    )


def _backup() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("backup", "restore_tested"),
            fail_any=("no_backup", "backup_public"),
            domain_any=("user_email", "pii"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "user_email=row\npii=True\nbackup=True\nrestore_tested=True\n",
            "user_email=row\npii=True\nno_backup=True\nbackup_public=True\n",
            "no_pii=True\n",
            filename="backup.yaml",
        ),
    )


def _harden() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("private", "sg_internal"),
            fail_any=("0.0.0.0/0", "world_readable"),
            domain_any=("user_email", "db"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "db=True\nuser_email=row\nprivate=True\nsg_internal=True\n",
            "db=True\nuser_email=row\n0.0.0.0/0=True\nworld_readable=True\n",
            "no_pii=True\n",
            filename="db.yaml",
        ),
    )


def _secrets() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("secret_name", "from_env"),
            fail_any=("hardcoded_secret", "password="),
            domain_any=("api", "prod", "user_email"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "prod=True\napi=True\nuser_email=row\nsecret_name='DB_PASSWORD'\nfrom_env=True\n",
            "prod=True\napi=True\nuser_email=row\nhardcoded_secret=True\npassword='EXAMPLE_PLACEHOLDER'\n",
            "no_pii=True\n",
            filename="config.py",
        ),
    )


def _xmit() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("transmission_log", "requester_id", "purpose"),
            fail_any=("xmit_no_log",),
            domain_any=("transmission", "network_request"),
            na_any=("no_transmission", "track_not_open"),
        ),
        _fx(
            "transmission=True\nnetwork_request=True\ntransmission_log=True\nrequester_id=1\npurpose='billing'\n",
            "transmission=True\nnetwork_request=True\nxmit_no_log=True\n",
            "no_transmission=True\n",
            filename="xmit.py",
        ),
    )


def _proc() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("processor", "offboard"),
            fail_any=("processor_unscoped", "credentials_remain"),
            domain_any=("processor", "vendor"),
            na_any=("no_processor", "track_not_open"),
        ),
        _fx(
            "processor=True\nvendor=True\noffboard=True\ndelete_on_offboard=True\n",
            "processor=True\nvendor=True\nprocessor_unscoped=True\ncredentials_remain=True\n",
            "no_processor=True\n",
            filename="iam.yaml",
        ),
    )


def _outsrc() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("saas", "inventory_providers"),
            fail_any=("unknown_saas",),
            domain_any=("saas", "cloud"),
            na_any=("no_saas", "track_not_open"),
        ),
        _fx(
            "saas=True\ncloud=True\ninventory_providers=['s3']\n",
            "saas=True\ncloud=True\nunknown_saas=True\nuser_email=stored\n",
            "no_saas=True\n",
            filename="cloud.yaml",
        ),
    )


def _downstream() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("propagate",),
            fail_any=("local_only", "no_downstream_sync"),
            domain_any=("cession", "webhook", "downstream"),
            na_any=("no_cession", "track_not_open"),
        ),
        _fx(
            "cession=True\nwebhook=True\ndownstream=True\ndef delete_subject():\n    propagate()\n",
            "cession=True\nwebhook=True\ndownstream=True\ndef delete_subject():\n    local_only=True\nno_downstream_sync=True\n",
            "no_cession=True\n",
            filename="sync.py",
        ),
    )


def _exfil() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("auth_required",),
            pass_any=("export_guard", "dlp"),
            fail_any=("open_csv_dump",),
            domain_any=("csv", "dump", "export"),
            na_any=("no_export", "track_not_open"),
        ),
        _fx(
            "export=True\ncsv=True\ndump=True\nauth_required=True\nexport_guard=True\n",
            "export=True\ncsv=True\ndump=True\nopen_csv_dump=True\n",
            "no_export=True\n",
            filename="export.py",
        ),
    )


def _debt() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("debt_filters",),
            pass_any=("utilities_blocked", "education_blocked", "health_blocked", "cesantia_block"),
            fail_any=("debt_comms_unfiltered",),
            domain_any=("debt", "morosity", "commercial_bulletin"),
            na_any=("no_debt_product", "track_not_open"),
        ),
        _fx(
            "debt=True\nmorosity=True\ncommercial_bulletin=True\ndebt_filters=True\nutilities_blocked=True\ncesantia_block=True\n",
            "debt=True\nmorosity=True\ncommercial_bulletin=True\ndebt_comms_unfiltered=True\n",
            "no_debt_product=True\n",
            filename="debt.py",
        ),
    )


def _proof() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("licitud_record", "basis_recorded"),
            fail_any=("no_licitud_record",),
            domain_any=("user_email", "collect", "consent"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "collect=True\nconsent=True\nuser_email=row\nlicitud_record=True\nbasis_recorded=True\n",
            "collect=True\nconsent=True\nuser_email=row\nno_licitud_record=True\n",
            "track_not_open=True\n",
            filename="proof.py",
        ),
    )


def _health() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("health_scope", "health_block"),
            fail_any=("health_unscoped",),
            domain_any=("health", "biological", "sample"),
            na_any=("no_health", "track_not_open"),
        ),
        _fx(
            "health=True\nbiological=True\nsample=True\nhealth_scope='sanitary'\nhealth_block=True\n",
            "health=True\nbiological=True\nsample=True\nhealth_unscoped=True\n",
            "no_health=True\ntrack_not_open=True\n",
            filename="health.py",
        ),
    )


def _biometric() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("biometric_notice", "system_id", "purpose_informed"),
            fail_any=("biometric_no_notice",),
            domain_any=("biometric", "fingerprint", "face_id"),
            na_any=("no_biometric", "track_not_open"),
        ),
        _fx(
            "biometric=True\nfingerprint=True\nbiometric_notice=True\nsystem_id='vendor-a'\npurpose_informed=True\n",
            "biometric=True\nfingerprint=True\nbiometric_no_notice=True\n",
            "no_biometric=True\ntrack_not_open=True\n",
            filename="bio.py",
        ),
    )


def _minim() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("fields_minimal",),
            fail_any=("collect_everything",),
            domain_any=("form", "dto", "user_email"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "form=True\ndto=True\nuser_email=row\nfields_minimal=True\nfields=['email']\n",
            "form=True\ndto=True\nuser_email=row\ncollect_everything=True\n",
            "no_pii=True\ntrack_not_open=True\n",
            filename="dto.py",
        ),
    )


def _notice21719() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("privacy_policy", "art14ter_present"),
            fail_any=("notice_missing",),
            domain_any=("web", "user_email", "pii"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "web=True\npii=True\nuser_email=row\nprivacy_policy=True\nart14ter_present=True\n",
            "web=True\npii=True\nuser_email=row\nnotice_missing=True\n",
            "track_not_open=True\n",
            filename="policy.html",
        ),
    )


def _geo() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("geo_notice", "purpose_informed"),
            fail_any=("geo_no_notice",),
            domain_any=("geolocation", "gps", "location"),
            na_any=("no_geo", "track_not_open"),
        ),
        _fx(
            "geolocation=True\ngps=True\nlocation=True\ngeo_notice=True\npurpose_informed=True\n",
            "geolocation=True\ngps=True\nlocation=True\ngeo_no_notice=True\n",
            "no_geo=True\ntrack_not_open=True\n",
            filename="geo.py",
        ),
    )


def _oppose() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("oppose", "stop_processing"),
            fail_any=("oppose_ignored",),
            domain_any=("rights", "oppose", "user_email"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "rights=True\noppose=True\nuser_email=row\nstop_processing=True\n",
            "rights=True\noppose=True\nuser_email=row\noppose_ignored=True\n",
            "no_pii=True\ntrack_not_open=True\n",
            filename="oppose.py",
        ),
    )


def _adm() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("human_review", "explanation_channel"),
            fail_any=("opaque_model_no_review",),
            domain_any=("automated_decision", "profiling", "adm"),
            na_any=("no_adm", "track_not_open"),
        ),
        _fx(
            "automated_decision=True\nprofiling=True\nadm=True\nhuman_review=True\nexplanation_channel=True\n",
            "automated_decision=True\nprofiling=True\nadm=True\nopaque_model_no_review=True\n",
            "no_adm=True\ntrack_not_open=True\n",
            filename="adm.py",
        ),
    )


def _portab() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("portability_export", "structured_format"),
            fail_any=("missing_portability_export",),
            domain_any=("rights", "portability", "user_email"),
            na_any=("portability_out_of_scope", "track_not_open"),
        ),
        _fx(
            "rights=True\nportability=True\nuser_email=row\nportability_export=True\nstructured_format=True\n",
            "rights=True\nportability=True\nuser_email=row\nmissing_portability_export=True\n",
            "portability_out_of_scope=True\ntrack_not_open=True\n",
            filename="port.py",
        ),
    )


def _contact() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("foreign_contact", "contact_operational"),
            fail_any=("foreign_no_contact",),
            domain_any=("foreign_controller", "no_chile_domicile"),
            na_any=("domestic_controller", "track_not_open"),
        ),
        _fx(
            "foreign_controller=True\nno_chile_domicile=True\nforeign_contact='privacy@example.com'\ncontact_operational=True\n",
            "foreign_controller=True\nno_chile_domicile=True\nforeign_no_contact=True\n",
            "domestic_controller=True\ntrack_not_open=True\n",
            filename="contact.py",
        ),
    )


def _anon() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("irreversible_dissociation",),
            fail_any=("reidentification_key", "mapping_table"),
            domain_any=("anonymize", "dissociate", "user_email"),
            na_any=("no_anon_claim", "track_not_open"),
        ),
        _fx(
            "anonymize=True\ndissociate=True\nuser_email=row\nirreversible_dissociation=True\n",
            "anonymize=True\ndissociate=True\nuser_email=row\nreidentification_key=1\nmapping_table=True\n",
            "no_anon_claim=True\ntrack_not_open=True\n",
            filename="anon.py",
        ),
    )


def _affil() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("member_exit", "anonymize_or_delete"),
            fail_any=("member_data_retained",),
            domain_any=("affiliation", "member"),
            na_any=("no_affiliation", "track_not_open"),
        ),
        _fx(
            "affiliation=True\nmember=True\nmember_exit=True\nanonymize_or_delete=True\n",
            "affiliation=True\nmember=True\nmember_exit=True\nmember_data_retained=True\n",
            "no_affiliation=True\ntrack_not_open=True\n",
            filename="affil.py",
        ),
    )


def _research() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("research_only_scope",),
            pass_any=("publish_anonymized", "reuse_blocked"),
            fail_any=("research_reuse",),
            domain_any=("research", "statistics", "scientific"),
            na_any=("no_research", "track_not_open"),
        ),
        _fx(
            "research=True\nstatistics=True\nscientific=True\nresearch_only_scope=True\npublish_anonymized=True\n",
            "research=True\nstatistics=True\nscientific=True\nresearch_reuse=True\n",
            "no_research=True\ntrack_not_open=True\n",
            filename="research.py",
        ),
    )


def _pbd() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("privacy_defaults", "minimal_defaults"),
            fail_any=("collect_by_default",),
            domain_any=("form", "settings", "user_email"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "form=True\nsettings=True\nuser_email=row\nprivacy_defaults=True\nminimal_defaults=True\n",
            "form=True\nsettings=True\nuser_email=row\ncollect_by_default=True\n",
            "no_pii=True\ntrack_not_open=True\n",
            filename="defaults.py",
        ),
    )


def _secrev() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("measure_review", "review_schedule"),
            fail_any=("no_measure_review",),
            domain_any=("security_controls", "pii"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "pii=True\nsecurity_controls=True\nmeasure_review=True\nreview_schedule='quarterly'\n",
            "pii=True\nsecurity_controls=True\nno_measure_review=True\n",
            "no_pii=True\ntrack_not_open=True\n",
            filename="secrev.py",
        ),
    )


def _audit() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("audit_log", "access_log"),
            fail_any=("no_audit_log",),
            domain_any=("user_email", "pii", "admin"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "admin=True\npii=True\nuser_email=row\naudit_log=True\naccess_log=True\n",
            "admin=True\npii=True\nuser_email=row\nno_audit_log=True\n",
            "no_pii=True\ntrack_not_open=True\n",
            filename="audit.py",
        ),
    )


def _subproc() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("subprocessor_flag", "controller_auth"),
            fail_any=("subprocessor_unauth",),
            domain_any=("subprocessor", "processor_chain"),
            na_any=("no_subprocessor", "track_not_open"),
        ),
        _fx(
            "subprocessor=True\nprocessor_chain=True\nsubprocessor_flag=True\ncontroller_auth=True\n",
            "subprocessor=True\nprocessor_chain=True\nsubprocessor_unauth=True\n",
            "no_subprocessor=True\ntrack_not_open=True\n",
            filename="subproc.yaml",
        ),
    )


def _cesion() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("cession_record", "purpose_scope"),
            fail_any=("cession_uncontrolled",),
            domain_any=("cession", "transfer_out"),
            na_any=("no_cession", "track_not_open"),
        ),
        _fx(
            "cession=True\ntransfer_out=True\ncession_record=True\npurpose_scope='contract'\n",
            "cession=True\ntransfer_out=True\ncession_uncontrolled=True\n",
            "no_cession=True\ntrack_not_open=True\n",
            filename="cesion.py",
        ),
    )


def _xfer() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("egress_inventory",),
            fail_any=("hidden_foreign_egress",),
            domain_any=("region", "cdn", "foreign"),
            na_any=("local_only", "track_not_open"),
            signal_only=True,
        ),
        _fx(
            "region=sa-east-1\negress_inventory=['sa-east-1']\n",
            "region=us-east-1\nforeign=True\ncdn=True\n# foreign destination alone is never a legal gap\n",
            "track_not_open=True\nlocal_only=True\n",
            filename="infra.yaml",
        ),
    )


def _nna() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("age_gate", "parental_consent"),
            fail_any=("child_flow_open",),
            domain_any=("child", "nna", "minor"),
            na_any=("no_nna", "track_not_open"),
        ),
        _fx(
            "child=True\nnna=True\nminor=True\nage_gate=True\nparental_consent=True\n",
            "child=True\nnna=True\nminor=True\nchild_flow_open=True\n",
            "no_nna=True\ntrack_not_open=True\n",
            filename="nna.py",
        ),
    )


def _incident() -> tuple[Detector, dict[str, Files]]:
    return (
        _make_detector(
            pass_all=("telemetry", "alert"),
            fail_any=("no_detection",),
            domain_any=("pii", "network", "security"),
            na_any=("no_pii", "track_not_open"),
        ),
        _fx(
            "pii=True\nnetwork=True\nsecurity=True\ntelemetry=True\nalert=True\nanomaly_event=True\n",
            "pii=True\nnetwork=True\nsecurity=True\nno_detection=True\n",
            "no_pii=True\ntrack_not_open=True\n",
            filename="mon.py",
        ),
    )


# Map every CL-* check to a family builder.
_BUILDERS: dict[str, Callable[[], tuple[Detector, dict[str, Files]]]] = {
    "CL-INVENTORY-001": lambda: _inv("CL-INVENTORY-001"),
    "CL-LAWFUL-001": lambda: _lawful("CL-LAWFUL-001"),
    "CL-NOTICE-001": _notice,
    "CL-CONSENT-001": _consent_capture,
    "CL-CONSENT-002": _consent_revoke,
    "CL-SENSITIVE-001": _sensitive,
    "CL-PURPOSE-001": _purpose,
    "CL-RISK-001": _risk,
    "CL-QUALITY-001": _quality,
    "CL-SURVEY-001": _survey,
    "CL-MARKETING-001": _marketing,
    "CL-ACCESS-001": _rights_access,
    "CL-COPY-001": _rights_copy,
    "CL-RECTIFY-001": _rights_rectify,
    "CL-ERASE-001": _rights_erase,
    "CL-BLOCK-001": _rights_block,
    "CL-RIGHTS-001": _rights_channel,
    "CL-RETENTION-001": _retention,
    "CL-ACCESS-002": _confidentiality,
    "CL-SECURITY-001": _security,
    "CL-IAM-001": _iam,
    "CL-ENCRYPT-001": _encrypt,
    "CL-BACKUP-001": _backup,
    "CL-HARDEN-001": _harden,
    "CL-SECRETS-001": _secrets,
    "CL-XMIT-001": _xmit,
    "CL-PROC-001": _proc,
    "CL-OUTSRC-001": _outsrc,
    "CL-DOWNSTREAM-001": _downstream,
    "CL-EXFIL-001": _exfil,
    "CL-DEBT-001": _debt,
    "CL-INVENTORY-002": lambda: _inv("CL-INVENTORY-002"),
    "CL-LAWFUL-002": lambda: _lawful("CL-LAWFUL-002"),
    "CL-PROOF-001": _proof,
    "CL-CONSENT-003": _consent_capture,
    "CL-CONSENT-004": _consent_revoke,
    "CL-SENSITIVE-002": _sensitive,
    "CL-HEALTH-001": _health,
    "CL-BIOMETRIC-001": _biometric,
    "CL-PURPOSE-002": _purpose,
    "CL-MINIM-001": _minim,
    "CL-QUALITY-002": _quality,
    "CL-NOTICE-002": _notice21719,
    "CL-GEO-001": _geo,
    "CL-ACCESS-003": _rights_access,
    "CL-RECTIFY-002": _rights_rectify,
    "CL-ERASE-002": _rights_erase,
    "CL-OPPOSE-001": _oppose,
    "CL-MARKETING-002": _marketing,
    "CL-ADM-001": _adm,
    "CL-BLOCK-002": _rights_block,
    "CL-PORTAB-001": _portab,
    "CL-RIGHTS-002": _rights_channel,
    "CL-CONTACT-001": _contact,
    "CL-RETENTION-002": _retention,
    "CL-ANON-001": _anon,
    "CL-AFFIL-001": _affil,
    "CL-RESEARCH-001": _research,
    "CL-PBD-001": _pbd,
    "CL-IAM-002": _iam,
    "CL-SECURITY-002": _security,
    "CL-SECREV-001": _secrev,
    "CL-AUDIT-001": _audit,
    "CL-EXFIL-002": _exfil,
    "CL-CONFID-001": _confidentiality,
    "CL-ENCRYPT-002": _encrypt,
    "CL-BACKUP-002": _backup,
    "CL-PROC-002": _proc,
    "CL-OUTSRC-002": _outsrc,
    "CL-SUBPROC-001": _subproc,
    "CL-CESION-001": _cesion,
    "CL-DOWNSTREAM-002": _downstream,
    "CL-XFER-001": _xfer,
    "CL-NNA-001": _nna,
    "CL-INCIDENT-001": _incident,
    "CL-DEBT-002": _debt,
    "CL-HARDEN-002": _harden,
    "CL-SECRETS-002": _secrets,
}


DETECTORS: dict[str, Detector] = {}
FIXTURES: dict[str, dict[str, Files]] = {}
for _cid, _builder in _BUILDERS.items():
    _det, _fix = _builder()
    DETECTORS[_cid] = _det
    FIXTURES[_cid] = _fix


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
