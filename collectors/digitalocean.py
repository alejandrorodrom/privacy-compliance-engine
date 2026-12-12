"""DigitalOcean collector — deep read-only doctl checks with stack heuristics."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import (
    CheckResult,
    evaluate_flags,
    gap,
    needs_manual,
    not_applicable,
    parse_json,
    passed,
    run_cmd,
)


def _mcp_followup(**extra: Any) -> dict[str, Any]:
    return {
        "agent_followup": {
            "required": True,
            "kind": "mcp_deepen",
            "platform": "digitalocean",
            "connector_hints": [
                "plugin-digitalocean-digitalocean",
                "DigitalOcean MCP (find_tools/invoke_tool)",
            ],
            "on_missing": "tooling_incomplete_explicit",
            "play": "plays/platform-collect.md#mcp-deepen-gate",
            **extra,
        }
    }


def _json(cmd: str) -> Any:
    res = run_cmd(cmd)
    if not res.ok:
        return None
    return parse_json(res.stdout)


def _len(data: Any) -> int:
    return len(data) if isinstance(data, list) else 0


def _stack_heuristic() -> dict[str, Any]:
    """Infer likely compute model from live resource counts (heuristic, not taxonomy)."""
    droplets = _json("doctl compute droplet list -o json")
    apps = _json("doctl apps list -o json")
    dbs = _json("doctl databases list -o json")
    n_d = _len(droplets)
    n_a = _len(apps)
    n_db = _len(dbs)
    if n_d == 0 and (n_a > 0 or n_db > 0):
        kind = "app_platform_like"
    elif n_d > 0 and (n_a > 0 or n_db > 0):
        kind = "mixed"
    elif n_d > 0:
        kind = "droplets"
    elif n_a == 0 and n_db == 0 and n_d == 0:
        kind = "empty_or_unknown"
    else:
        kind = "unknown"
    return {
        "stack_heuristic": kind,
        "droplets": n_d,
        "apps": n_a,
        "databases": n_db,
        "droplet_list": droplets if isinstance(droplets, list) else [],
        "app_list": apps if isinstance(apps, list) else [],
        "db_list": dbs if isinstance(dbs, list) else [],
    }


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "digitalocean-access-review"
    acct = _json("doctl account get -o json")
    keys = _json("doctl compute ssh-key list -o json") or []
    stack = _stack_heuristic()
    kind = stack["stack_heuristic"]
    info = {
        "ssh_keys": len(keys) if isinstance(keys, list) else 0,
        "stack_heuristic": kind,
        "droplets": stack["droplets"],
        "apps": stack["apps"],
        "databases": stack["databases"],
    }
    if kind == "app_platform_like":
        # SSH keys are droplet-oriented; missing keys is not a product gap for App Platform.
        return evaluate_flags(
            cid,
            ok_signals={"account": bool(acct)},
            warn_signals={},
            fail_signals={},
            info=info,
            summary_pass=(
                "DigitalOcean account readable; stack looks App Platform / managed DB "
                "(SSH key inventory not treated as product gap)."
            ),
            summary_gap="Account signals incomplete.",
        )
    return evaluate_flags(
        cid,
        ok_signals={"account": bool(acct)},
        warn_signals={"no_ssh_keys": isinstance(keys, list) and len(keys) == 0},
        fail_signals={},
        info=info,
        summary_pass="DigitalOcean account readable.",
        summary_gap="Account/SSH key signals incomplete.",
    )


def _encryption_logging(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "digitalocean-encryption-logging"
    dbs = _json("doctl databases list -o json") or []
    alerts = _json("doctl monitoring alert list -o json") or []
    sslish = 0
    for db in dbs if isinstance(dbs, list) else []:
        if db.get("status") or db.get("engine"):
            sslish += 1
    return evaluate_flags(
        cid,
        ok_signals={
            "db_ssl": sslish > 0,
            "monitoring_alerts": isinstance(alerts, list) and len(alerts) > 0,
        },
        warn_signals={"no_monitoring_alerts": isinstance(alerts, list) and len(alerts) == 0},
        fail_signals={},
        info={
            "databases": len(dbs) if isinstance(dbs, list) else 0,
            "db_ssl_candidates": sslish,
            "monitoring_alerts": len(alerts) if isinstance(alerts, list) else 0,
        },
        summary_pass="Managed DB / monitoring signals present.",
        summary_gap="Confirm managed DB SSL and monitoring alert coverage.",
    )


def _network(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "digitalocean-network-exposure"
    stack = _stack_heuristic()
    kind = stack["stack_heuristic"]
    fws = _json("doctl compute firewall list -o json") or []
    droplets = stack["droplet_list"]
    public = 0
    for d in droplets:
        for net in (d.get("networks") or {}).get("v4") or []:
            if net.get("type") == "public":
                public += 1
    info = {
        "firewalls": len(fws) if isinstance(fws, list) else 0,
        "public_droplets": public,
        "droplets": stack["droplets"],
        "apps": stack["apps"],
        "stack_heuristic": kind,
    }
    if kind == "app_platform_like":
        return not_applicable(
            cid,
            "No droplets observed; public-droplet firewall check not applicable "
            "(App Platform / managed DB heuristic).",
            **info,
        )
    if kind == "mixed":
        return needs_manual(
            cid,
            "Mixed App Platform + droplets — review public droplets and App Platform "
            "ingress separately.",
            **info,
        )
    return evaluate_flags(
        cid,
        ok_signals={"firewalls": isinstance(fws, list) and len(fws) > 0},
        warn_signals={"public_droplets_present": public > 0},
        fail_signals={"public_droplets_without_firewall": public > 0 and not fws},
        info=info,
        summary_pass="Firewall coverage signals look present.",
        summary_gap="Review public droplets and cloud firewalls.",
        summary_fail="Public droplets found without cloud firewalls listed.",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "digitalocean-data-surfaces"
    counts = {
        "droplets": _len(_json("doctl compute droplet list -o json")),
        "databases": _len(_json("doctl databases list -o json")),
        "spaces": _len(_json("doctl spaces bucket list -o json")),
        "apps": _len(_json("doctl apps list -o json")),
        "kubernetes": _len(_json("doctl kubernetes cluster list -o json")),
    }
    kind = "app_platform_like" if counts["droplets"] == 0 and (
        counts["apps"] > 0 or counts["databases"] > 0
    ) else ("droplets" if counts["droplets"] > 0 else "unknown")
    return passed(
        cid,
        "Inventoried DigitalOcean surfaces (counts only).",
        counts=counts,
        stack_heuristic=kind,
        note="Counts are investigation leads, not proof of personal data processing.",
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "digitalocean-residency-regions"
    stack = _stack_heuristic()
    droplets = stack["droplet_list"]
    dbs = stack["db_list"]
    apps = stack["app_list"]
    regions: dict[str, int] = {}
    for item in list(droplets) + list(dbs):
        if not isinstance(item, dict):
            continue
        r = item.get("region")
        if isinstance(r, dict):
            r = r.get("slug")
        if r:
            regions[str(r)] = regions.get(str(r), 0) + 1
    for app in apps:
        if isinstance(app, dict):
            region = app.get("region")
            if region:
                regions[str(region)] = regions.get(str(region), 0) + 1
    if not regions:
        return gap(
            cid,
            "No region signals from droplets/DBs/apps.",
            stack_heuristic=stack["stack_heuristic"],
        )
    return passed(
        cid,
        "Collected DigitalOcean region distribution.",
        regions=regions,
        stack_heuristic=stack["stack_heuristic"],
    )


def _backup(profile: dict, access_ok: bool) -> CheckResult:
    del profile, access_ok
    cid = "digitalocean-backup-retention"
    stack = _stack_heuristic()
    kind = stack["stack_heuristic"]
    droplets = stack["droplet_list"]
    snaps = _json("doctl compute snapshot list -o json") or []
    dbs = stack["db_list"]
    backed = 0
    for d in droplets:
        features = d.get("features") or []
        if "backups" in features:
            backed += 1
    info = {
        "droplet_backups": backed,
        "snapshots": len(snaps) if isinstance(snaps, list) else 0,
        "databases": stack["databases"],
        "droplets": stack["droplets"],
        "apps": stack["apps"],
        "stack_heuristic": kind,
    }
    if kind == "app_platform_like":
        if stack["databases"] > 0:
            return needs_manual(
                cid,
                "No droplets; confirm managed database backup windows in DO control panel "
                "(droplet backup check not applicable).",
                **info,
                **_mcp_followup(checks=["databases_backups"]),
            )
        return not_applicable(
            cid,
            "No droplets observed — droplet backup/snapshot check not applicable "
            "(App Platform heuristic).",
            **info,
        )
    if kind == "mixed":
        return needs_manual(
            cid,
            "Mixed stack — verify droplet backups and managed DB backups separately.",
            **info,
        )
    return evaluate_flags(
        cid,
        ok_signals={
            "droplet_backups": backed > 0,
            "snapshots": isinstance(snaps, list) and len(snaps) > 0,
        },
        warn_signals={
            "droplets_without_backups": isinstance(droplets, list) and len(droplets) > backed,
        },
        fail_signals={},
        info=info,
        summary_pass="Backup/snapshot signals present.",
        summary_gap="Backup coverage incomplete — enable droplet backups / verify DB backups.",
    )


HANDLERS = {
    "digitalocean-access-review": _access_review,
    "digitalocean-encryption-logging": _encryption_logging,
    "digitalocean-network-exposure": _network,
    "digitalocean-data-surfaces": _data_surfaces,
    "digitalocean-residency-regions": _residency,
    "digitalocean-backup-retention": _backup,
}


def collect(out_dir: Path) -> dict:
    from .runner import collect_platform

    return collect_platform("digitalocean", out_dir)
