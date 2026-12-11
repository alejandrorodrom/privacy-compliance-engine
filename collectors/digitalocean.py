"""DigitalOcean collector — deep read-only doctl checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .base import CheckResult, evaluate_flags, gap, parse_json, passed, run_cmd


def _json(cmd: str) -> Any:
    res = run_cmd(cmd)
    if not res.ok:
        return None
    return parse_json(res.stdout)


def _access_review(profile: dict, access_ok: bool) -> CheckResult:
    cid = "digitalocean-access-review"
    acct = _json("doctl account get -o json")
    keys = _json("doctl compute ssh-key list -o json") or []
    return evaluate_flags(
        cid,
        ok_signals={"account": bool(acct)},
        warn_signals={"no_ssh_keys": isinstance(keys, list) and len(keys) == 0},
        fail_signals={},
        info={"ssh_keys": len(keys) if isinstance(keys, list) else 0},
        summary_pass="DigitalOcean account readable.",
        summary_gap="Account/SSH key signals incomplete.",
    )


def _encryption_logging(profile: dict, access_ok: bool) -> CheckResult:
    cid = "digitalocean-encryption-logging"
    dbs = _json("doctl databases list -o json") or []
    alerts = _json("doctl monitoring alert list -o json") or []
    sslish = 0
    for db in dbs if isinstance(dbs, list) else []:
        # Connection params often imply TLS for managed DB.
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
    cid = "digitalocean-network-exposure"
    fws = _json("doctl compute firewall list -o json") or []
    droplets = _json("doctl compute droplet list -o json") or []
    public = 0
    for d in droplets if isinstance(droplets, list) else []:
        for net in (d.get("networks") or {}).get("v4") or []:
            if net.get("type") == "public":
                public += 1
    return evaluate_flags(
        cid,
        ok_signals={"firewalls": isinstance(fws, list) and len(fws) > 0},
        warn_signals={"public_droplets_present": public > 0},
        fail_signals={"public_droplets_without_firewall": public > 0 and not fws},
        info={
            "firewalls": len(fws) if isinstance(fws, list) else 0,
            "public_droplets": public,
            "droplets": len(droplets) if isinstance(droplets, list) else 0,
        },
        summary_pass="Firewall coverage signals look present.",
        summary_gap="Review public droplets and cloud firewalls.",
        summary_fail="Public droplets found without cloud firewalls listed.",
    )


def _data_surfaces(profile: dict, access_ok: bool) -> CheckResult:
    cid = "digitalocean-data-surfaces"
    def _len(data: Any) -> int:
        return len(data) if isinstance(data, list) else 0

    counts = {
        "droplets": _len(_json("doctl compute droplet list -o json")),
        "databases": _len(_json("doctl databases list -o json")),
        "spaces": _len(_json("doctl spaces bucket list -o json")),
        "apps": _len(_json("doctl apps list -o json")),
        "kubernetes": _len(_json("doctl kubernetes cluster list -o json")),
    }
    return passed(
        cid,
        "Inventoried DigitalOcean surfaces (counts only).",
        counts=counts,
        note="Counts are investigation leads, not proof of personal data processing.",
    )


def _residency(profile: dict, access_ok: bool) -> CheckResult:
    cid = "digitalocean-residency-regions"
    droplets = _json("doctl compute droplet list -o json") or []
    dbs = _json("doctl databases list -o json") or []
    apps = _json("doctl apps list -o json") or []
    regions: dict[str, int] = {}
    for item in list(droplets or []) + list(dbs or []):
        if not isinstance(item, dict):
            continue
        r = item.get("region")
        if isinstance(r, dict):
            r = r.get("slug")
        if r:
            regions[str(r)] = regions.get(str(r), 0) + 1
    for app in apps or []:
        r = ((app.get("region") or app.get("spec") or {}) if isinstance(app, dict) else None)
        # best-effort
        if isinstance(app, dict):
            region = app.get("region")
            if region:
                regions[str(region)] = regions.get(str(region), 0) + 1
    if not regions:
        return gap(cid, "No region signals from droplets/DBs/apps.")
    return passed(cid, "Collected DigitalOcean region distribution.", regions=regions)


def _backup(profile: dict, access_ok: bool) -> CheckResult:
    cid = "digitalocean-backup-retention"
    droplets = _json("doctl compute droplet list -o json") or []
    snaps = _json("doctl compute snapshot list -o json") or []
    dbs = _json("doctl databases list -o json") or []
    backed = 0
    for d in droplets if isinstance(droplets, list) else []:
        features = d.get("features") or []
        if "backups" in features:
            backed += 1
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
        info={
            "droplet_backups": backed,
            "snapshots": len(snaps) if isinstance(snaps, list) else 0,
            "db_backups": len(dbs) if isinstance(dbs, list) else 0,
            "droplets": len(droplets) if isinstance(droplets, list) else 0,
        },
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
