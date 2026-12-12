#!/usr/bin/env python3
"""Expand curated frameworks to 1:1 technical catalogs from official sources.

Usage:
  python3 scripts/expand_framework_1to1.py asvs nist-csf nist-pf
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "registry" / "sources" / "frameworks"
FW = ROOT / "registry" / "frameworks"


def slugify(text: str, max_len: int = 48) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return (s[:max_len].rstrip("-") or "item")


def load_module(fid: str) -> dict:
    return json.loads((FW / f"{fid}.json").read_text(encoding="utf-8"))


def write_module(fid: str, data: dict) -> None:
    path = FW / f"{fid}.json"
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {path} checks={len(data.get('tech_checks') or [])} controls={len(data.get('controls') or [])}")


def expand_asvs(mod: dict) -> dict:
    src = json.loads((SOURCES / "asvs-5.0.flat.json").read_text(encoding="utf-8"))
    reqs = src["requirements"]
    chapters: dict[str, dict] = {}
    for r in reqs:
        cid = r["chapter_id"]
        if cid not in chapters:
            chapters[cid] = {
                "id": f"asvs:{cid.lower()}",
                "title": f"{cid} {r['chapter_name']}",
                "summary": f"OWASP ASVS 5.0 chapter {cid} — {r['chapter_name']}.",
            }
    # Keep legacy control ids used by mappings.
    legacy = [
        {
            "id": "asvs:v5-auth",
            "title": "V6 Authentication (legacy id)",
            "summary": "Legacy control id alias for mappings; prefer asvs:v6.",
        },
        {
            "id": "asvs:v5-data-protection",
            "title": "V13 Data Protection (legacy id)",
            "summary": "Legacy control id alias for mappings; prefer asvs:v13.",
        },
    ]
    controls = list(chapters.values()) + legacy

    chapter_to_control = {c: chapters[c]["id"] for c in chapters}
    # Map V6/V13 reqs under legacy ids; keep the primary as the chapter id.
    checks = []
    for r in reqs:
        req_id = r["req_id"]  # e.g. V1.1.1
        chapter = r["chapter_id"]
        control_id = chapter_to_control[chapter]
        level = r.get("L") or "?"
        desc = (r.get("req_description") or "").strip()
        # Strip leading "Verify that" for shorter titles.
        title_en = desc
        if title_en.lower().startswith("verify that "):
            title_en = title_en[12:]
        title_en = title_en[0].upper() + title_en[1:] if title_en else req_id
        title_en_short = title_en if len(title_en) <= 160 else title_en[:157] + "..."
        title_es = f"{req_id}: {title_en_short}"  # ES mirrors EN for official ASVS wording.
        checks.append(
            {
                "id": f"asvs-tc-{req_id.lower().replace('.', '-')}",
                "control_id": control_id,
                "domain": chapter,
                "title_es": title_es,
                "title_en": f"{req_id}: {title_en_short}",
                "summary_es": f"ASVS 5.0 {req_id} (L{level}) — {desc}",
                "summary_en": f"ASVS 5.0 {req_id} (L{level}) — {desc}",
                "citation": f"OWASP ASVS 5.0 {req_id} ({r.get('section_id')}) — official GitHub/PDF",
                "evidence_kinds": ["code", "application", "infrastructure"],
                "verify_hints": [
                    f"Section {r.get('section_id')}: {r.get('section_name')}",
                    f"Level L{level}",
                    "Verify against official ASVS requirement text",
                ],
            }
        )

    mod["controls"] = controls
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-asvs5"
    mod["citation"] = "OWASP ASVS 5.0 — 1:1 requirements from official flat.json (mirror_ok)"
    mod["user_label_es"] = "OWASP ASVS 5.0 — verificación 1:1 de requisitos de seguridad de aplicaciones"
    mod["user_label_en"] = "OWASP ASVS 5.0 — 1:1 application security verification requirements"
    mod["applicability"] = (
        "Alcance técnico 1:1: un tech_check por cada requisito ASVS 5.0 del catálogo oficial "
        f"({len(checks)} requisitos). No certifica nivel L1/L2/L3; la selección de nivel es del engagement. "
        "Fuera de alcance: pentest manual exhaustivo y evidencia de evaluador externo."
    )
    rem = mod.get("out_of_scope_reminders") or []
    if not any(r.get("id") == "remind_asvs_level_selection" for r in rem):
        rem.append(
            {
                "id": "remind_asvs_level_selection",
                "title_es": "Selección formal de nivel L1/L2/L3",
                "title_en": "Formal L1/L2/L3 level selection",
                "summary_es": "Cada requisito tiene nivel L; el engagement decide qué niveles aplicar — no es certificación ASVS.",
                "summary_en": "Each requirement has a level L; the engagement chooses which levels apply — not an ASVS certification.",
                "citation": "OWASP ASVS 5.0 levels",
            }
        )
    mod["out_of_scope_reminders"] = rem
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a certification. "
        "Point-by-point 1:1 technical readiness against OWASP ASVS 5.0 official requirements. "
        "This engine does not issue ASVS certifications."
    )
    return mod


def expand_nist_csf(mod: dict) -> dict:
    subcats = json.loads((SOURCES / "nist-csf-2.0-subcategories.json").read_text(encoding="utf-8"))
    fn_meta = {
        "GV": ("nist-csf:govern", "Govern (GV)", "CSF 2.0 Govern function subcategories."),
        "ID": ("nist-csf:identify", "Identify (ID)", "CSF 2.0 Identify function subcategories."),
        "PR": ("nist-csf:protect", "Protect (PR)", "CSF 2.0 Protect function subcategories (legacy id)."),
        "DE": ("nist-csf:detect", "Detect (DE)", "CSF 2.0 Detect function subcategories (legacy id)."),
        "RS": ("nist-csf:respond", "Respond (RS)", "CSF 2.0 Respond function subcategories."),
        "RC": ("nist-csf:recover", "Recover (RC)", "CSF 2.0 Recover function subcategories."),
    }
    controls = [
        {"id": cid, "title": title, "summary": summary} for cid, title, summary in fn_meta.values()
    ]
    # Documentary-heavy categories stay as checks but are flagged in hints;
    # pure awareness (PR.AT) keeps a documentary note in verify_hints.
    checks = []
    for sid, stmt in sorted(subcats.items()):
        fn = sid.split(".")[0]
        control_id = fn_meta[fn][0]
        cat = sid.split("-")[0]  # e.g. GV.OC
        documentary = any(
            sid.startswith(p)
            for p in ("GV.PO-", "GV.OV-", "PR.AT-", "GV.RM-", "GV.RR-", "GV.OC-")
        )
        evidence = ["code", "infrastructure"] if not documentary else ["infrastructure", "code"]
        title = f"{sid}: {stmt}"
        if len(title) > 180:
            title = title[:177] + "..."
        checks.append(
            {
                "id": f"nist-csf-tc-{sid.lower().replace('.', '-')}",
                "control_id": control_id,
                "domain": cat,
                "title_es": title,
                "title_en": title,
                "summary_es": f"NIST CSF 2.0 {sid} — {stmt}"
                + (" (puede ser mayormente documental; buscar señal técnica)." if documentary else ""),
                "summary_en": f"NIST CSF 2.0 {sid} — {stmt}"
                + (" (may be mostly documentary; look for technical signals)." if documentary else ""),
                "citation": f"NIST CSF 2.0 Core subcategory {sid}",
                "evidence_kinds": evidence,
                "verify_hints": [
                    f"Subcategory {sid}",
                    "Category " + cat,
                    "Documentary evidence acceptable if no code/infra signal"
                    if documentary
                    else "Code/infra/config evidence preferred",
                ],
            }
        )
    mod["controls"] = controls
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-csf20"
    mod["citation"] = "NIST CSF 2.0 Core — 1:1 subcategories from NIST Reference Tool export"
    mod["user_label_es"] = "NIST CSF 2.0 — Core 1:1 (subcategorías)"
    mod["user_label_en"] = "NIST CSF 2.0 — Core 1:1 (subcategories)"
    mod["applicability"] = (
        "Alcance 1:1: un tech_check por cada subcategoría del NIST CSF 2.0 Core "
        f"({len(checks)} subcategorías). Algunas (políticas/awareness) son mayormente documentales; "
        "si no hay señal técnica → not_evaluated/gap según evidencia. No es certificación NIST ni Profile formal."
    )
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a certification. "
        "Point-by-point 1:1 against NIST CSF 2.0 Core subcategories. "
        "This engine does not issue NIST certificates, Profiles, or Implementation Tiers."
    )
    return mod


def expand_nist_pf(mod: dict) -> dict:
    subcats = json.loads((SOURCES / "nist-pf-1.0-subcategories.json").read_text(encoding="utf-8"))
    fn_meta = {
        "ID": ("nist-pf:identify", "Identify-P", "Identify-P subcategories (legacy id)."),
        "GV": ("nist-pf:govern", "Govern-P", "Govern-P subcategories."),
        "CT": ("nist-pf:control", "Control-P", "Control-P subcategories."),
        "CM": ("nist-pf:communicate", "Communicate-P", "Communicate-P subcategories."),
        "PR": ("nist-pf:protect", "Protect-P", "Protect-P subcategories (legacy id)."),
    }
    controls = [{"id": cid, "title": title, "summary": summary} for cid, title, summary in fn_meta.values()]
    checks = []
    for sid, stmt in sorted(subcats.items()):
        fn = sid.split(".")[0]
        control_id = fn_meta[fn][0]
        cat = sid.rsplit("-", 1)[0]  # e.g. ID.IM-P
        documentary = any(
            x in sid
            for x in (
                "GV.PO-P",
                "GV.AT-P",
                "GV.RM-P",
                "CM.PO-P",
                "CT.PO-P",
                "PR.PO-P",
                "ID.BE-P",
                "ID.DE-P",
            )
        )
        title = f"{sid}: {stmt}"
        if len(title) > 180:
            title = title[:177] + "..."
        checks.append(
            {
                "id": f"nist-pf-tc-{sid.lower().replace('.', '-')}",
                "control_id": control_id,
                "domain": cat,
                "title_es": title,
                "title_en": title,
                "summary_es": f"NIST Privacy Framework 1.0 {sid} — {stmt}"
                + (" (puede ser mayormente documental; buscar señal técnica)." if documentary else ""),
                "summary_en": f"NIST Privacy Framework 1.0 {sid} — {stmt}"
                + (" (may be mostly documentary; look for technical signals)." if documentary else ""),
                "citation": f"NIST Privacy Framework 1.0 Core subcategory {sid}",
                "evidence_kinds": ["code", "infrastructure", "application"]
                if not documentary
                else ["infrastructure", "code"],
                "verify_hints": [
                    f"Subcategory {sid}",
                    "Documentary evidence acceptable if no code/infra signal"
                    if documentary
                    else "Code/infra/app evidence preferred",
                ],
            }
        )
    mod["controls"] = controls
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-nist-pf10"
    mod["citation"] = "NIST Privacy Framework 1.0 Core — 1:1 subcategories from official Core PDF"
    mod["user_label_es"] = "NIST Privacy Framework 1.0 — Core 1:1 (subcategorías)"
    mod["user_label_en"] = "NIST Privacy Framework 1.0 — Core 1:1 (subcategories)"
    mod["applicability"] = (
        "Alcance 1:1: un tech_check por cada subcategoría del NIST Privacy Framework 1.0 Core "
        f"({len(checks)} subcategorías). Ítems de política/awareness pueden ser documentales. "
        "No es certificación NIST ni Profile Current/Target. Verificar Core 1.1 cuando se estabilice."
    )
    # Ensure "certific*" wording remains in reminders (asserted by package tests).
    rem = mod.get("out_of_scope_reminders") or []
    if not any("certific" in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower() for r in rem):
        rem.insert(
            0,
            {
                "id": "remind_pf_not_cert",
                "title_es": "NIST PF no es un esquema de certificación",
                "title_en": "NIST PF is not a certification scheme",
                "summary_es": "Este informe 1:1 es readiness técnica — NIST no certifica cumplimiento del Privacy Framework.",
                "summary_en": "This 1:1 report is technical readiness — NIST does not certify Privacy Framework compliance.",
                "citation": "NIST Privacy Framework — voluntary tool",
            },
        )
    mod["out_of_scope_reminders"] = rem
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a certification. "
        "Point-by-point 1:1 against NIST Privacy Framework 1.0 Core subcategories. "
        "This engine does not issue NIST certificates or formal PF Profiles."
    )
    return mod


def expand_cis(mod: dict) -> dict:
    safeguards = json.loads((SOURCES / "cis-safeguards.json").read_text(encoding="utf-8"))
    control_titles = {
        1: "Inventory and Control of Enterprise Assets",
        2: "Inventory and Control of Software Assets",
        3: "Data Protection",
        4: "Secure Configuration of Enterprise Assets and Software",
        5: "Account Management",
        6: "Access Control Management",
        7: "Continuous Vulnerability Management",
        8: "Audit Log Management",
        9: "Email and Web Browser Protections",
        10: "Malware Defenses",
        11: "Data Recovery",
        12: "Network Infrastructure Management",
        13: "Network Monitoring and Defense",
        14: "Security Awareness and Skills Training",
        15: "Service Provider Management",
        16: "Application Software Security",
        17: "Incident Response Management",
        18: "Penetration Testing",
    }
    controls = []
    for n, title in control_titles.items():
        cid = "cis:inventory" if n == 1 else f"cis:c{n:02d}"
        controls.append(
            {
                "id": cid,
                "title": f"CIS {n} {title}",
                "summary": f"CIS Controls v8.1 Control {n} safeguards.",
            }
        )
    n_to_cid = {1: "cis:inventory", **{n: f"cis:c{n:02d}" for n in range(2, 19)}}
    checks = []
    for sid, title in sorted(safeguards.items(), key=lambda x: [int(p) for p in x[0].split(".")]):
        n = int(sid.split(".")[0])
        documentary = n == 14
        full = f"CIS {sid}: {title}"
        checks.append(
            {
                "id": f"cis-tc-{sid.replace('.', '-')}",
                "control_id": n_to_cid[n],
                "domain": f"cis-{n:02d}",
                "title_es": full,
                "title_en": full,
                "summary_es": f"CIS Controls v8.1 Safeguard {sid} — {title}"
                + (" (awareness/training; señal técnica limitada)." if documentary else ""),
                "summary_en": f"CIS Controls v8.1 Safeguard {sid} — {title}"
                + (" (awareness/training; limited technical signal)." if documentary else ""),
                "citation": f"CIS Controls v8.1 Safeguard {sid} — verify official CIS text (link_only)",
                "evidence_kinds": ["infrastructure", "code"] if not documentary else ["infrastructure"],
                "verify_hints": [
                    f"Safeguard {sid}",
                    f"Control {n}: {control_titles[n]}",
                    "Verify against official CIS Safeguard text",
                ],
            }
        )
    mod["controls"] = controls
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-cis81"
    mod["citation"] = "CIS Controls v8.1 — 1:1 safeguards (titles from public listings; verify official CIS text, link_only)"
    mod["user_label_es"] = "CIS Controls v8.1 — Safeguards 1:1"
    mod["user_label_en"] = "CIS Controls v8.1 — Safeguards 1:1"
    mod["applicability"] = (
        "Alcance 1:1: un tech_check por cada Safeguard CIS Controls v8.1 "
        f"({len(checks)} safeguards). Control 14 (awareness) es mayormente documental. "
        "Texto CIS es link_only — verificar Safeguards oficiales. No asigna IG ni certifica."
    )
    rem = mod.get("out_of_scope_reminders") or []
    if not any("certific" in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower() for r in rem):
        rem.insert(
            0,
            {
                "id": "remind_cis_not_cert",
                "title_es": "CIS Controls no es certificación emitida por este motor",
                "title_en": "CIS Controls is not a certification issued by this engine",
                "summary_es": "Este informe 1:1 es readiness técnica — no sustituye evaluación CIS formal ni certificación.",
                "summary_en": "This 1:1 report is technical readiness — it does not replace a formal CIS assessment or certification.",
                "citation": "CIS Controls — voluntary prioritized safeguards",
            },
        )
    mod["out_of_scope_reminders"] = rem
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a certification. "
        "Point-by-point 1:1 against CIS Controls v8.1 safeguards (titles). "
        "Official CIS text is link_only. This engine does not issue CIS certifications."
    )
    return mod


def _ccm_domain_slug(dom: str) -> str:
    if dom in {"A&A", "AA"}:
        return "aa"
    if dom in {"I&S", "IVS"}:
        return "ins"  # Infrastructure & Virtualization Security (IVS renamed I&S in CCM 4.1.1)
    return re.sub(r"[^a-z0-9]+", "", dom.lower()) or "ccm"


def expand_csa_ccm(mod: dict) -> dict:
    items = json.loads((SOURCES / "ccm-controls.json").read_text(encoding="utf-8"))
    domains = sorted({cid.split("-")[0] for cid in items})
    domain_ids: dict[str, str] = {}
    uniq: dict[str, dict] = {}
    for d in domains:
        slug = _ccm_domain_slug(d)
        cid = f"csa-ccm:{slug}"
        domain_ids[d] = cid
        uniq[cid] = {
            "id": cid,
            "title": f"CCM {d}",
            "summary": f"CSA CCM v4.1.1 domain {d} controls.",
        }
    # Legacy aliases retained for existing platform mappings.
    uniq.setdefault("csa-ccm:iam", {"id": "csa-ccm:iam", "title": "IAM", "summary": "CCM IAM domain."})
    uniq.setdefault("csa-ccm:cek", {"id": "csa-ccm:cek", "title": "CEK", "summary": "CCM CEK domain."})
    uniq.setdefault(
        "csa-ccm:ivs",
        {"id": "csa-ccm:ivs", "title": "IVS (legacy)", "summary": "Legacy IVS id; CCM 4.1.1 uses I&S → csa-ccm:ins."},
    )
    controls = list(uniq.values())

    documentary_domains = {"A&A", "AA", "GRC", "HRS", "DCS"}
    checks = []
    for cid, title in sorted(items.items()):
        dom = cid.split("-")[0]
        slug = _ccm_domain_slug(dom)
        control_id = domain_ids.get(dom, f"csa-ccm:{slug}")
        documentary = dom in documentary_domains
        t = re.sub(r"\s+", " ", title).strip()
        t = re.split(r"\s+☐|\s+Yes\b|\s+No\b|\s+NA\b", t)[0].strip()
        if len(t) < 3:
            t = cid
        full = f"{cid}: {t}"
        if len(full) > 180:
            full = full[:177] + "..."
        checks.append(
            {
                "id": f"csa-ccm-tc-{cid.lower().replace('&', 'n').replace('.', '-')}",
                "control_id": control_id,
                "domain": slug,
                "title_es": full,
                "title_en": full,
                "summary_es": f"CSA CCM v4.1.1 {cid} — {t}"
                + (" (dominio mayormente documental/físico)." if documentary else ""),
                "summary_en": f"CSA CCM v4.1.1 {cid} — {t}"
                + (" (mostly documentary/physical domain)." if documentary else ""),
                "citation": f"CSA CCM v4.1.1 control {cid} — verify official CSA text (link_only)",
                "evidence_kinds": ["infrastructure", "code"] if not documentary else ["infrastructure"],
                "verify_hints": [
                    f"Control {cid}",
                    f"Domain {dom}",
                    "Verify against official CCM control specification",
                ],
            }
        )
    mod["controls"] = controls
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-ccm4.1.1"
    mod["citation"] = (
        "CSA CCM v4.1.1 — 1:1 controls from CSA DataSets (titles; link_only); not STAR"
    )
    mod["canonical_url"] = "https://cloudsecurityalliance.org/artifacts/cloud-controls-matrix-v4-1"
    mod["version_check_url"] = "https://cloudsecurityalliance.org/artifacts/cloud-controls-matrix-v4-1"
    mod["user_label_es"] = "CSA CCM v4.1.1 — 207 controles 1:1"
    mod["user_label_en"] = "CSA CCM v4.1.1 — 207 controls 1:1"
    mod["display_name"] = "CSA CCM v4.1.1"
    mod["applicability"] = (
        "Alcance 1:1: un tech_check por cada control CCM v4.1.1 "
        f"({len(checks)} controles; CSA DataSets). Dominios A&A/GRC/HRS/DCS son mayormente "
        "documentales/físicos. IVS se llama I&S en v4.1.1. No emite STAR. Texto CSA link_only."
    )
    rem = mod.get("out_of_scope_reminders") or []
    if not any("certific" in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower() for r in rem):
        rem.insert(
            0,
            {
                "id": "remind_ccm_star_cert",
                "title_es": "Certificación CSA STAR (Level 1/2)",
                "title_en": "CSA STAR certification (Level 1/2)",
                "summary_es": "Este informe 1:1 es readiness CCM — no emite ni sustituye certificación STAR.",
                "summary_en": "This 1:1 report is CCM readiness — it does not issue or replace STAR certification.",
                "citation": "CSA STAR program",
            },
        )
    mod["out_of_scope_reminders"] = rem
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a certification. "
        "Point-by-point 1:1 against CSA CCM v4.1.1 control titles. Does not issue CSA STAR. "
        "Official CCM text is link_only."
    )
    return mod


def expand_csa_caiq(mod: dict) -> dict:
    """1:1 CAIQ v4.1.0 question IDs from CSA DataSets (bodies omitted — link_only)."""
    src = json.loads((SOURCES / "caiq-4.1.0-questions.json").read_text(encoding="utf-8"))
    questions = src["questions"]

    domain_slug = {
        "A&A": "aa",
        "AIS": "ais",
        "BCR": "bcr",
        "CCC": "ccc",
        "CEK": "cek",
        "DCS": "dcs",
        "DSP": "dsp",
        "GRC": "grc",
        "HRS": "hrs",
        "IAM": "iam",
        "IPY": "ipy",
        "IVS": "ivs",
        "LOG": "log",
        "SEF": "sef",
        "STA": "sta",
        "TVM": "tvm",
        "UEM": "uem",
    }
    documentary_domains = {"A&A", "GRC", "HRS", "DCS"}

    domain_titles: dict[str, str] = {}
    for q in questions:
        pref = q["ccm_control_id"].split("-")[0]
        domain_titles.setdefault(pref, q.get("ccm_domain_title") or pref)

    controls = []
    for pref, title in sorted(domain_titles.items(), key=lambda x: domain_slug.get(x[0], x[0].lower())):
        slug = domain_slug.get(pref, pref.lower().replace("&", "n"))
        controls.append(
            {
                "id": f"csa-caiq:{slug}",
                "title": f"CAIQ / CCM {pref}",
                "summary": f"CAIQ questions for CCM domain {pref} — {title}.",
            }
        )
    # Legacy process controls kept for mappings / intake continuity.
    for legacy in (
        ("csa-caiq:self-assessment", "Self-assessment process", "Legacy id: CAIQ process/scope."),
        ("csa-caiq:ssrm", "SSRM", "Legacy id: shared responsibility."),
        ("csa-caiq:transparency", "Transparency", "Legacy id: public transparency artifacts."),
        ("csa-caiq:registry-prep", "STAR Registry prep", "Legacy id: Level 1 package structure."),
    ):
        controls.append({"id": legacy[0], "title": legacy[1], "summary": legacy[2]})

    checks = []
    for q in questions:
        qid = q["question_id"]
        ccm = q["ccm_control_id"]
        pref = ccm.split("-")[0]
        slug = domain_slug.get(pref, pref.lower().replace("&", "n"))
        control_id = f"csa-caiq:{slug}"
        documentary = pref in documentary_domains
        ctl_title = (q.get("ccm_control_title") or ccm).strip()
        full = f"{qid}: {ctl_title} — CAIQ question (verify official CSA text)"
        if len(full) > 180:
            full = full[:177] + "..."
        check_slug = qid.lower().replace("&", "n").replace(".", "-")
        checks.append(
            {
                "id": f"csa-caiq-tc-{check_slug}",
                "control_id": control_id,
                "domain": slug,
                "title_es": full,
                "title_en": full,
                "summary_es": (
                    f"CAIQ v4.1.0 {qid} (CCM {ccm}) — evidencia de readiness para responder Sí/No/NA; "
                    "texto oficial link_only."
                    + (" Dominio mayormente documental/físico." if documentary else "")
                ),
                "summary_en": (
                    f"CAIQ v4.1.0 {qid} (CCM {ccm}) — readiness evidence to answer Yes/No/NA; "
                    "official wording link_only."
                    + (" Mostly documentary/physical domain." if documentary else "")
                ),
                "citation": (
                    f"CSA CAIQ v4.1.0 question {qid} / CCM {ccm} — verify official CSA Security "
                    "Questionnaire (link_only; no redistribution)"
                ),
                "evidence_kinds": ["infrastructure", "code"] if not documentary else ["infrastructure"],
                "verify_hints": [
                    f"Question {qid}",
                    f"CCM control {ccm}",
                    f"Domain {pref}",
                    "Open official CAIQ workbook; do not treat this stub as the questionnaire text",
                ],
            }
        )

    mod["controls"] = controls
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-caiq4.1.0"
    mod["citation"] = (
        "CSA CAIQ v4.1.0 — 1:1 question IDs from CloudSecurityAlliance-DataSets "
        "(bodies omitted, link_only); not STAR"
    )
    mod["canonical_url"] = "https://cloudsecurityalliance.org/artifacts/cloud-controls-matrix-v4-1"
    mod["version_check_url"] = "https://cloudsecurityalliance.org/artifacts/cloud-controls-matrix-v4-1"
    mod["user_label_es"] = "CSA CAIQ v4.1.0 — 283 preguntas STAR Level 1 (IDs 1:1; no emite STAR)"
    mod["user_label_en"] = "CSA CAIQ v4.1.0 — 283 STAR Level 1 questions (1:1 IDs; does not issue STAR)"
    mod["display_name"] = "CSA CAIQ v4.1.0 / STAR Level 1 (reference)"
    mod["applicability"] = (
        "Alcance técnico 1:1: un tech_check por cada pregunta oficial CAIQ v4.1.0 "
        f"({len(checks)} IDs; workbook generated_at={src.get('generated_at')}, CCM {src.get('ccm_version')}). "
        "Los cuerpos de pregunta no se redistribuyen (copyright CSA); verificar redacción en el "
        "Security Questionnaire oficial. Complementa csa-ccm; no sustituye controles CCM ni emite "
        "STAR Level 1/2 ni publica en el Registry. Fuera de alcance: A&A/HRS/DCS documentales "
        "completos, due diligence contractual y envío al STAR Registry."
    )
    rem = mod.get("out_of_scope_reminders") or []
    # Keep the official-form reminder in sync with the 283 1:1 IDs.
    rem = [r for r in rem if r.get("id") != "remind_caiq_official_form"]
    rem.insert(
        0 if not rem else (1 if rem[0].get("id") == "remind_caiq_star_cert" else 0),
        {
            "id": "remind_caiq_official_form",
            "title_es": "Texto oficial CAIQ (link_only)",
            "title_en": "Official CAIQ wording (link_only)",
            "summary_es": (
                "Este módulo cubre los 283 IDs CAIQ v4.1.0 sin reproducir el texto del cuestionario; "
                "usar el Security Questionnaire oficial CSA para responder/enviar."
            ),
            "summary_en": (
                "This module covers all 283 CAIQ v4.1.0 IDs without reproducing questionnaire text; "
                "use the official CSA Security Questionnaire to answer/submit."
            ),
            "citation": "https://cloudsecurityalliance.org/artifacts/cloud-controls-matrix-v4-1",
        },
    )
    if not any("certific" in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower() for r in rem):
        rem.insert(
            0,
            {
                "id": "remind_caiq_star_cert",
                "title_es": "Certificación / listing STAR (Level 1/2)",
                "title_en": "STAR certification / listing (Level 1/2)",
                "summary_es": "Este informe es readiness de evidencia CAIQ — no emite certificación STAR ni publica en el Registry.",
                "summary_en": "This report is CAIQ evidence readiness — it does not issue STAR certification or publish to the Registry.",
                "citation": "CSA STAR program",
            },
        )
    mod["out_of_scope_reminders"] = rem
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a certification. "
        "Point-by-point 1:1 against CSA CAIQ v4.1.0 question IDs (wording link_only). "
        "Does not issue CSA STAR or submit to the STAR Registry."
    )
    return mod


def expand_iso27001(mod: dict) -> dict:
    annex = json.loads((SOURCES / "iso27001-annex-a.json").read_text(encoding="utf-8"))
    themes = {
        "A.5": ("iso27001:organizational", "Annex A.5 Organizational controls"),
        "A.6": ("iso27001:people", "Annex A.6 People controls"),
        "A.7": ("iso27001:physical", "Annex A.7 Physical controls"),
        "A.8": ("iso27001:technological", "Annex A.8 Technological controls"),
    }
    # Keep legacy ids used in platform mappings.
    controls = [
        {"id": "iso27001:access-control", "title": "Access control (legacy)", "summary": "Legacy mapping id — prefer Annex A.5/A.8 access themes."},
        {"id": "iso27001:cryptography", "title": "Cryptography (legacy)", "summary": "Legacy mapping id — prefer A.8.24."},
        {"id": "iso27001:operations", "title": "Operations (legacy)", "summary": "Legacy mapping id."},
        {"id": "iso27001:network", "title": "Network (legacy)", "summary": "Legacy mapping id."},
        {"id": "iso27001:logging", "title": "Logging (legacy)", "summary": "Legacy mapping id."},
        {"id": "iso27001:development", "title": "Development (legacy)", "summary": "Legacy mapping id."},
        {"id": "iso27001:continuity", "title": "Continuity (legacy)", "summary": "Legacy mapping id."},
        {"id": "iso27001:supplier", "title": "Supplier (legacy)", "summary": "Legacy mapping id."},
    ]
    for prefix, (cid, title) in themes.items():
        controls.append({"id": cid, "title": title, "summary": f"ISO/IEC 27001:2022 {title}."})

    physical = {f"A.7.{i}" for i in range(1, 15)}
    people_doc = {"A.6.1", "A.6.2", "A.6.3", "A.6.4", "A.6.5", "A.6.6"}
    checks = []
    for aid, title in sorted(annex.items(), key=lambda x: [int(p) if p.isdigit() else p for p in x[0].split(".")]):
        prefix = ".".join(aid.split(".")[:2])  # A.5
        control_id = themes[prefix][0]
        documentary = aid in physical or aid in people_doc or aid.startswith("A.5.1") and aid in {
            "A.5.1",
            "A.5.2",
            "A.5.4",
            "A.5.5",
            "A.5.6",
            "A.5.31",
            "A.5.32",
            "A.5.35",
            "A.5.36",
            "A.5.37",
        }
        # A.8 controls are technological; most A.5 items stay mixed/documentary.
        if prefix == "A.8":
            documentary = False
        if aid in physical or aid in people_doc:
            documentary = True
        full = f"{aid}: {title}"
        checks.append(
            {
                "id": f"iso27001-tc-{aid.lower().replace('.', '-')}",
                "control_id": control_id,
                "domain": prefix.lower().replace(".", ""),
                "title_es": full,
                "title_en": full,
                "summary_es": f"ISO/IEC 27001:2022 Annex {aid} — {title}"
                + (" (personas/físico/documental; señal técnica limitada)." if documentary else " (tema tecnológico/organizativo verificable)."),
                "summary_en": f"ISO/IEC 27001:2022 Annex {aid} — {title}"
                + (" (people/physical/documentary; limited technical signal)." if documentary else " (technological/organizational verifiable theme)."),
                "citation": f"ISO/IEC 27001:2022 Annex {aid} — verify official ISO text (link_only)",
                "evidence_kinds": ["infrastructure", "code"] if not documentary else ["infrastructure"],
                "verify_hints": [
                    f"Annex {aid}",
                    "Verify against official ISO/IEC 27001 text",
                    "SoA applicability may exclude this control",
                ],
            }
        )
    mod["controls"] = controls
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-27001-2022"
    mod["citation"] = "ISO/IEC 27001:2022 Annex A — 1:1 control titles (link_only; verify official text)"
    mod["user_label_es"] = "ISO/IEC 27001:2022 — Annex A 1:1"
    mod["user_label_en"] = "ISO/IEC 27001:2022 — Annex A 1:1"
    mod["applicability"] = (
        "Alcance 1:1 Annex A: un tech_check por cada control Annex A de ISO/IEC 27001:2022 "
        f"({len(checks)} controles). Controles de personas/físicos son señal limitada. "
        "Cláusulas 4–10 del SGSI quedan en out_of_scope_reminders. No es certificado ISO. Texto pagado link_only."
    )
    rem = mod.get("out_of_scope_reminders") or []
    if not any("certific" in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower() for r in rem):
        rem.insert(
            0,
            {
                "id": "remind_cert_body_27001",
                "title_es": "Auditoría de certificación ante organismo acreditado",
                "title_en": "Certification audit by an accredited body",
                "summary_es": "Este informe 1:1 es readiness técnica — no sustituye auditoría ni certificado ISO/IEC 27001.",
                "summary_en": "This 1:1 report is technical readiness — it does not replace an ISO/IEC 27001 audit or certificate.",
                "citation": "ISO/IEC 27001 certification process — external CB",
            },
        )
    mod["out_of_scope_reminders"] = rem
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a certification. "
        "Point-by-point 1:1 against ISO/IEC 27001:2022 Annex A control titles only. "
        "Paid ISO text is link_only. This engine does not issue ISO certificates."
    )
    return mod


def expand_soc2(mod: dict) -> dict:
    criteria = json.loads((SOURCES / "soc2-tsc-criteria.json").read_text(encoding="utf-8"))
    series = {
        "CC6": ("soc2:cc6", "CC6 Logical access"),
        "CC7": ("soc2:cc7", "CC7 System operations"),
        "CC8": ("soc2:cc8", "CC8 Change management"),
        "CC9": ("soc2:cc9", "CC9 Risk mitigation"),
        "CC1": ("soc2:cc1", "CC1 Control environment"),
        "CC2": ("soc2:cc2", "CC2 Communication and information"),
        "CC3": ("soc2:cc3", "CC3 Risk assessment"),
        "CC4": ("soc2:cc4", "CC4 Monitoring activities"),
        "CC5": ("soc2:cc5", "CC5 Control activities"),
        "A1": ("soc2:a1", "A1 Availability"),
        "C1": ("soc2:c1", "C1 Confidentiality"),
        "PI1": ("soc2:pi1", "PI1 Processing integrity"),
        "P": ("soc2:privacy", "Privacy (P) criteria"),
    }
    controls = [{"id": cid, "title": title, "summary": f"AICPA TSC {title}."} for cid, title in series.values()]
    uniq = {c["id"]: c for c in controls}
    controls = list(uniq.values())

    def series_key(cid: str) -> str:
        if cid.startswith("CC"):
            return cid.split(".")[0]  # CC6
        if cid.startswith("A1"):
            return "A1"
        if cid.startswith("C1"):
            return "C1"
        if cid.startswith("PI1"):
            return "PI1"
        if cid.startswith("P"):
            return "P"
        return cid

    documentary_prefixes = ("CC1", "CC2", "CC3", "CC4", "CC5")
    checks = []
    for cid, title in sorted(criteria.items(), key=lambda x: x[0]):
        sk = series_key(cid)
        control_id = series[sk][0]
        documentary = sk in documentary_prefixes
        full = f"{cid}: {title}"
        if len(full) > 180:
            full = full[:177] + "..."
        checks.append(
            {
                "id": f"soc2-tc-{cid.lower().replace('.', '-')}",
                "control_id": control_id,
                "domain": sk.lower(),
                "title_es": full,
                "title_en": full,
                "summary_es": f"AICPA TSC {cid} — {title}"
                + (" (COSO/documental; señal técnica limitada)." if documentary else ""),
                "summary_en": f"AICPA TSC {cid} — {title}"
                + (" (COSO/documentary; limited technical signal)." if documentary else ""),
                "citation": f"AICPA Trust Services Criteria {cid} — verify official AICPA text (link_only)",
                "evidence_kinds": ["infrastructure", "code"] if not documentary else ["infrastructure"],
                "verify_hints": [
                    f"Criterion {cid}",
                    "Verify against official TSC / Points of Focus",
                    "Not a SOC 2 Type I/II report",
                ],
            }
        )
    mod["controls"] = controls
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-tsc2017"
    mod["citation"] = "AICPA TSC — 1:1 criteria IDs/titles (link_only); not a SOC 2 report"
    mod["user_label_es"] = "SOC 2 TSC — criterios 1:1 (no es informe SOC)"
    mod["user_label_en"] = "SOC 2 TSC — criteria 1:1 (not a SOC report)"
    mod["applicability"] = (
        "Alcance 1:1: un tech_check por criterio TSC publicado en el catálogo del módulo "
        f"({len(checks)} criterios: CC1–CC9, A1, C1, PI1, P). CC1–CC5 son mayormente COSO/documentales. "
        "No produce Type I/II. Texto AICPA link_only. Verificar Points of Focus oficiales."
    )
    rem = mod.get("out_of_scope_reminders") or []
    if not any("certific" in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower() for r in rem):
        rem.insert(
            0,
            {
                "id": "remind_soc2_attestation",
                "title_es": "Informe SOC 2 Type I/II (no es certificación de este motor)",
                "title_en": "SOC 2 Type I/II report (not a certification from this engine)",
                "summary_es": "Este informe 1:1 es readiness técnica — no es certificación ni attestation de CPA.",
                "summary_en": "This 1:1 report is technical readiness — not a certification or CPA attestation.",
                "citation": "AICPA SOC 2 examination process",
            },
        )
    mod["out_of_scope_reminders"] = rem
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a certification. "
        "Point-by-point 1:1 against TSC criterion titles. Does not produce SOC 2 Type I/II. "
        "Official AICPA text is link_only."
    )
    return mod


def expand_iso27701(mod: dict) -> dict:
    annex = json.loads((SOURCES / "iso27701-annex.json").read_text(encoding="utf-8"))
    controls = [
        {"id": "iso27701:controller", "title": "Annex A PII controller", "summary": "ISO/IEC 27701 Annex A controls for PII controllers."},
        {"id": "iso27701:processor", "title": "Annex B PII processor", "summary": "ISO/IEC 27701 Annex B controls for PII processors."},
        {
            "id": "iso27701:pii-inventory",
            "title": "PII inventory (legacy)",
            "summary": "Legacy mapping id retained for compatibility.",
        },
    ]
    checks = []
    for aid, title in sorted(annex.items()):
        control_id = "iso27701:controller" if aid.startswith("A.") else "iso27701:processor"
        full = f"{aid}: {title}"
        checks.append(
            {
                "id": f"iso27701-tc-{aid.lower().replace('.', '-')}",
                "control_id": control_id,
                "domain": "controller" if aid.startswith("A.") else "processor",
                "title_es": full,
                "title_en": full,
                "summary_es": f"ISO/IEC 27701 {aid} — {title}",
                "summary_en": f"ISO/IEC 27701 {aid} — {title}",
                "citation": f"ISO/IEC 27701 {aid} — verify official ISO text (link_only)",
                "evidence_kinds": ["code", "application", "infrastructure"],
                "verify_hints": [
                    f"Control {aid}",
                    "Verify against official ISO/IEC 27701",
                    "PIMS extends ISO/IEC 27001 — also run iso27001 module",
                ],
            }
        )
    mod["controls"] = controls
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-27701-annex"
    mod["citation"] = "ISO/IEC 27701 Annex A/B — 1:1 PIMS privacy control titles (link_only)"
    mod["user_label_es"] = "ISO/IEC 27701 — Annex A/B 1:1 (PIMS)"
    mod["user_label_en"] = "ISO/IEC 27701 — Annex A/B 1:1 (PIMS)"
    mod["applicability"] = (
        "Alcance 1:1 Annex A/B privacy-specific: un tech_check por control de controlador/procesador "
        f"({len(checks)} controles). Los controles base de ISO/IEC 27001 se cubren en el módulo iso27001. "
        "No es certificado. Texto ISO link_only."
    )
    rem = mod.get("out_of_scope_reminders") or []
    if not any("certific" in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower() for r in rem):
        rem.insert(
            0,
            {
                "id": "remind_27701_cert",
                "title_es": "Certificación ISO/IEC 27701 / PIMS",
                "title_en": "ISO/IEC 27701 / PIMS certification",
                "summary_es": "Este informe 1:1 es readiness técnica — no sustituye auditoría ni certificado PIMS.",
                "summary_en": "This 1:1 report is technical readiness — it does not replace a PIMS audit or certificate.",
                "citation": "ISO/IEC 27701 certification — external CB",
            },
        )
    mod["out_of_scope_reminders"] = rem
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a certification. "
        "Point-by-point 1:1 against ISO/IEC 27701 Annex A/B control titles. "
        "Paid ISO text is link_only. This engine does not issue ISO certificates."
    )
    return mod


def expand_oecd(mod: dict) -> dict:
    """1:1 against the eight OECD basic principles + key Part Three tech-relevant items."""
    src = json.loads((SOURCES / "oecd-principles.json").read_text(encoding="utf-8"))
    principles = [
        (it["control_id"], it["title"], it["summary"]) for it in src["items"]
    ]
    # Dedupe controls: accountability appears twice for a programme sub-item.
    seen_c = {}
    for i, t, s in principles:
        seen_c.setdefault(i, {"id": i, "title": t if i != "oecd:accountability" else "Accountability", "summary": s})
    controls = list(seen_c.values())
    checks = []
    for i, (cid, title, summary) in enumerate(principles, 1):
        slug = title.lower().replace(" ", "-")[:40]
        checks.append(
            {
                "id": f"oecd-tc-{i:02d}-{slug}",
                "control_id": cid,
                "domain": cid.split(":")[1],
                "title_es": f"{title}: {summary}",
                "title_en": f"{title}: {summary}",
                "summary_es": f"OECD Privacy Guidelines — {title}. {summary}",
                "summary_en": f"OECD Privacy Guidelines — {title}. {summary}",
                "citation": "OECD Privacy Guidelines (2013) — verify official OECD text",
                "evidence_kinds": ["code", "application", "infrastructure"],
                "verify_hints": [
                    title,
                    "Soft law — not binding jurisdiction law",
                    "Map to technical evidence for the principle",
                ],
            }
        )
    mod["controls"] = controls
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-oecd2013"
    mod["citation"] = "OECD Privacy Guidelines 2013 — 1:1 basic principles (+ transborder tech signals)"
    mod["user_label_es"] = "OECD Privacy Guidelines — principios 1:1"
    mod["user_label_en"] = "OECD Privacy Guidelines — principles 1:1"
    mod["applicability"] = (
        "Alcance 1:1 de los ocho principios básicos OECD (+ señales transfronterizas). "
        f"{len(checks)} checks. Soft law — no sustituye módulos de jurisdicción vinculante. No es certificación."
    )
    rem = mod.get("out_of_scope_reminders") or []
    if not any("certific" in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower() for r in rem):
        rem.insert(
            0,
            {
                "id": "remind_oecd_not_cert",
                "title_es": "OECD Privacy Guidelines no son un esquema de certificación",
                "title_en": "OECD Privacy Guidelines are not a certification scheme",
                "summary_es": "Este informe 1:1 es readiness de principios — no certificación OECD.",
                "summary_en": "This 1:1 report is principles readiness — not an OECD certification.",
                "citation": "OECD Privacy Guidelines — soft law",
            },
        )
    mod["out_of_scope_reminders"] = rem
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a certification. "
        "Point-by-point 1:1 against OECD Privacy Guidelines principles. Not binding law."
    )
    return mod


def expand_iso42001(mod: dict) -> dict:
    annex = json.loads((SOURCES / "iso42001-annex-a.json").read_text(encoding="utf-8"))
    controls = [
        {"id": "iso42001:ai-governance", "title": "AI governance (legacy)", "summary": "Legacy id — Annex A.2/A.3 themes."},
        {"id": "iso42001:annex-a", "title": "Annex A AI controls", "summary": "ISO/IEC 42001 Annex A reference controls."},
    ]
    checks = []
    for aid, title in sorted(annex.items(), key=lambda x: [int(p) if p.isdigit() else p for p in x[0].split(".")]):
        documentary = aid.startswith("A.2.") or aid.startswith("A.3.") or aid in {"A.4.6", "A.9.2"}
        full = f"{aid}: {title}"
        if len(full) > 180:
            full = full[:177] + "..."
        checks.append(
            {
                "id": f"iso42001-tc-{aid.lower().replace('.', '-')}",
                "control_id": "iso42001:annex-a",
                "domain": "annex-a",
                "title_es": full,
                "title_en": full,
                "summary_es": f"ISO/IEC 42001 {aid} — {title}"
                + (" (puede ser documental)." if documentary else ""),
                "summary_en": f"ISO/IEC 42001 {aid} — {title}"
                + (" (may be documentary)." if documentary else ""),
                "citation": f"ISO/IEC 42001 Annex {aid} — verify official ISO text (link_only)",
                "evidence_kinds": ["code", "infrastructure", "application"]
                if not documentary
                else ["infrastructure", "code"],
                "verify_hints": [
                    f"Annex {aid}",
                    "Verify against official ISO/IEC 42001",
                    "Not an AIMS certificate",
                ],
            }
        )
    mod["controls"] = controls
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-42001-annex"
    mod["citation"] = "ISO/IEC 42001 Annex A — 1:1 control titles (link_only)"
    mod["user_label_es"] = "ISO/IEC 42001 — Annex A 1:1 (AIMS)"
    mod["user_label_en"] = "ISO/IEC 42001 — Annex A 1:1 (AIMS)"
    mod["applicability"] = (
        f"Alcance 1:1 Annex A: un tech_check por control ({len(checks)}). "
        "Cláusulas documentales del AIMS (4–10) en out_of_scope. No es certificado. Texto ISO link_only."
    )
    rem = mod.get("out_of_scope_reminders") or []
    if not any("certific" in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower() for r in rem):
        rem.insert(
            0,
            {
                "id": "remind_42001_cert",
                "title_es": "Certificación ISO/IEC 42001 ante organismo acreditado",
                "title_en": "ISO/IEC 42001 certification by an accredited body",
                "summary_es": "Este informe 1:1 es readiness técnica — no sustituye auditoría ni certificado AIMS.",
                "summary_en": "This 1:1 report is technical readiness — it does not replace an AIMS audit or certificate.",
                "citation": "ISO/IEC 42001 certification process — external CB",
            },
        )
    mod["out_of_scope_reminders"] = rem
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a certification. "
        "Point-by-point 1:1 against ISO/IEC 42001 Annex A control titles. "
        "Paid ISO text is link_only. This engine does not issue ISO certificates."
    )
    return mod


def expand_iso29134(mod: dict) -> dict:
    src = json.loads((SOURCES / "iso29134-clauses.json").read_text(encoding="utf-8"))
    clauses = src["clauses"]
    group_controls = {
        "prepare": ("iso29134:prepare", "Preparing the grounds for PIA (cl. 5)"),
        "process": ("iso29134:process", "PIA process general (cl. 6.1)"),
        "threshold": ("iso29134:pia", "Threshold analysis (cl. 6.2)"),
        "preparation": ("iso29134:scope", "PIA preparation (cl. 6.3)"),
        "perform": ("iso29134:flows", "Perform the PIA (cl. 6.4)"),
        "follow-up": ("iso29134:review", "Follow up the PIA (cl. 6.5)"),
        "report": ("iso29134:report", "PIA report (cl. 7)"),
        "report-scope": ("iso29134:report", "PIA report scope (cl. 7.3)"),
        "report-risk": ("iso29134:risk", "PIA report risk assessment (cl. 7.5)"),
    }
    # Preserve useful legacy control ids.
    controls_map = {
        "iso29134:prepare": {"id": "iso29134:prepare", "title": "Preparing grounds for PIA", "summary": "ISO/IEC 29134:2023 clause 5."},
        "iso29134:process": {"id": "iso29134:process", "title": "PIA process general", "summary": "ISO/IEC 29134:2023 clause 6.1."},
        "iso29134:pia": {"id": "iso29134:pia", "title": "PIA threshold / initiation", "summary": "ISO/IEC 29134:2023 clause 6.2."},
        "iso29134:scope": {"id": "iso29134:scope", "title": "PIA scope & preparation", "summary": "ISO/IEC 29134:2023 clause 6.3."},
        "iso29134:stakeholders": {
            "id": "iso29134:stakeholders",
            "title": "Stakeholder engagement hooks",
            "summary": "Legacy id; see 6.3.4 / 7.3.4.",
        },
        "iso29134:flows": {"id": "iso29134:flows", "title": "Perform PIA / PII flows", "summary": "ISO/IEC 29134:2023 clause 6.4."},
        "iso29134:requirements": {
            "id": "iso29134:requirements",
            "title": "Privacy safeguarding requirements",
            "summary": "Legacy id; see 6.4.3 / 7.4.",
        },
        "iso29134:risk": {"id": "iso29134:risk", "title": "Privacy risk assessment", "summary": "ISO/IEC 29134:2023 clauses 6.4.4 / 7.5."},
        "iso29134:treatment": {
            "id": "iso29134:treatment",
            "title": "Technical risk treatment",
            "summary": "Legacy id; see 6.4.5 / 6.5.3 / 7.6.",
        },
        "iso29134:treatment-plan": {
            "id": "iso29134:treatment-plan",
            "title": "Treatment plan tracking",
            "summary": "Legacy id; see 7.6.",
        },
        "iso29134:report": {"id": "iso29134:report", "title": "PIA report artifacts", "summary": "ISO/IEC 29134:2023 clause 7."},
        "iso29134:review": {"id": "iso29134:review", "title": "Review & change reflection", "summary": "ISO/IEC 29134:2023 clause 6.5."},
    }
    checks = []
    for c in clauses:
        cid = c["id"]
        group = c.get("group") or "process"
        control_id = group_controls.get(group, ("iso29134:process", ""))[0]
        title = c["title"]
        full = f"{cid}: {title}"
        if len(full) > 180:
            full = full[:177] + "..."
        slug = cid.replace(".", "-")
        # Prefer engineering evidence on perform/flows/treatment; documentary elsewhere.
        eng = cid.startswith(("6.4", "6.5.3", "6.5.5", "7.5", "7.6"))
        checks.append(
            {
                "id": f"iso29134-tc-{slug}",
                "control_id": control_id,
                "domain": group,
                "title_es": full,
                "title_en": full,
                "summary_es": (
                    f"ISO/IEC 29134:2023 cl. {cid} — evidencia de readiness técnica/proceso PIA; "
                    "texto ISO link_only."
                ),
                "summary_en": (
                    f"ISO/IEC 29134:2023 cl. {cid} — technical/process PIA readiness evidence; "
                    "ISO text link_only."
                ),
                "citation": f"ISO/IEC 29134:2023 clause {cid} — verify official ISO text (link_only)",
                "evidence_kinds": ["code", "infrastructure"] if eng else ["infrastructure", "code"],
                "verify_hints": [
                    f"Clause {cid}",
                    title,
                    "Map engineering artifacts to PIA process; not a legal DPIA opinion",
                ],
            }
        )
    mod["controls"] = list(controls_map.values())
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-iso29134-2023"
    mod["citation"] = (
        "ISO/IEC 29134:2023 — 1:1 clause titles from official Contents (link_only); not a certification"
    )
    mod["canonical_url"] = "https://www.iso.org/standard/86012.html"
    mod["version_check_url"] = "https://www.iso.org/standard/86012.html"
    mod["user_label_es"] = "ISO/IEC 29134:2023 — proceso PIA 1:1 (cláusulas; no certifica)"
    mod["user_label_en"] = "ISO/IEC 29134:2023 — PIA process 1:1 (clauses; not a certification)"
    mod["applicability"] = (
        "Alcance técnico 1:1: un tech_check por cada cláusula de proceso/informe listada en el "
        f"Contents oficial de ISO/IEC 29134:2023 ({len(checks)} cláusulas 5.x–7.x). "
        "No redacta la PIA legal completa ni dictamina necesidad de DPIA. Texto ISO link_only. "
        "Fuera de alcance: consulta formal a autoridad, escalas normativas completas (Anexos A–D) "
        "y certificación."
    )
    rem = mod.get("out_of_scope_reminders") or []
    if not any("certific" in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower() for r in rem):
        rem.insert(
            0,
            {
                "id": "remind_iso29134_cert",
                "title_es": "Certificación / dictamen PIA-DPIA",
                "title_en": "PIA-DPIA certification / legal opinion",
                "summary_es": "Este informe 1:1 es readiness de proceso PIA — no es certificación ISO ni dictamen legal de DPIA.",
                "summary_en": "This 1:1 report is PIA process readiness — not an ISO certification or legal DPIA opinion.",
                "citation": "ISO/IEC 29134:2023",
            },
        )
    mod["out_of_scope_reminders"] = rem
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a certification. "
        "Point-by-point 1:1 against ISO/IEC 29134:2023 clause titles (link_only)."
    )
    return mod


def expand_iapp_info(mod: dict) -> dict:
    src = json.loads((SOURCES / "iapp-cipt-bok-4.0.json").read_text(encoding="utf-8"))
    pis = src["performance_indicators"]
    domain_titles = {
        "I": "CIPT Domain I — Privacy technologist role",
        "II": "CIPT Domain II — Collection, use, dissemination, destruction",
        "III": "CIPT Domain III — Privacy risk management",
        "IV": "CIPT Domain IV — Privacy by design",
        "V": "CIPT Domain V — Privacy engineering and governance",
    }
    controls = [
        {"id": f"iapp:cipt-d{d.lower()}", "title": domain_titles[d], "summary": f"IAPP CIPT BoK v4 Domain {d}."}
        for d in ("I", "II", "III", "IV", "V")
    ]
    # Legacy control ids retained for mappings.
    controls.extend(
        [
            {
                "id": "iapp:cipt-engineering",
                "title": "CIPT-aligned privacy engineering (legacy)",
                "summary": "Legacy control id; prefer iapp:cipt-d*.",
            },
            {
                "id": "iapp:cipm-operations",
                "title": "CIPM-aligned program operations (legacy)",
                "summary": "Legacy; CIPM not expanded 1:1 — out of tech catalog scope.",
            },
            {
                "id": "iapp:cipp-jurisdiction-bridge",
                "title": "CIPP-aligned jurisdiction bridge (legacy)",
                "summary": "Legacy; use registry/jurisdictions for binding law.",
            },
            {
                "id": "iapp:professional-practice",
                "title": "Professional practice guardrails (legacy)",
                "summary": "Legacy guardrail id.",
            },
        ]
    )
    checks = []
    for p in pis:
        pid = p["id"]  # e.g. I.A.1
        dom = p["domain"]
        control_id = f"iapp:cipt-d{dom.lower()}"
        full = f"CIPT {pid}: {p['title']}"
        if len(full) > 180:
            full = full[:177] + "..."
        slug = pid.lower().replace(".", "-")
        checks.append(
            {
                "id": f"iapp-tc-{slug}",
                "control_id": control_id,
                "domain": f"cipt-{dom.lower()}",
                "title_es": full,
                "title_en": full,
                "summary_es": (
                    f"IAPP CIPT BoK v{src.get('version')} {pid} ({p.get('competency')}) — "
                    "evidencia ingenieril; no certifica personas. BoK link_only."
                ),
                "summary_en": (
                    f"IAPP CIPT BoK v{src.get('version')} {pid} ({p.get('competency')}) — "
                    "engineering evidence; does not certify persons. BoK link_only."
                ),
                "citation": (
                    f"IAPP CIPT BoK v{src.get('version')} {pid} — verify official BoK "
                    f"({src.get('canonical_url')}; link_only)"
                ),
                "evidence_kinds": ["code", "infrastructure", "application"],
                "verify_hints": [
                    f"Performance indicator {pid}",
                    p.get("competency_title") or p.get("competency"),
                    "Not an IAPP exam or personnel certification",
                ],
            }
        )
    mod["controls"] = controls
    mod["tech_checks"] = checks
    mod["version"] = "research-v4-1to1-cipt-bok-4.0.0"
    mod["citation"] = (
        "IAPP CIPT BoK v4.0.0 — 1:1 performance indicators (engineering paraphrases; link_only); "
        "informational; does not certify persons"
    )
    mod["canonical_url"] = "https://iapp.org/certify/cipt/"
    mod["version_check_url"] = "https://iapp.org/certify/cipt/"
    mod["user_label_es"] = "IAPP CIPT BoK v4.0.0 — indicadores 1:1 (informacional; no certifica)"
    mod["user_label_en"] = "IAPP CIPT BoK v4.0.0 — 1:1 indicators (informational; does not certify)"
    mod["display_name"] = "IAPP CIPT BoK v4.0.0 (informational)"
    mod["applicability"] = (
        "Alcance técnico informacional 1:1: un tech_check por cada performance indicator del "
        f"CIPT Body of Knowledge v{src.get('version')} ({len(checks)} indicadores; effective "
        f"{src.get('effective_date')}). NO evalúa ni certifica personas (CIPP/CIPM/CIPT). "
        "CIPM/CIPP no se expanden aquí — la ley vinculante sigue en registry/jurisdictions/. "
        "BoK IAPP es link_only. Fuera de alcance: exámenes, CEUs, membresía y scoring de candidatos."
    )
    rem = mod.get("out_of_scope_reminders") or []
    if not any("certific" in ((r.get("summary_es") or "") + (r.get("title_es") or "")).lower() for r in rem):
        rem.insert(
            0,
            {
                "id": "remind_iapp_cert",
                "title_es": "Certificaciones IAPP (CIPP/CIPM/CIPT)",
                "title_en": "IAPP certifications (CIPP/CIPM/CIPT)",
                "summary_es": "Este informe es readiness técnica alineada al BoK CIPT — no certifica personas ni sustituye exámenes IAPP.",
                "summary_en": "This report is technical readiness aligned to the CIPT BoK — it does not certify persons or replace IAPP exams.",
                "citation": "IAPP certification programs",
            },
        )
    # Ensure CIPM/CIPP reminder text remains present.
    if not any(r.get("id") == "remind_iapp_cipm_cipp" for r in rem):
        rem.append(
            {
                "id": "remind_iapp_cipm_cipp",
                "title_es": "CIPM / CIPP fuera de este catálogo 1:1",
                "title_en": "CIPM / CIPP outside this 1:1 catalog",
                "summary_es": "Solo CIPT BoK v4 está expandido 1:1; CIPM/CIPP siguen como puente informacional — use módulos de jurisdicción para ley vinculante.",
                "summary_en": "Only CIPT BoK v4 is expanded 1:1; CIPM/CIPP remain informational bridges — use jurisdiction modules for binding law.",
                "citation": "IAPP CIPP/CIPM programs",
            }
        )
    mod["out_of_scope_reminders"] = rem
    mod["disclaimer"] = (
        "Research backlog entry. Unverified. Not legal advice. Not a personnel certification. "
        "Point-by-point 1:1 against IAPP CIPT BoK v4.0.0 performance indicators (link_only)."
    )
    return mod


EXPANDERS = {
    "asvs": expand_asvs,
    "nist-csf": expand_nist_csf,
    "nist-pf": expand_nist_pf,
    "cis-controls": expand_cis,
    "csa-ccm": expand_csa_ccm,
    "csa-caiq": expand_csa_caiq,
    "iso27001": expand_iso27001,
    "soc2-tsc": expand_soc2,
    "iso27701": expand_iso27701,
    "oecd-privacy": expand_oecd,
    "iso42001": expand_iso42001,
    "iso29134": expand_iso29134,
    "iapp-info": expand_iapp_info,
}


def main(argv: list[str]) -> int:
    targets = argv[1:] or list(EXPANDERS)
    for fid in targets:
        if fid not in EXPANDERS:
            print(f"unknown framework: {fid}", file=sys.stderr)
            return 1
        mod = load_module(fid)
        mod = EXPANDERS[fid](mod)
        write_module(fid, mod)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
