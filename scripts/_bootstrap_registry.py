#!/usr/bin/env python3
"""One-shot bootstrap for registry jurisdictions, frameworks, platforms, catalog.

Hand-authored tech-scope jurisdiction modules (see CURATED_TECH_SCOPE_MODULES) and
deep platform profiles (CURATED_PLATFORMS / scripts/deepen_platforms.py) are never
overwritten. Re-running this script keeps those JSON files intact and only
refreshes catalog metadata from the on-disk module.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DISCLAIMER = (
    "Research backlog entry. Unverified. Not legal advice. Not a certification. "
    "Signals and mappings are investigation aids only."
)

# Curated modules with tech-scope obligations + out_of_scope_reminders.
# Do not regenerate with COMMON_OBS stubs.
CURATED_TECH_SCOPE_MODULES = frozenset(
    {
        "pe-lpdp",
        "ar-pdpa",
        "co-1581",
        "mx-lfpdppp",
        "ec-lopdp",
        "br-lgpd",
        "cl-privacy",
        "eu-gdpr",
        "us-ccpa-cpra",
        "uk-gdpr",
        "uy-privacy",
        "ca-pipeda",
    }
)

# Curated frameworks with dense tech_checks + point-by-point reports.
# Do not regenerate with stub controls only.
CURATED_TECH_SCOPE_FRAMEWORKS = frozenset(
    {
        "iso27701",
        "iso27001",
        "asvs",
        "nist-pf",
        "soc2-tsc",
        "nist-csf",
        "cis-controls",
        "csa-ccm",
        "csa-caiq",
        "iso42001",
        "iso29134",
        "oecd-privacy",
        "iapp-info",
    }
)

# Deep platform profiles (scripts/deepen_platforms.py + collectors/* handlers).
# Do not overwrite with bootstrap stubs.
CURATED_PLATFORMS = frozenset(
    {
        "aws",
        "gcp",
        "azure",
        "cloudflare",
        "supabase",
        "firebase",
        "digitalocean",
        "fly",
        "render",
        "railway",
        "netlify",
        "vps",
    }
)

BASE_INTAKE = [
    {
        "id": "project_name",
        "question_en": "What is the project or product name?",
        "question_es": "¿Cómo se llama el proyecto o producto?",
        "why_en": "We need a clear scope label for the audit run artifacts.",
        "why_es": "Necesitamos un nombre claro de alcance para los artefactos del run.",
        "allow_unknown": False,
    },
    {
        "id": "stack",
        "question_en": "What technologies and stack do you use (languages, frameworks, mobile/web/API)?",
        "question_es": "¿Qué tecnologías y stack usas (lenguajes, frameworks, mobile/web/API)?",
        "why_en": "Technical stack drives which code and platform checks apply.",
        "why_es": "El stack define qué checks de código y plataforma aplican.",
        "allow_unknown": True,
    },
    {
        "id": "infrastructure",
        "question_en": "Which infrastructure/platforms host the system (AWS, Cloudflare, VPS, Supabase, etc.)?",
        "question_es": "¿En qué infraestructura/plataformas corre el sistema (AWS, Cloudflare, VPS, Supabase, etc.)?",
        "why_en": "Platform collectors only run for declared environments.",
        "why_es": "Los collectors de plataforma solo corren en lo que declares.",
        "allow_unknown": True,
    },
    {
        "id": "data_categories",
        "question_en": "What categories of personal data are stored or processed (not the actual values)?",
        "question_es": "¿Qué categorías de datos personales se almacenan o tratan (no los valores reales)?",
        "why_en": "Data categories inform applicable obligations without collecting PII samples.",
        "why_es": "Las categorías informan obligaciones sin recolectar PII real.",
        "allow_unknown": True,
    },
    {
        "id": "data_subjects",
        "question_en": "Who are the data subjects (customers, employees, minors, etc.)?",
        "question_es": "¿Quiénes son los titulares (clientes, empleados, menores, etc.)?",
        "why_en": "Subject type affects special protections (e.g., children).",
        "why_es": "El tipo de titular afecta protecciones especiales (p. ej. menores).",
        "allow_unknown": True,
    },
]


def obligation(oid: str, topic: str, summary: str, citation: str, kinds: list[str]):
    return {
        "id": oid,
        "topic": topic,
        "summary": summary,
        "citation": citation,
        "evidence_kinds": kinds,
    }


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def jurisdiction(
    jid: str,
    display: str,
    country: str,
    url: str,
    citation: str,
    lang: str,
    obligations: list[dict],
    extra_prompts: list[dict] | None = None,
) -> dict:
    return {
        "id": jid,
        "display_name": display,
        "jurisdiction": country,
        "type": "binding",
        "canonical_url": url,
        "citation": citation,
        "effective_dates": {},
        "applicability": "See official source for territorial and material scope. Unverified stub.",
        "review_status": "unverified",
        "redistribution": "link_only",
        "update_policy": "latest",
        "source_language": lang,
        "version": "research-stub",
        "version_check_url": url,
        "requirements_status": "populated",
        "obligations": obligations,
        "intake_prompts": BASE_INTAKE + (extra_prompts or []),
        "control_mappings": [
            {
                "obligation_id": o["id"],
                "control_ids": [
                    "iso27701:privacy-management",
                    "iso27001:access-control",
                    "nist-pf:protect",
                    "asvs:v5-data-protection",
                ][: 2 + (hash(o["id"]) % 3)],
            }
            for o in obligations
        ],
        "disclaimer": DISCLAIMER,
    }


COMMON_OBS = [
    obligation("lawful_basis", "lawful_basis", "Identify and document lawful basis / consent or other grounds for processing.", "see official text", ["process", "code"]),
    obligation("transparency", "transparency", "Provide privacy notice / transparency to data subjects.", "see official text", ["process", "application"]),
    obligation("rights", "rights", "Enable data subject rights workflows (access, deletion, etc. as applicable).", "see official text", ["process", "application", "code"]),
    obligation("security", "security", "Implement appropriate security measures for personal data.", "see official text", ["infrastructure", "code", "application"]),
    obligation("retention", "retention", "Define and enforce retention / deletion limits.", "see official text", ["process", "infrastructure", "code"]),
    obligation("transfers", "transfers", "Assess cross-border transfers and safeguards if applicable.", "see official text", ["infrastructure", "process"]),
]


def main() -> None:
    jurisdictions = [
        jurisdiction(
            "pe-lpdp",
            "Perú — LPDP",
            "PE",
            "https://www.gob.pe/institucion/congreso-de-la-republica/normas-legales/",
            "Ley de Protección de Datos Personales (Perú) — verify official current text",
            "es",
            COMMON_OBS,
        ),
        jurisdiction(
            "co-1581",
            "Colombia — Ley 1581",
            "CO",
            "https://www.funcionpublica.gov.co/eva/gestornormativo/norma.php?i=49981",
            "Ley 1581 de 2012",
            "es",
            COMMON_OBS,
        ),
        jurisdiction(
            "mx-lfpdppp",
            "México — LFPDPPP",
            "MX",
            "https://www.diputados.gob.mx/LeyesBiblio/pdf/LFPDPPP.pdf",
            "Ley Federal de Protección de Datos Personales en Posesión de los Particulares",
            "es",
            COMMON_OBS,
        ),
        jurisdiction(
            "ec-lopdp",
            "Ecuador — LOPDP",
            "EC",
            "https://www.registroficial.gob.ec/",
            "Ley Orgánica de Protección de Datos Personales (Ecuador) — verify official text",
            "es",
            COMMON_OBS,
        ),
        jurisdiction(
            "br-lgpd",
            "Brasil — LGPD",
            "BR",
            "https://www.planalto.gov.br/ccivil_03/_ato2015-2018/2018/lei/l13709.htm",
            "Lei Geral de Proteção de Dados (Lei nº 13.709/2018)",
            "pt",
            COMMON_OBS,
        ),
        jurisdiction(
            "cl-privacy",
            "Chile — Ley de protección de datos (módulo)",
            "CL",
            "https://www.bcn.cl/leychile/",
            "Chile data protection law module — verify current official statute",
            "es",
            COMMON_OBS,
        ),
        jurisdiction(
            "eu-gdpr",
            "Europa (UE) — GDPR",
            "EU",
            "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
            "Regulation (EU) 2016/679 (GDPR)",
            "en",
            COMMON_OBS
            + [
                obligation("dpia", "other", "Assess need for DPIA for high-risk processing.", "GDPR Art. 35", ["process"]),
                obligation("dpo", "other", "Determine DPO appointment requirements.", "GDPR Arts. 37-39", ["process"]),
            ],
        ),
        jurisdiction(
            "us-ccpa-cpra",
            "Estados Unidos (California) — CCPA/CPRA",
            "US-CA",
            "https://leginfo.legislature.ca.gov/faces/codes_displayText.xhtml?lawCode=CIV&division=3.&title=1.81.5.&part=4.&chapter=&article=",
            "California Consumer Privacy Act / CPRA",
            "en",
            COMMON_OBS
            + [
                obligation("sale_share", "other", "Honor opt-out of sale/sharing where applicable.", "CCPA/CPRA", ["application", "code", "process"]),
            ],
        ),
        jurisdiction(
            "uk-gdpr",
            "Reino Unido — UK GDPR + DPA 2018",
            "GB",
            "https://www.legislation.gov.uk/ukpga/2018/12/contents",
            "UK GDPR / Data Protection Act 2018",
            "en",
            COMMON_OBS,
        ),
        jurisdiction(
            "ar-pdpa",
            "Argentina — protección de datos personales",
            "AR",
            "https://www.argentina.gob.ar/aaip",
            "Argentina PDPA / AAIP framework — verify official text",
            "es",
            COMMON_OBS,
        ),
        jurisdiction(
            "uy-privacy",
            "Uruguay — protección de datos",
            "UY",
            "https://www.gub.uy/",
            "Uruguay data protection module — verify official text",
            "es",
            COMMON_OBS,
            None,
        ),
        jurisdiction(
            "ca-pipeda",
            "Canadá — PIPEDA",
            "CA",
            "https://laws-lois.justice.gc.ca/eng/acts/P-8.6/",
            "PIPEDA",
            "en",
            COMMON_OBS,
        ),
    ]

    frameworks = [
        {
            "id": "iso27701",
            "display_name": "ISO/IEC 27701",
            "user_label_es": "ISO/IEC 27701 — sistema de gestión de información de privacidad",
            "user_label_en": "ISO/IEC 27701 — privacy information management system",
            "type": "guidance",
            "canonical_url": "https://www.iso.org/standard/71670.html",
            "citation": "ISO/IEC 27701",
            "review_status": "unverified",
            "redistribution": "link_only",
            "update_policy": "latest",
            "source": "standards_body",
            "baseline": True,
            "version": "link-only",
            "version_check_url": "https://www.iso.org/standard/71670.html",
            "controls": [
                {"id": "iso27701:privacy-management", "title": "Privacy management", "summary": "PIMS governance controls (stub)."},
                {"id": "iso27701:pii-controllers", "title": "PII controller guidance", "summary": "Controller-oriented privacy controls (stub)."},
            ],
            "disclaimer": DISCLAIMER + " Paid ISO text is link_only.",
        },
        {
            "id": "iso27001",
            "display_name": "ISO/IEC 27001",
            "user_label_es": "ISO/IEC 27001 — sistema de gestión de seguridad de la información",
            "user_label_en": "ISO/IEC 27001 — information security management system",
            "type": "guidance",
            "canonical_url": "https://www.iso.org/standard/27001",
            "citation": "ISO/IEC 27001",
            "review_status": "unverified",
            "redistribution": "link_only",
            "update_policy": "latest",
            "source": "standards_body",
            "baseline": True,
            "version": "link-only",
            "version_check_url": "https://www.iso.org/standard/27001",
            "controls": [
                {"id": "iso27001:access-control", "title": "Access control", "summary": "ISMS access control theme (stub)."},
                {"id": "iso27001:cryptography", "title": "Cryptography", "summary": "Cryptographic controls theme (stub)."},
            ],
            "disclaimer": DISCLAIMER + " Paid ISO text is link_only.",
        },
        {
            "id": "nist-pf",
            "display_name": "NIST Privacy Framework",
            "user_label_es": "NIST Privacy Framework — gestión de riesgos de privacidad",
            "user_label_en": "NIST Privacy Framework — privacy risk management",
            "type": "guidance",
            "canonical_url": "https://www.nist.gov/privacy-framework",
            "citation": "NIST Privacy Framework",
            "review_status": "unverified",
            "redistribution": "mirror_ok",
            "update_policy": "latest",
            "source": "standards_body",
            "baseline": True,
            "version": "check-remote",
            "version_check_url": "https://www.nist.gov/privacy-framework",
            "controls": [
                {"id": "nist-pf:identify", "title": "Identify-P", "summary": "Inventory and privacy risk identification (stub)."},
                {"id": "nist-pf:protect", "title": "Protect-P", "summary": "Protective privacy safeguards (stub)."},
            ],
            "disclaimer": DISCLAIMER,
        },
        {
            "id": "asvs",
            "display_name": "OWASP ASVS",
            "user_label_es": "OWASP ASVS — verificación de seguridad de aplicaciones",
            "user_label_en": "OWASP ASVS — application security verification",
            "type": "guidance",
            "canonical_url": "https://github.com/OWASP/ASVS",
            "citation": "OWASP Application Security Verification Standard",
            "review_status": "unverified",
            "redistribution": "mirror_ok",
            "update_policy": "latest",
            "source": "owasp_official_skill",
            "baseline": True,
            "version": "check-remote",
            "version_check_url": "https://api.github.com/repos/OWASP/ASVS/releases/latest",
            "controls": [
                {"id": "asvs:v5-data-protection", "title": "Data protection", "summary": "ASVS data protection related requirements (stub)."},
                {"id": "asvs:v5-auth", "title": "Authentication", "summary": "ASVS authentication requirements (stub)."},
            ],
            "disclaimer": DISCLAIMER,
        },
        {
            "id": "nist-csf",
            "display_name": "NIST Cybersecurity Framework",
            "user_label_es": "NIST CSF — gestión de riesgos de ciberseguridad",
            "user_label_en": "NIST CSF — cybersecurity risk management",
            "type": "guidance",
            "canonical_url": "https://www.nist.gov/cyberframework",
            "citation": "NIST CSF",
            "review_status": "unverified",
            "redistribution": "mirror_ok",
            "update_policy": "latest",
            "source": "standards_body",
            "baseline": False,
            "version": "check-remote",
            "version_check_url": "https://www.nist.gov/cyberframework",
            "controls": [
                {"id": "nist-csf:protect", "title": "Protect", "summary": "CSF Protect function (stub)."},
                {"id": "nist-csf:detect", "title": "Detect", "summary": "CSF Detect function (stub)."},
            ],
            "disclaimer": DISCLAIMER,
        },
        {
            "id": "csa-ccm",
            "display_name": "CSA Cloud Controls Matrix",
            "user_label_es": "CSA CCM — controles de seguridad y privacidad en la nube",
            "user_label_en": "CSA CCM — cloud security and privacy controls",
            "type": "guidance",
            "canonical_url": "https://cloudsecurityalliance.org/research/cloud-controls-matrix",
            "citation": "CSA CCM",
            "review_status": "unverified",
            "redistribution": "link_only",
            "update_policy": "latest",
            "source": "standards_body",
            "baseline": False,
            "version": "link-only",
            "version_check_url": "https://cloudsecurityalliance.org/research/cloud-controls-matrix",
            "controls": [
                {"id": "csa-ccm:iam", "title": "IAM domain", "summary": "Identity and access management domain (stub)."},
                {"id": "csa-ccm:cek", "title": "CEK domain", "summary": "Encryption and key management domain (stub)."},
            ],
            "disclaimer": DISCLAIMER + " Does not issue CSA STAR.",
        },
        {
            "id": "csa-caiq",
            "display_name": "CSA CAIQ / STAR (reference)",
            "user_label_es": "CSA CAIQ / STAR (referencia) — no emite STAR",
            "user_label_en": "CSA CAIQ / STAR (reference) — does not issue STAR",
            "type": "guidance",
            "canonical_url": "https://cloudsecurityalliance.org/star",
            "citation": "CSA CAIQ / STAR",
            "review_status": "unverified",
            "redistribution": "link_only",
            "update_policy": "latest",
            "source": "standards_body",
            "baseline": False,
            "version": "link-only",
            "version_check_url": "https://cloudsecurityalliance.org/star",
            "controls": [
                {"id": "csa-caiq:self-assessment", "title": "Self-assessment reference", "summary": "CAIQ self-assessment reference only."},
            ],
            "disclaimer": DISCLAIMER + " Not a STAR certification.",
        },
        {
            "id": "iso29134",
            "display_name": "ISO/IEC 29134",
            "user_label_es": "ISO/IEC 29134 — evaluaciones de impacto en privacidad (PIA/DPIA)",
            "user_label_en": "ISO/IEC 29134 — privacy impact assessment",
            "type": "guidance",
            "canonical_url": "https://www.iso.org/standard/77302.html",
            "citation": "ISO/IEC 29134",
            "review_status": "unverified",
            "redistribution": "link_only",
            "update_policy": "latest",
            "source": "standards_body",
            "baseline": False,
            "version": "link-only",
            "version_check_url": "https://www.iso.org/standard/77302.html",
            "controls": [
                {"id": "iso29134:pia", "title": "PIA process", "summary": "Privacy impact assessment process (stub)."},
            ],
            "disclaimer": DISCLAIMER,
        },
        {
            "id": "iso42001",
            "display_name": "ISO/IEC 42001",
            "user_label_es": "ISO/IEC 42001 — gestión de IA",
            "user_label_en": "ISO/IEC 42001 — AI management",
            "type": "guidance",
            "canonical_url": "https://www.iso.org/standard/81230.html",
            "citation": "ISO/IEC 42001",
            "review_status": "unverified",
            "redistribution": "link_only",
            "update_policy": "latest",
            "source": "standards_body",
            "baseline": False,
            "version": "link-only",
            "version_check_url": "https://www.iso.org/standard/81230.html",
            "controls": [
                {"id": "iso42001:ai-governance", "title": "AI governance", "summary": "AI management system governance (stub)."},
            ],
            "disclaimer": DISCLAIMER,
        },
        {
            "id": "cis-controls",
            "display_name": "CIS Controls",
            "user_label_es": "CIS Controls — defensas técnicas prioritarias",
            "user_label_en": "CIS Controls — prioritized technical defenses",
            "type": "guidance",
            "canonical_url": "https://www.cisecurity.org/controls",
            "citation": "CIS Controls",
            "review_status": "unverified",
            "redistribution": "link_only",
            "update_policy": "latest",
            "source": "standards_body",
            "baseline": False,
            "version": "link-only",
            "version_check_url": "https://www.cisecurity.org/controls",
            "controls": [
                {"id": "cis:inventory", "title": "Asset inventory", "summary": "Hardware/software inventory controls (stub)."},
            ],
            "disclaimer": DISCLAIMER,
        },
        {
            "id": "oecd-privacy",
            "display_name": "OECD Privacy Guidelines",
            "user_label_es": "OECD Privacy Guidelines — principios de alto nivel",
            "user_label_en": "OECD Privacy Guidelines — high-level privacy principles",
            "type": "guidance",
            "canonical_url": "https://www.oecd.org/digital/ieconomy/privacy-guidelines/",
            "citation": "OECD Privacy Guidelines",
            "review_status": "unverified",
            "redistribution": "link_only",
            "update_policy": "latest",
            "source": "standards_body",
            "baseline": False,
            "version": "link-only",
            "version_check_url": "https://www.oecd.org/digital/ieconomy/privacy-guidelines/",
            "controls": [
                {"id": "oecd:collection-limitation", "title": "Collection limitation", "summary": "OECD collection limitation principle (stub)."},
            ],
            "disclaimer": DISCLAIMER,
        },
        {
            "id": "soc2-tsc",
            "display_name": "SOC 2 Trust Services Criteria (AICPA)",
            "user_label_es": "SOC 2 (Trust Services Criteria / AICPA) — guidance; no es un informe SOC firmado",
            "user_label_en": "SOC 2 Trust Services Criteria (AICPA) — guidance; not a signed SOC report",
            "type": "guidance",
            "canonical_url": "https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2",
            "citation": "AICPA Trust Services Criteria",
            "review_status": "unverified",
            "redistribution": "link_only",
            "update_policy": "latest",
            "source": "standards_body",
            "baseline": False,
            "version": "link-only",
            "version_check_url": "https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2",
            "controls": [
                {"id": "soc2:cc6", "title": "Logical access", "summary": "TSC logical access related criteria (stub)."},
            ],
            "disclaimer": DISCLAIMER + " Does not produce SOC 2 Type I/II attestation.",
        },
        {
            "id": "iapp-info",
            "display_name": "IAPP certifications (informational)",
            "user_label_es": "IAPP (CIPP/CIPM) — certificación profesional externa",
            "user_label_en": "IAPP (CIPP/CIPM) — external professional certification",
            "type": "guidance",
            "canonical_url": "https://iapp.org/certify/",
            "citation": "IAPP certification programs",
            "review_status": "unverified",
            "redistribution": "link_only",
            "update_policy": "latest",
            "source": "standards_body",
            "baseline": False,
            "version": "link-only",
            "version_check_url": "https://iapp.org/certify/",
            "controls": [],
            "disclaimer": DISCLAIMER + " Informational only; not an audit module.",
        },
    ]

    platform_defs = [
        ("aws", "AWS", "high", "aws sts get-caller-identity", "https://github.com/aws/agent-toolkit-for-aws", "aws-security"),
        ("gcp", "Google Cloud", "high", "gcloud auth list", "https://github.com/google/skills", "google-cloud-waf-security"),
        ("azure", "Microsoft Azure", "high", "az account show", "https://github.com/MicrosoftDocs/Agent-Skills", "azure-security"),
        ("cloudflare", "Cloudflare", "high", "wrangler whoami", "https://developers.cloudflare.com/", "cloudflare-one"),
        ("supabase", "Supabase", "high", "supabase projects list", "https://github.com/supabase/agent-skills", "supabase"),
        ("firebase", "Firebase", "high", "firebase projects:list", "https://github.com/firebase/agent-skills", "firebase-security-rules-auditor"),
        ("digitalocean", "DigitalOcean", "medium", "doctl account get", "https://github.com/digitalocean-labs/do-app-platform-skills", "app-platform-router"),
        ("fly", "Fly.io", "medium", "fly auth whoami", "https://github.com/superfly/skills", "fly"),
        ("render", "Render", "medium", "render whoami", "https://github.com/render-oss/skills", "render-monitor"),
        ("railway", "Railway", "medium", "railway whoami", "https://github.com/railwayapp/railway-skills", "use-railway"),
        ("netlify", "Netlify", "medium", "netlify status", "https://github.com/netlify/context-and-tools", "netlify-agent-runner"),
        ("vps", "Generic VPS (SSH)", "medium", "ssh -G hostname", "", ""),
    ]

    catalog_entries = []
    skipped_curated = []
    for j in jurisdictions:
        mod_path = ROOT / "registry" / "jurisdictions" / f"{j['id']}.json"
        if j["id"] in CURATED_TECH_SCOPE_MODULES and mod_path.is_file():
            # Preserve hand-authored tech-scope module; refresh catalog from disk.
            existing = json.loads(mod_path.read_text(encoding="utf-8"))
            skipped_curated.append(j["id"])
            catalog_entries.append(
                {
                    "id": existing["id"],
                    "kind": "jurisdiction",
                    "display_name": existing["display_name"],
                    "type": "binding",
                    "jurisdiction": existing.get("jurisdiction", j["jurisdiction"]),
                    "canonical_url": existing["canonical_url"],
                    "review_status": existing.get("review_status", "unverified"),
                    "redistribution": existing.get("redistribution", "link_only"),
                    "update_policy": existing.get("update_policy", "latest"),
                    "module_path": f"registry/jurisdictions/{existing['id']}.json",
                    "source_language": existing.get("source_language", j["source_language"]),
                    "citation": existing.get("citation", j["citation"]),
                }
            )
            continue
        write_json(mod_path, j)
        catalog_entries.append(
            {
                "id": j["id"],
                "kind": "jurisdiction",
                "display_name": j["display_name"],
                "type": "binding",
                "jurisdiction": j["jurisdiction"],
                "canonical_url": j["canonical_url"],
                "review_status": "unverified",
                "redistribution": j["redistribution"],
                "update_policy": "latest",
                "module_path": f"registry/jurisdictions/{j['id']}.json",
                "source_language": j["source_language"],
                "citation": j["citation"],
            }
        )

    for f in frameworks:
        fpath = ROOT / "registry" / "frameworks" / f"{f['id']}.json"
        if f["id"] in CURATED_TECH_SCOPE_FRAMEWORKS and fpath.is_file():
            existing_f = json.loads(fpath.read_text(encoding="utf-8"))
            skipped_curated.append(f["id"])
            catalog_entries.append(
                {
                    "id": existing_f["id"],
                    "kind": "framework",
                    "display_name": existing_f["display_name"],
                    "user_label_es": existing_f.get("user_label_es"),
                    "user_label_en": existing_f.get("user_label_en"),
                    "type": "guidance",
                    "canonical_url": existing_f["canonical_url"],
                    "review_status": existing_f.get("review_status", "unverified"),
                    "redistribution": existing_f["redistribution"],
                    "update_policy": "latest",
                    "baseline": existing_f.get("baseline", f["baseline"]),
                    "source": existing_f.get("source", f["source"]),
                    "module_path": f"registry/frameworks/{f['id']}.json",
                    "citation": existing_f["citation"],
                    "version": existing_f.get("version"),
                    "version_check_url": existing_f.get("version_check_url"),
                }
            )
            continue
        write_json(fpath, f)
        catalog_entries.append(
            {
                "id": f["id"],
                "kind": "framework",
                "display_name": f["display_name"],
                "user_label_es": f.get("user_label_es"),
                "user_label_en": f.get("user_label_en"),
                "type": "guidance",
                "canonical_url": f["canonical_url"],
                "review_status": "unverified",
                "redistribution": f["redistribution"],
                "update_policy": "latest",
                "baseline": f["baseline"],
                "source": f["source"],
                "module_path": f"registry/frameworks/{f['id']}.json",
                "citation": f["citation"],
                "version": f.get("version"),
                "version_check_url": f.get("version_check_url"),
            }
        )

    for pid, name, priority, probe, ref_url, ref_name in platform_defs:
        mod_path = ROOT / "registry" / "platforms" / f"{pid}.json"
        if pid in CURATED_PLATFORMS and mod_path.is_file():
            existing_p = json.loads(mod_path.read_text(encoding="utf-8"))
            skipped_curated.append(pid)
            catalog_entries.append(
                {
                    "id": existing_p["id"],
                    "kind": "platform",
                    "display_name": existing_p.get("display_name", name),
                    "type": "guidance",
                    "canonical_url": ref_url
                    or (existing_p.get("reference_skills") or [{}])[0].get("url")
                    or "https://www.cisecurity.org/cis-benchmarks",
                    "review_status": "unverified",
                    "redistribution": "link_only",
                    "update_policy": "latest",
                    "module_path": f"registry/platforms/{existing_p['id']}.json",
                }
            )
            continue
        implemented = priority == "high" or pid in {"digitalocean", "vps"}
        checks = [
            {
                "id": f"{pid}-access-review",
                "title": f"{name} access / IAM posture (read-only)",
                "control_ids": ["iso27001:access-control", "nist-pf:protect"],
                "evidence_kinds": ["infrastructure"],
                "collector_status": "implemented" if implemented else "stub",
            },
            {
                "id": f"{pid}-encryption-logging",
                "title": f"{name} encryption / logging signals",
                "control_ids": ["iso27001:cryptography", "asvs:v5-data-protection"],
                "evidence_kinds": ["infrastructure"],
                "collector_status": "implemented" if implemented else "stub",
            },
        ]
        if pid == "cloudflare":
            checks.append(
                {
                    "id": "cloudflare-waf-dlp",
                    "title": "Cloudflare WAF / Access / DLP readiness",
                    "control_ids": ["csa-ccm:iam", "asvs:v5-auth"],
                    "evidence_kinds": ["infrastructure", "application"],
                    "collector_status": "implemented",
                }
            )
        if pid == "supabase":
            checks.append(
                {
                    "id": "supabase-rls",
                    "title": "Supabase RLS / key exposure checklist",
                    "control_ids": ["asvs:v5-data-protection", "iso27701:controller"],
                    "evidence_kinds": ["application", "code"],
                    "collector_status": "implemented",
                }
            )
        platform = {
            "id": pid,
            "display_name": name,
            "priority": priority,
            "reference_skills": (
                [{"name": ref_name, "url": ref_url}] if ref_url and ref_name else []
            ),
            "access_profile": {
                "user_setup_hint_en": f"Authenticate locally so `{probe}` works. Do not paste secrets into chat.",
                "user_setup_hint_es": f"Autentícate en tu entorno para que `{probe}` funcione. No pegues secretos en el chat.",
                "probe": probe,
            },
            "checks": checks,
        }
        write_json(mod_path, platform)
        catalog_entries.append(
            {
                "id": pid,
                "kind": "platform",
                "display_name": name,
                "type": "guidance",
                "canonical_url": ref_url or "https://example.invalid/local-platform",
                "review_status": "unverified",
                "redistribution": "link_only",
                "update_policy": "latest",
                "module_path": f"registry/platforms/{pid}.json",
            }
        )

    catalog = {
        "version": "1.1.0",
        "disclaimer": DISCLAIMER,
        "contribution": {
            "suggest_module_url": "https://github.com/alejandrorodrom/privacy-compliance-engine/issues/new?template=suggest-jurisdiction-module.yml"
        },
        "baseline_frameworks": ["iso27701", "iso27001", "nist-pf", "asvs"],
        "optional_frameworks": [
            "csa-ccm",
            "nist-csf",
            "iso29134",
            "cis-controls",
            "oecd-privacy",
            "iso42001",
            "soc2-tsc",
            "csa-caiq",
            "iapp-info",
        ],
        "entries": catalog_entries,
    }
    write_json(ROOT / "registry" / "catalog.json", catalog)
    write_json(
        ROOT / "registry" / "control_mappings" / "baseline.json",
        {
            "description": "Shared control ids used across jurisdiction stubs",
            "controls": [
                "iso27701:privacy-management",
                "iso27001:access-control",
                "nist-pf:protect",
                "asvs:v5-data-protection",
            ],
        },
    )
    print(
        f"wrote jurisdictions (skipped curated: {', '.join(skipped_curated) or 'none'}), "
        f"{len(frameworks)} frameworks, {len(platform_defs)} platforms"
    )


if __name__ == "__main__":
    main()
