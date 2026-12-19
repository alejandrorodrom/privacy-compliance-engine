# Compliance report

**Run:** example-sanitized  
**Mode:** combined  
**Frameworks report mode:** `touched`

> This compliance report is an investigation artifact only. It is not a legal opinion, certification (ISO/SOC/STAR/etc.), or proof of compliance or non-compliance.

> **Catalog:** 5/5 selected modules with `review_status: unverified` — Catalog modules are research stubs (review_status=unverified unless marked otherwise). Not legal advice. Verify cited articles against the official text before publication.

## Executive summary
- Product findings: pass=0, fail=0, gap=3
- Tooling / not collected: 38 (not_collected=0, tooling_incomplete=0, needs_manual=38, skipped_by_user=0)
- Priorities:
- **P1** [gap] Where consent applies: freely given, specific, informed, and unambiguous; a clear affirmative action; granularity by purpose; burden of proof; persist proof (Arts. 4(11), 7). Terminal access or storag
- **P1** [gap] Withdrawal of consent as easy as giving it; effect on flags, jobs, and downstream systems; do not condition the service on unnecessary consent.
- **P1** [gap] If the product stores or accesses information on the user's terminal equipment (cookies, SDKs, local storage): prior consent with clear information, except for transmission of a communication or what 

## Run index
- [Findings](findings/)
- [Frameworks](frameworks/)
- [Code / inventory](code/)
- [Platforms](platforms/)
- [Initial questionnaire](intake/)
- [Manifest](manifest.json) · [Scope](scope.md)

## Priority findings (P0/P1)
- **P1** [gap] Where consent applies: freely given, specific, informed, and unambiguous; a clear affirmative action; granularity by purpose; burden of proof; persist proof (Arts. 4(11), 7). Terminal access or storag — Strong negative pattern for `tech_consent_capture` (GDPR Arts. 4(11), 7): Where consent applies: freely given, specific, informed, and unambiguous; a clear affirmative action; g… (`findings/` → `finding-auto-eu-gdpr-tech_consent_capture`)
- **P1** [gap] Withdrawal of consent as easy as giving it; effect on flags, jobs, and downstream systems; do not condition the service on unnecessary consent. — Strong negative pattern for `tech_consent_withdraw` (GDPR Art. 7(3)–(4)): Withdrawal of consent as easy as giving it; effect on flags, jobs, and downstream systems; do not condi… (`findings/` → `finding-auto-eu-gdpr-tech_consent_withdraw`)
- **P1** [gap] If the product stores or accesses information on the user's terminal equipment (cookies, SDKs, local storage): prior consent with clear information, except for transmission of a communication or what  — Strong negative pattern for `tech_device_access_consent` (Directive 2002/58/EC Art. 5(3); GDPR Art. 7 (context)): If the product stores or accesses information on the user's ter… (`findings/` → `finding-auto-eu-gdpr-tech_device_access_consent`)

Full functional/technical detail for all findings: `findings/` and `compliance-report.json`.

## Tooling limits / not collected
These items are **not product gaps** (38 total):
- [needs_manual] Inventory in code, schemas, and config where personal data and special categories (sensitive data) live (tables, buckets, logs, queues, analytics, backups) and which systems process them.
- [needs_manual] Model the lawful basis for processing in the product (Art. 6(1): consent, contract, legal obligation, protecting life, a public task, or a legitimate aim of the controller) and do not collect data wit
- [needs_manual] Detect special categories of personal data (Art. 9) and data relating to criminal convictions and offences (Art. 10); restrict processing to applicable exceptions; stronger access control and encrypti
- [needs_manual] Specified, explicit, and legitimate purposes in code; no incompatible further processing; a new basis and fresh information if the purpose changes.
- [needs_manual] Adequate, relevant, and limited to what is necessary; no surplus personal data in logs, debug output, or telemetry.
- [needs_manual] Accuracy and keeping personal data up to date; technical support for rectifying inaccurate data.
- [needs_manual] Clear information when personal data are collected from the data subject (Arts. 12–13): controller identity, purposes, bases, recipients, transfers, time limits, rights, and DPO contact where it appli
- [needs_manual] Technical channel for the right of access (a copy of the personal data and Art. 15 metadata).
- [needs_manual] API/UI to rectify inaccurate or incomplete personal data (Art. 16). Notice to recipients (Art. 19) lives in tech_recipient_notice.
- [needs_manual] Erasure (right to be forgotten) where an Art. 17 ground applies; deletion in stores, backups, and downstream systems as designed. Propagation to recipients via tech_recipient_notice.
- [needs_manual] Restriction of processing (Art. 18): mark or block processing while a challenge or claim is resolved.
- [needs_manual] Portability in a structured, commonly used, machine-readable format; direct transmission to another controller where technically feasible.
- [needs_manual] Right to object to processing based on a public task or a legitimate aim of the controller (Art. 21(1)), with effect on flags and pipelines. The absolute objection to direct marketing (Art. 21(2)–(3))
- [needs_manual] Where automated decisions or profiling produce legal or similarly significant effects: safeguards, human intervention, and the right to express a point of view and to contest the decision.
- [needs_manual] Electronic means to exercise rights; facilitate that exercise (Art. 12); reasonable verification of identity.
- [needs_manual] Storage limitation; TTL/purge jobs on stores, logs, and digital backups aligned to the purpose.
- [needs_manual] Data protection by design and by default: technical measures that implement the principles (minimisation, pseudonymisation) for personal data by default.
- [needs_manual] Strong authentication and authorization; access control; separation of admin roles from application roles.
- [needs_manual] Technical measures appropriate to the risk: confidentiality, integrity, availability, and resilience; pseudonymisation and encryption; ability to restore availability; regular evaluation of effectiven
- [needs_manual] Logs of access to and changes of personal data, kept for a controlled period; do not dump unnecessary personal data; support accountability and incident detection.
- [needs_manual] Technical controls against unauthorized access or disclosure (egress, secrets, least privilege on APIs and buckets).
- [needs_manual] Encryption in transit and at rest as a technical measure appropriate to the risk (Art. 32(1)(a) lists it as an example, not an absolute at-rest mandate for all personal data). Especially relevant for 
- [needs_manual] Digital backups with access controls, encryption, and alignment to how long data are kept and to erasure; restoration of availability.
- [needs_manual] Processors process only on documented instructions; scope of SaaS/cloud integrations; prohibit other uses; controlled sub-processors.
- [needs_manual] Inventory outsourced platforms that process personal data; minimal bindings and permissions; signals that the processor assists with rights requests and incidents.
- … and 13 more (see JSON / findings)

## Evidence
- See this run's `code/`, `platforms/`, and initial questionnaire (`intake/`) folders.

## Risks
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Elevated residual risk until a control is implemented or evidenced.
- Elevated residual risk until a control is implemented or evidenced.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
- Unknown until control presence is confirmed or ruled out.
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Elevated residual risk until a control is implemented or evidenced.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Residual uncertainty until evidence of the control is confirmed.
- Unknown until control presence is confirmed or ruled out.
- Residual uncertainty until evidence of the control is confirmed.

## Remediations
- (no remediations)

## Accepted / applied changes
- No changes applied

## Counts
- evaluated: 41
- pass: 0 — reasonable evidence for the control
- fail: 0 — evidence against the control
- gap: 3 — missing product evidence (not a sanction)
- not_collected: 0 — not collected
- tooling_incomplete: 0 — engine limitation
- needs_manual: 38 — human follow-up
- skipped_by_user: 0 — intentionally skipped
- not_applicable: 0 — not applicable to observed stack
- suggested: 0 — proposed remediation, not applied
- applied: 0 — change executed in this run
- rejected: 0 — change rejected by the user

## Out-of-scope reminders (jurisdiction)
**Jurisdiction modules only** on this landing. Framework reminders → `frameworks/`. Not code findings:

- **Data Protection Officer (DPO)** — Assess mandatory appointment (Art. 37), publish contact details and ensure independence — organizational, not a code scan. (GDPR Arts. 37–39)
- **Data protection impact assessment (DPIA) and prior consultation** — Perform a documented DPIA for high-risk processing (Art. 35); consult the authority if residual risk remains high (Art. 36). (GDPR Arts. 35–36; EDPB guidelines on DPIA)
- **Records of processing activities (RoPA)** — Keep formal Art. 30 records (subject to SME exceptions) — beyond code signals. (GDPR Art. 30)
- **Breach notice to the supervisory authority (≤72 h) and to the data subject** — Beyond detect/escalate and recordkeeping: procedures to notify the supervisory authority without undue delay and, where feasible, within 72 hours (Art. 33); communicate to the data subject if high risk (Art. 34). (GDPR Arts. 33–34)
- **Rights attention SLAs (~1 month) and supervisory authority complaints** — The module requires a technical channel; separately respond within one month (extendable by two with notice) and support supervisory authority complaint paths. (GDPR Arts. 12, 77)
- **International transfer mechanisms (adequacy / SCCs / BCRs)** — This run flags technical egress; formalize a Chapter V mechanism (adequacy, 2021/914 SCCs, BCRs, codes/certification or Art. 49 derogations) with legal; consider TIA per EDPB guidance. A foreign destination alone is never an automatic gap. (GDPR Arts. 44–49; Decision (EU) 2021/914; Commission adequacy decisions (e.g. (EU) 2026/179 Brazil; (EU) 2023/1795 EU-US DPF); EDPB Recommendations 01/2020)
- **Processor contracts / Art. 28 terms** — Formalize an Art. 28 contract (instructions, confidentiality, sub-processors, assistance on rights/breaches, deletion/return) beyond cloud config. If Art. 26 joint control applies, the arrangement between controllers is separate (remind_joint_controller_arrangement). (GDPR Art. 28)
- **EU representative (Art. 27) / one-stop-shop** — If no EU establishment but Art. 3(2) applies: appoint a representative; coordinate lead authority if established (one-stop-shop). (GDPR Arts. 27, 56)
- **Organizational security measures and accountability** — Arts. 5(2) and 32 also require organizational measures and demonstrable compliance; this engine only covered the digital technical layer. (GDPR Arts. 5(2), 24, 32)
- **Supervisory authority / EDPB cooperation** — Prepare for supervisory authority requests, investigations and EDPB guidance — not covered by the technical scan. (GDPR Arts. 31, 51–59; EDPB)
- **This module does not integrally cover the GDPR or ePrivacy** — Covers only controls investigable in the technical stack. Legal, organizational, physical, national ePrivacy and authority-filing duties stay out of scope or as reminders. (GDPR; Directive 2002/58/EC)
- **National transposition of the ePrivacy Directive** — Arts. 5(3) and 13 apply through Member State law. This EU module gives the technical signal; it does not replace analysis of the specific national statute. (Directive 2002/58/EC Arts. 5(3), 13)
- **Digital Omnibus and withdrawn ePrivacy Regulation — not current duties** — The ePrivacy Regulation proposal (2017/0003) was withdrawn in 2025. Digital Omnibus (2025/0360, COM(2025) 837) remains in procedure: Council mandate agreed in Coreper on 21/10/2026; Parliament stage 'Awaiting committee decision' (ITRE-LIBE) as of 17/12/2026; no trilogues and no OJ text. Do not model cookie banners or breach deadlines from unpublished texts. Watched in registry/sources/legislative-watch.json (scripts/check_legislative_watch.py). Distinct from the Digital Omnibus on AI (Regulation (EU) 2026/1744), which is in force. (Procedure 2017/0003/COD (withdrawn); Procedure 2025/0360/COD (pending — OEIL checked 2026-12-17))
- **Joint-controller arrangement (Art. 26)** — Beyond technical signals: a transparent arrangement of roles, essence available to the data subject, and a contact point. The scanner does not draft the contract. (GDPR Art. 26)
- **Art. 32 encryption — risk-based example, not an absolute mandate** — Art. 32(1)(a) lists pseudonymisation and encryption among appropriate measures. Missing universal encryption, SIEM, lockfile or SAST is not an automatic gap. (GDPR Art. 32)
- **Member State specifications (Arts. 6(2)–(3), 8, 9(4), 23, Ch. IX)** — Art. 8 age threshold, extra sensitive categories, restrictions and national sector rules stay outside this generic EU module. (GDPR Arts. 6(2)–(3), 8, 9(4), 23, Chapter IX)

## Point-by-point framework reports
- **iso27701**: 0 listed / 51 in module → `frameworks/framework-iso27701.md` (pass=0, fail=0, gap=0, omitted=51)
- **iso27001**: 0 listed / 93 in module → `frameworks/framework-iso27001.md` (pass=0, fail=0, gap=0, omitted=93)
- **nist-pf**: 0 listed / 100 in module → `frameworks/framework-nist-pf.md` (pass=0, fail=0, gap=0, omitted=100)
- **asvs**: 0 listed / 345 in module → `frameworks/framework-asvs.md` (pass=0, fail=0, gap=0, omitted=345)

## How to read this report
- This is a **technical investigation** artifact, not legal advice or ISO/SOC/STAR certification.
- Short landing: P0/P1 here; detail in `findings/` and `compliance-report.json`; frameworks under `frameworks/`.
- `tooling_incomplete` / `skipped_by_user` / `not_collected` / `not_applicable` are not product failures.
