# Task Plan: ELK Logs DFIR Investigation (AIR-DS-2026-001)

## Goal

Investigate the locally exported ELK Logs dataset (`ELK Logs/ELASTIC-LIVE-20261207/events/`, 47 streams, 24,139,154 docs, ~70.4 GB) **and** the per-host endpoint triage collections in `Forensics Triage/extracted/` using filesystem-native tooling only, reconstruct the incident, correlate entities, and produce an evidence-backed timeline, findings, ATT&CK mapping, scope assessment, and final report.

## Scope

- Authorized: `/root/mcp-server-elasticsearch/air-ds-2026-001-artex-mizan-chain/ELK Logs/` **and** `/root/mcp-server-elasticsearch/air-ds-2026-001-artex-mizan-chain/Forensics Triage/extracted/` (per explicit user authorization — "Both (ELK streams + host triage)").
- Read-only against all source NDJSON **and** all triage artefacts. Derived artefacts only in `ELK Logs/investigation/`.
- No Elasticsearch/Kibana connection; no ingest/restore.

## Investigation Workspace

`/root/mcp-server-elasticsearch/air-ds-2026-001-artex-mizan-chain/ELK Logs/investigation/`
(established here because the dataset-root planning files belong to the separate log-restoration task)

## Current Phase

Phase 10: Azure Logs cloud-side analysis and correlation — COMPLETE
(Phase 9 complete: host-triage analysed; findings F15–F22. Phase 10 adds F23–F28 + `entity_inventory.md`.)

## Phases

### Phase 0: Preparation and Workspace
- [x] Read planning-with-files instructions
- [x] Inspect existing root planning files (restoration task; not overwritten)
- [x] Confirm dataset root and `ELK Logs/` existence
- [x] Create dedicated ELK investigation workspace
- [x] Inspect `manifest.json`, `progress.json`, `source-inventory.json`
- [x] Inspect `security-alerts.ndjson`
- **Status:** complete

### Phase 1: Dataset Discovery and Inventory
- [x] Enumerate 47 event files and map to manifest streams/counts
- [x] Verify file presence, sizes, head/tail timestamps, sample schemas
- [x] Build `derived/discovery.json` (docs, bytes, head/tail ts, sampled fields, hosts/IPs)
- [x] Populate `data_sources.md`
- [x] Full timestamp min/max verification for high-value streams
- **Status:** complete

### Phase 2: Investigation Planning
- [x] Establish objectives and priorities from prompt
- [x] Form initial hypotheses from 965 security alerts
- [x] Define targeted search list and evidence-capture method
- [x] Record tasks/queries in `task_plan.md` / `queries.md`
- **Status:** complete

### Phase 3: Security Alert Analysis
- [x] Aggregate all 965 alerts by rule, severity, host, user, source IP, time
- [x] Identify incident clusters (web upload/webshell, ADCS ESC1/PKINIT, egress, cloud sign-in)
- [x] Validate each relevant alert against source telemetry
- [x] Classify alerts as malicious/benign/inconclusive
- **Status:** complete

### Phase 4: Targeted Stream Investigation
- [x] Web/IIS/application-gateway/upload: initial access, webshell, data download
- [x] web01 Sysmon: process tree, file creation, network, defense evasion
- [x] web01 Security/PowerShell: logons, service account use, script execution
- [x] dc01 Security/Sysmon/PowerShell: lateral movement, ESC1 abuse, PKINIT, privileged actions
- [x] ca01 Security: certificate requests/issuance, template changes
- [x] AD telemetry (KDC, NTLM, netlogon, directory_service, DNS audit): credential use and domain changes
- [x] Linux (auditd, auth, syslog, falco, k8s): egress control access, container activity, SSH
- [x] Proxy/egress + VNet flow: C2, exfil, scanning, destination reputation
- [x] Azure/M365 (signin, audit, graph, activity, platform, Defender): cloud compromise and IAM actions
- [x] Endpoint protection (Defender) detections and quarantines
- **Status:** complete

### Phase 5: Entity Correlation
- [x] Build host/IP/user/process/file/hash inventory
- [x] Pivot on attacker IPs, svc_settle, adm.r.cruz, cloudadmin, MizanPay
- [x] Establish attack path from Internet to web01/lnx01 to dc01/ca01 to cloud
- [x] Identify scope (confirmed/suspected/observed/no evidence)
- **Status:** complete

### Phase 6: Timeline Reconstruction
- [x] Consolidate chronological events with source file/line/doc ID
- [x] Normalize timestamps and resolve duplicates
- [x] Validate key timeline anchors against original records
- **Status:** complete

### Phase 7: Reporting and Completion Review
- [x] ATT&CK mapping with evidence references (`attack_mapping.md`)
- [x] Evidence gaps/limitations (`report.md` §6, `findings.md` F11)
- [x] Executive summary + full technical report (`report.md`)
- [x] Formal coverage review against all 9 objectives
- [x] Update all planning files and completion checklist
- **Status:** complete

### Phase 8: Evidence-Gap Closure and Enrichment
- [x] Fix RunCommand extractor; capture all 690 event-4104 script bodies (`evidence/runcommand_scripts.jsonl`)
- [x] Reconstruct the operational playbook: catalog, decoded base64 payloads, phased playbook (`runcommand_catalog/decoded_payloads/playbook.txt`) → **F12**
- [x] Mine Microsoft Defender for Endpoint detections (unique set, hosts, tooling, status semantics) → **F13**
- [x] Reconcile exfiltration byte counts at the AppGW/IIS edge → F8/F11
- [x] Resolve `helpdesk.temp` origin (provisioning + cleartext AD `Description`) → F11#1
- [x] Resolve `\IT\*` tasks (benign) → F6
- [x] Add F14 (fleet-wide browser/DPAPI credential theft)
- [x] Enrich `timeline.md` (RunCommand `[RC]` + MDE `[MDE]` rows; exfil/detection summaries)
- [x] Enrich `report.md` (§1/§3/§4/§5/§6/§8) and `attack_mapping.md` (browser/DPAPI, potatoes, tooling)
- **Status:** complete

### Phase 9: Host-Triage (Velociraptor/KAPE) Analysis and Correlation
- [x] **9.0** Inventory all 20 triage collections (11 Windows KAPE, 5 Windows metadata, 4 Linux/k8s/egress); populate `data_sources.md` + `evidence/triage_inventory.txt`
- [x] **9.1** Reconstruct the **Linux attacker workspace** on lnx01 (`[root]/tmp/*`): numbered `sNN.sh` scripts, `ld.py`/`l2.py` LDAP tooling, kubelet `/run` abuse (`w.sh`, `watch*.sh`, `kx.sh`), stolen `deployer` SA token (`tok252.txt`), dumped k8s secrets (`secrets.json`, `s_*.json`), container-registry layer theft (`img/`, `chk.sh`/`f.sh`), DB staging (`tbls.txt`, `artx_all.txt`, `td*`), rogue layer build (`hj/`, `b3.sh`), C2 fetch artefacts (`artex/`) → `evidence/lnx01_*.txt`, `evidence/lnx01_c2_download_and_stragglers.txt`
- [x] **9.2** Linux/k8s triage: k8s01/02 `falco/events.json` + `kubernetes/audit/audit.log`; velociraptor metadata (pslist, netstat, services, crontab, users, SUID); egress01 haproxy logs + `mizan-egress` allow-lists; correlate to ELK k8s/auditd findings → `evidence/k8s_egress_triage.txt`, `evidence/lnx01_host_triage.txt`
- [x] **9.3** Windows KAPE execution evidence: attacker-tool Prefetch per host; Amcache (regipy); Services; TaskScheduler; Netstat/ArpCache/DNSCache → `evidence/prefetch_tools.txt`, `evidence/windows_amcache.txt`, `evidence/windows_kape_results.txt` (**F15**)
- [x] **9.4** Windows event logs (web01/fs01/ca01/ws01–07 `.evtx`): Security + Sysmon + PowerShell; validate key ELK findings at host level; note dc01 evtx gap → `evidence/windows_evtx_scan.txt`, `evidence/windows_evtx_attacker.txt`, `evidence/windows_evtx_attacker_tail.txt`, `evidence/ca01_cert_events.txt`, `evidence/ca01_host_process_events.txt`, `evidence/fs01_sysmon_attacker_commands.txt` (**F18**, **F20**, **F21**)
- [x] **9.5** Registry hives (SYSTEM/SOFTWARE/SAM/SECURITY) + SRUM + MFT/USN: persistence (services/Run keys), file-creation timeline for attacker artefacts (`C:\Temp`, `C:\inetpub\...\uploads`, `artex_*` markers) → `evidence/windows_registry_persistence.txt`, `evidence/windows_file_timeline.txt`, `evidence/windows_attacker_paths.txt` (**F16**, **F19**)
- [x] **9.6** Defender host logs on dc01 (`MPLog`, `MPDetection`): corroborate MDE detections with on-host evidence (`HackTool:Win32/Mimikatz!pz`, ASR Audit) → `evidence/dc01_defender_mplog.txt` (**F17**)
- [x] **9.7** Correlate triage ↔ ELK; update `findings.md` (F15–F22), `timeline.md` (`[HOST]` rows), `attack_mapping.md`, `report.md` (§10), `queries.md` (§15), `data_sources.md`
- **Status:** complete

### Phase 10: Azure Logs Cloud-Side Analysis and Correlation
- [x] **10.0** Inventory `Azure Logs/` (README + SHA256SUMS + all `manifest.json`): Sentinel `law-mizan-soc` (35 tables), earlier `law-agenticir-mizan-tenant` (10), Defender XDR hunting (28), Entra audit/sign-in + state snapshot, Azure Activity Log, ARM snapshot, archived diagnostic blobs, M365 UAL/Exchange; record gaps (no `SecurityAlert`/`SecurityIncident`/`AlertInfo`/`AlertEvidence`) → `data_sources.md` Azure section
- [x] **10.1** **WAF + upload (Obj 4)** — `AGWFirewallLogs` (112,380; SQLi `UPDATE admin_users`), `MizanUpload_CL` tool/shell SHA-256 inventory → `evidence/azure_uploads.txt` (**F23**)
- [x] **10.2** **Run Command (Obj 7)** — reconcile Sentinel `AzureActivity` (3,229) vs `activity-log/*.json` (4,505); 1,646 attack-window actions by SP `MizanPay-Deploy` from C2; `runcommands/DELETE` cleanup → `evidence/azure_runcommand.txt` (**F24**)
- [x] **10.3** **Entra (Obj 9)** — Graph recon, password spray/lockout (`e.costa`), `pentest-i200-test` backdoor app, GA-outside-PIM grants, `SIM-Vendor` backdoor → `evidence/azure_entra_{audits,signins,recon}.txt` (**F25**)
- [x] **10.4** **Key Vault / Storage / M365 / exfil (Obj 10)** — KV `AuditEvent`, six backup blobs via SAS, DNS/NTA, mailbox/forwarding negative → `evidence/azure_keyvault.txt`, `evidence/azure_storage_backups.txt`, `evidence/azure_m365.txt`, `evidence/azure_network_dns.txt` (**F26**)
- [x] **10.5** **Defender XDR (Obj 3/8)** — DeviceNetwork/Logon/File/Registry + IdentityQuery + CloudApp + GraphAPI + EntraIdSignIn → `evidence/azure_defender_xdr.txt`, `evidence/azure_uploads_tools_dfe.txt` (**F27**)
- [x] **10.6** Write findings **F23–F28**; correct **F21** (cloudadmin ROPC `50126`); create **`entity_inventory.md`**
- [x] **10.7** Update `timeline.md` (`[AZ]` rows), `attack_mapping.md` (cloud table), `report.md` (§11 + §1/§7/§8/§9), `queries.md` (§16), `data_sources.md`, `task_plan.md`, `progress.md`
- **Status:** complete

### Phase 11: Independent Validation and Remediation (adversarial verification layer)
- [x] Read `planning-with-files` skill; re-read existing planning files before changes
- [x] Freeze the input revision; build the validation backlog (V-01…V-24) below
- [x] Verify derived-evidence provenance (`evidence/`, `derived/`, `scripts/`) against raw sources
- [x] Re-derive the material `F0–F28` claims from raw source (numbers, hashes, IDs, timestamps)
- [x] Re-derive `NF`/`MF`/`DF` claims from their documented evidence (disk re-imaging out of scope)
- [x] Re-check the correlation matrix `C-01…C-35`; adjudicate the disagreements `D-01…D-10`
- [x] Run the adversarial self-debate on every material claim (§10 of the validation brief)
- [x] Reconcile numbers, hashes, identifiers and timelines; audit cross-report consistency
- [x] Run the §3.4 bias self-audit on every verdict and every edit
- [x] Apply every warranted correction in place; re-scan for stale values; review the diff
- [x] (carried) Residual items that are not re-verifiable in scope recorded as such (see "Not corrected")
- **Status:** complete — 4 corrections applied (E-1…E-4); diff reviewed; not committed
- **Scope (frozen):** read-only = `ELK Logs/`, `Azure Logs/`, `Forensics Triage/`, `Network Logs & PCAPs/`,
  `Memory Dumps/`, `Forensics Image/`, and `evidence/**`, `derived/**`, `scripts/**`. Edit set = the prose/
  analysis/planning/deliverable files enumerated in the validation brief §5.2 (`findings.md`, `report.md`,
  `IR_Report.md`, `Qs_answers.md`, `attack_mapping.md`, `entity_inventory.md`, `timeline.md`,
  `data_sources.md`, `queries.md`, `README.md`, `environment.md`, `task_plan.md`, `progress.md`,
  `quality_review.md`, `network_forensics/`, `memory_forensics/`, `disk_forensics/`, `correlation/`,
  `reporting/`). No new files; no machine-generated evidence touched.
- **Method:** atomic claim decomposition → independent re-derivation from raw source (shell/python, not the
  investigator's intermediates) → provenance check → source-independence test → falsification attempt →
  anti-misattribution test → evidence grading (§9.11) → bias self-audit → surgical in-place edit.

**Validation backlog (V-xx).** Status vocabulary: NOT STARTED / IN PROGRESS / COMPLETED / BLOCKED /
NOT APPLICABLE.

| V | Claim under test | Re-derivation | Verdict | Status |
|---|---|---|---|---|
| V-01 | ELK corpus = 47 streams, 24,139,154 docs | `manifest.json` sum | Confirmed | COMPLETED |
| V-02 | Lab alerts = 965 / 16 rule_ids | `security-alerts.ndjson` tally | Confirmed | COMPLETED |
| V-03 | Incident window 2026-12-06T18:46Z → 12-07T00:05Z | first/last attacker events across planes | Supported | COMPLETED |
| V-04 | AppGW 137,329 reqs from 37.27.52.19; `/admin/Default.aspx` 84,668 (AppGW) vs 21,167 (IIS) | window slices | Confirmed; **`findings.md` F1 qualified** to carry the *contested-attribution* caveat (now consistent with `IR_Report.md` §12.2 n.16) | COMPLETED |
| V-05 | `ntds.dit` = 100,663,296 B on-disk / 100,663,523 B IIS framing | `iis_webshell.jsonl`, DF-46 | Confirmed (both vantages genuine) | COMPLETED |
| V-06 | `SYSTEM` hive = 19,472,384 B on-disk / 19,472,610 B IIS framing | `iis_webshell.jsonl`, DF-46 | **Corrected** — the v1.1 addendum's "19,472,610 was a typo" claim is **wrong**; both are valid vantages (framing), exactly as for `ntds.dit` → `findings.md` addendum reworded | COMPLETED |
| V-07 | Exfil ~179 MiB; AppGW 187,528,687 / IIS 186,922,321; wire `f.ASHX` 148,482,215 | `evidence/appgw_bytes.txt`, `iis_attacker_bytes.txt` | Corroborated | COMPLETED |
| V-08 | RunCommand: family 3,229 / action 3,125; attack-window "1,646 `runCommand/action`" | `AzureActivity.jsonl` | **Corrected** — in-window = **1,644 `runCommand/action`** (+2 `write` = 1,646 family); "1,646 `RUNCOMMAND/ACTION`" label fixed in `findings.md`/`IR_Report.md`/`reporting/IR_Report.md`/`Qs_answers.md`/`attack_mapping.md`. Caller IPs 37.27.52.19 1,631 / 135.116.68.125 13 | COMPLETED |
| V-09 | WAF 112,380 rows / 112,185 from C2; Matched 109,173 / Detected 3,012 | `AGWFirewallLogs.jsonl` | Confirmed | COMPLETED |
| V-10 | MDE 322,818 docs; 145,390 window; Detected 124,124 / None 21,266; 239 unique; action=null | raw + `derived/window` | Confirmed | COMPLETED |
| V-11 | `cloudadmin` ROPC theft — all attempts `50126` (C-24/D-01) | `azure_entra_signins.txt` | Contradicted (as stated by F25) | COMPLETED |
| V-12 | D-09/C-28 local DCSync succeeded; `adm.r.cruz` NTLM cross-match rep.txt ↔ web01 memory | raw `Memory Dumps/web01-PhysicalMemory.raw` (direct re-grep) / redacted disk notes | **Re-derived** — the NTLM value **is** present in web01 raw memory (21 ASCII matches), so the web01 leg of the cross-check is confirmed; its provenance is command/output text (the `sekurlsa::pth /ntlm:05ad5572…` line, also in `evidence/ps_attacker_scripts.summary.txt` + `evidence/sysmon_attacker_procs.jsonl`), not a verified binary LSASS structure. dc01 `C:\Temp\rep.txt` leg is redacted in the retained notes (documented only). An earlier note of mine said "not present" — that was an error; corrected | COMPLETED |
| V-13 | `loot.zip` = 2,462,555 B; `lsass.dmp` = 181,334,899 B | `disk_forensics/` | Supported (values internally consistent) | COMPLETED |
| V-14 | Six backup blobs sizes 2493/726/100832/25923/108825/17269; SAS pull 20:00:46–48 | `StorageBlobLogs.jsonl` | Confirmed | COMPLETED |
| V-15 | 51 `runcommands/DELETE`; `activity-log` 4,505 family (3,977 action + 261 del + 259 write + 8 read) | raw | Confirmed | COMPLETED |
| V-16 | Q6 rule counts (esp. `esc1-template-request` 12 vs 13) | `security-alerts.ndjson` | **Corrected** — actual = **13** (raw tally); `Qs_answers.md` §6.1 fixed 12→13 (now also matches `IR_Report.md` §5 which already read 13); table then sums to 965 | COMPLETED |
| V-17 | Correlation rows `C-01…C-35` (sources real + independent; verdict follows) | cross-check vs NF/MF/DF/F | Confirmed — real sources; verdicts follow evidence (29 corroborated / 4 partially / 1 single-source / 1 contradicted); no unsupported verdict | COMPLETED |
| V-18 | Disagreements `D-01…D-10` resolutions | evidence re-read | D-01/D-09 correct; D-03/D-04/D-06/D-10 anti-misattribution hold | COMPLETED |
| V-19 | Coverage counts: 47 streams, 20 triage, 15 machines, 22/22 captures, 11+4 memory, 8 disk | source tree | Supported | COMPLETED |
| V-20 | `IR_Report.md` internal QA defects QA-02/03/04/05 | read-only review of the report | Confirmed (still present) | COMPLETED |
| V-21 | QA-01a/b/c secret-value leakage in `*/supporting/` + false "scrubbed" assurance | filesystem scan | Confirmed (values present) | COMPLETED |
| V-22 | Negative findings (`F19`/`C-16` no persistence; M365 no forwarding) tested absences | re-read evidence | Supported | COMPLETED |
| V-23 | `report.md` vs `IR_Report.md` vs `findings.md` vs `Qs_answers.md` cross-report consistency | diff of shared facts | Inconsistent at several figures (see progress) | COMPLETED |
| V-24 | Correlation/disagreements quality-review "clean" claims vs actual | cross-check | Overstated for secret-scan claims | COMPLETED |

### Phase 11 — Corrections applied in place (this pass)

Every edit below is a *qualification/repair* of an existing statement; no finding, ID or framing was
deleted. Each was re-derived from raw source before editing and passed the §3.4 bias self-audit.

| # | File(s) | Defect (as found) | Correction (evidence) |
|---|---|---|---|
| E-1 | `findings.md` (v1.1 addendum item 3) | called the `SYSTEM`-hive value **19,472,610 B** "a **typo**" for 19,472,384 B | **Reversed the mischaracterisation.** Both figures are valid vantages of the *same* fetch: on-disk/Zeek = 19,472,384 B (DF-46, NF-08), IIS response framing = 19,472,610 B (`evidence/iis_webshell.jsonl`, 20:34:00Z) — exactly the `ntds.dit` 100,663,296/100,663,523 pattern. Addendum reworded to say so. |
| E-2 | `findings.md` F1 | stated the `/admin/Default.aspx` 84,668 burst as plain fact, while `IR_Report.md` §12.2 n.16 calls its attribution **contested** | Added the IIS-vantage figure (21,167) + the *contested attribution* caveat inline. |
| E-3 | `findings.md` F5; `IR_Report.md` F5 & F24; `reporting/IR_Report.md` F5 & F24; `Qs_answers.md` Q3.2; `attack_mapping.md` | labelled **1,646** as "`RUNCOMMAND/ACTION`" | Corrected: in-window = **1,644 `runCommand/action`** (+2 `runCommand/write` = **1,646 runCommand-family**). Raw tally of `AzureActivity.jsonl` (≥18:46Z). Caller IPs 37.27.52.19 1,631 / 135.116.68.125 13. The loose "1,646 RunCommands/actions" mentions are left (correct as operation counts). |
| E-4 | `Qs_answers.md` §6.1 | `mizan-adcs-esc1-template-request` listed as **12** | Corrected to **13** (raw `security-alerts.ndjson` tally); this also reconciles the Q6 table sum to the stated 965 and matches `IR_Report.md` §5 (which already read 13). |

**Not corrected (documented as residual / out-of-scope).** (i) `reporting/internal/qa_report.md` QA-01a/b/c
(credential *values* in `*/supporting/`) is a *handling/redaction* action, not a factual correction —
carried to the report owner. (ii) QA-04/QA-05 are presentational and already noted by QA. (iii) The
`reporting/` vs top-level `IR_Report.md` divergence ("ROE-MIZAN-CHAIN" wording, internal appendix B.1,
~17 lines) is a deliberate audience variant, not an error; only the shared factual figures were aligned.
(iv) `report.md` (superseded briefing) retains "1,646 actions" — acceptable as an operation count, left
unedited to avoid churn. (v) The D-09 `adm.r.cruz` NTLM cross-match (`rep.txt` ↔ web01 memory) was
**re-derived in this pass**: the value **is** present in web01 raw memory (21 ASCII matches; see V-12),
so the cross-check stands — the only caveat is that its presence is command/output text rather than a
verified binary LSASS structure, and the dc01 `rep.txt` value is redacted in the retained notes. (My
first-pass note that the value was "not present" was wrong and is hereby corrected.)

## Objectives Status

| # | Objective | Status |
|---|-----------|--------|
| 1 | Dataset discovery / data stream inventory | COMPLETE |
| 2 | Investigation context / temporal boundaries | COMPLETE |
| 3 | Security alert analysis | COMPLETE (cloud alerting reconstructed from ELK+MDE; source alerts not in release) |
| 4 | Targeted data stream analysis | COMPLETE (ELK + triage + Azure) |
| 5 | Entity-based investigation / correlation | COMPLETE (`entity_inventory.md`) |
| 6 | Master incident timeline | COMPLETE (ELK `[RC]`/`[MDE]` + `[HOST]` + `[AZ]`) |
| 7 | Scope and impact assessment | COMPLETE |
| 8 | MITRE ATT&CK mapping | COMPLETE (incl. cloud table) |
| 9 | Evidence quality and gaps | COMPLETE |
| 10 | Host-triage inventory (20 collections) | COMPLETE |
| 11 | Endpoint-artefact analysis + ELK correlation | COMPLETE |
| 12 | Azure Logs cloud-side analysis + cross-source correlation (Obj 4/7/9/10) | COMPLETE |

## Working Hypotheses (resolved)

- H1 **CONFIRMED** — External actor `37.27.52.19` used the Internet-facing MizanPay KYC upload on `web01`, bypassing extension filtering (`.jpg` wrapping the same hash as `pp.exe`; `.ASHX` accepted), planted web shells in `C:\inetpub\mizanpay\uploads\kyc\CUS-777777\`, and executed as `IIS APPPOOL\MizanPay` (parent `w3wp.exe`).
- H2 **PARTIAL** — Tooling (`mk*.exe`, `Rubeus.exe`, `Certify.exe`, `ps.exe`) was transferred/uploaded through the compromised web host; a `mizanpay_db_*.sql` backup download was not directly isolated in this dataset (SQLi + `COPY FROM PROGRAM` RCE was the DB path instead).
- H3 **CONFIRMED** — Using `svc_settle` (from the k8s `settlement-ad` secret), the actor abused ADCS ESC1 template `MizanVPNUser` on `ca01` to obtain certs incl. `CN=adm.r.cruz` / SAN `adm.r.cruz@mizanchain.com`, then PKINIT to `dc01` (TGT, PreAuthType 16).
- H4 **CONFIRMED** — Certify/Rubeus/mimikatz staged/executed on `dc01` (SYSTEM, parent `powershell -File scriptNN.ps1`); further movement into domain and cloud.
- H5 **SUPERSEDED** — Azure/Entra access was via the `MizanPay-Deploy` service principal (VM Contributor) and the compromised `adm.r.cruz` identity; `cloudadmin` RunCommands at 18:00–18:42 were pre-attack/legitimate.
- H6 **REFINED** — C2/exfil target is `artex.agenticir.si` (=`37.27.52.19`) plus early `135.116.68.125`; the 100 MB `f.ASHX` response is confirmed NTDS.dit collection/exfiltration. (`57.154.201.1`/`151.101.0.223` were not the primary C2.) The actor also had an **explicit upload API** on the C2 (`https://artex.agenticir.si/api/workspace/upload?path=tasks/13/i172/exfil`, `script3`). Edge-reconciled exfil volume ≈ **179 MiB** (AppGW/IIS).

## Completion Criteria

- All 47 streams inventoried (docs, fields, time coverage, relevance, limitations).
- All alerts assessed or explicitly excluded.
- High-value streams searched with documented, reproducible commands.
- Every objective has an explicit status (no silent skips).
- Findings include file, stream, line, doc ID, timestamp, entities, confidence.
- Timeline chronological and validated against originals.
- ATT&CK mapped only from evidence.
- Scope classification avoids claiming unobserved hosts are clean.
- Gaps and unanswered questions documented.
- Planning files current.

## Errors Encountered

| Error | Attempt | Resolution |
|-------|---------|------------|
| Discovery script initially read `@timestamp` at outer export level | 1 | Fixed to read `_source.@timestamp`; rerun succeeded |
| Initial IIS jq used flat `url.path` key | 1 | Corrected to nested `.url.path` |
| Full-file rg over three huge streams took ~2m45s | 1 | Continue with targeted timestamp-prefix rg and derived caches |
| RunCommand 4104 extractor returned empty script bodies | 1 | Read `powershell.file.script_block_text` / `message` (not empty `winlog.event_data.ScriptBlockText`) |
| Playbook generator `SyntaxError: EOL while scanning string literal` | 1 | Escaped backticks/quotes inside RULES pattern strings; reran |
| Egress C2 SNI appeared missing | 1 | SNI quotes are JSON-escaped within `message`; adjusted regex |
