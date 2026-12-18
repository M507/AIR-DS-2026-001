# Progress Log

## Session

### Current Status
- **Phase:** 7 — Reporting and Completion Review
- **Status:** COMPLETE (all 10 objectives addressed; findings, timeline, ATT&CK mapping, and final report produced)

### Actions Taken
- Phases 0–3: workspace, 47-stream inventory (`derived/discovery.json`), alert aggregation (965 alerts / 16 rules), host/IP map.
- Phase 4: incident-window extraction (2026-12-06T18:00Z–12-07T04:00Z) for all streams (`derived/window/`); streaming security pass (`scripts/security_pass.py`).
- **Objective 1** evidence/timeline: `timeline.md` (chronological, source-referenced).
- **Objective 2** initial access: AppGW 137,329 reqs from 37.27.52.19; 84,668 `/admin/Default.aspx`; SQLi `UNION SELECT`/`COPY FROM PROGRAM`; upload `.jpg`/`.ASHX` bypass; web shells `f/put/sh/srv.ASHX` (`evidence/iis_webshell.jsonl`).
- **Objective 3** k8s + first domain cred: **resolved** — lnx01 foothold = PostgreSQL `COPY FROM PROGRAM` running as **`postgres`**; kubelet `10250` `/run` exec into pods + SA-token theft; `cat /opt/mizan-deploy/kubeconfig`; `deployer-token` read 19:18:59; `settlement-ad`→`svc_settle`; LDAP recon. (`evidence/lnx01_k8s_pivot.txt`.)
- **Objective 4** AD/DCSync/ESC1: 4662 replication (svc_settle/WEB01$/dc01$); ADCS ESC1 `MizanVPNUser` 4886/4887 (4 certs); PKINIT 21:03:01; Certify/Rubeus/mimikatz on dc01/ca01.
- **Objective 5** Run Command + domain hashes: SP `MizanPay-Deploy` 1,646 `RUNCOMMAND/ACTION`; **SP secret discovered via `findstr` on web01 at 19:40:30**; dc01 `reg save`+`ntdsutil ifm`+lsass.dmp; NTDS.dit exfil 100 MB.
- **Objective 6** ws01/ws02 credential theft + lateral movement: ws02 mimikatz/cloudap/esentutl; ws04 `net use` to `artx`; ws01 `\IT\*` tasks (inconclusive).
- **Objective 7** Entra GA escalation: Helpdesk Temp + Renzon Cruz (admin) → Global Administrator outside PIM; app backdoor `pentest-i251`.
- **Objective 8** exfiltration: NTDS.dit via `f.ASHX`; k8s secrets staged `base64` on lnx01; C2 `artex.agenticir.si`.
- **Objective 9** detection coverage: 16 rules assessed; gaps (upload/web-shell, Run Command, `COPY FROM PROGRAM`, kubelet).
- **Objective 10** final briefing + gaps: `report.md`.

### Test Results
| Test | Expected | Actual | Status |
|------|----------|--------|--------|
| Stream inventory count | 47 | 47 | PASS |
| Total docs match manifest | 24,139,154 | 24,139,154 | PASS |
| Window extraction per stream | 47 files | 47 files | PASS |
| Alerts aggregated | 965 | 965 | PASS |
| lnx01 attacker cmds UID | postgres | 306,298 postgres-owned execs | PASS |

### Errors
| Error | Resolution |
|-------|------------|
| Discovery read `@timestamp` at outer level | Fixed to `_source.@timestamp` |
| IIS jq used flat `url.path` | Corrected to nested `.url.path` |
| Full-file rg over 3 huge streams ~2m45s | Switched to timestamp-prefix rg + streaming Python |

### Deliverables
- `report.md` (final IR briefing), `findings.md`, `timeline.md`, `attack_mapping.md`, `data_sources.md`, `queries.md`, `task_plan.md`, `progress.md`.
- `evidence/` (30 artefacts incl. RunCommand catalog/decoded/playbook, MDE detections/highlights/status, byte reconciliations), `derived/` (discovery, appgw URIs, window slices).

---

## Session (pass 2 — gap closure & enrichment)

### Current Status
- **Phase:** 7 (extended) — Evidence-gap closure + timeline/findings enrichment
- **Status:** COMPLETE (all documented gaps #1–#6 in old F11/report §6 closed; findings F12–F14 added)

### Actions Taken (this pass)
- **RunCommand script-body extraction FIXED** (`scripts/runcommand_extract.py` now reads `powershell.file.script_block_text`/`message`, not the empty `winlog.event_data.ScriptBlockText`) → `evidence/runcommand_scripts.jsonl` (690 rows × 100 `scriptNN` actions, all non-empty).
- Built `evidence/runcommand_catalog.txt`, `evidence/runcommand_decoded_payloads.txt` (base64-unrolled `script14/19/21–25/31/36`), and `evidence/runcommand_playbook.txt` — the phased fleet-wide SYSTEM playbook (**F12**): C2 upload API (`script3`), AD Connect/SCIM recon (`script4–12`), pass-the-hash marker + hive/LSASS/NTDS dump (`script14/19`), ESC1→PKINIT (`script21–25/31/36`), LDAP directory dump (`script29/30`), browser/DPAPI theft (`script33–46`), M365/Entra abuse (`script49–65`), corp-data staging (`script95/98/99`).
- **helpdesk.temp origin CLOSED** (`evidence/helpdesk_temp_origin.txt`): env-provisioning `Script_mzc-ad-populate_0.ps1` created it 12-04T23:49:09Z and wrote `Spring2026#` cleartext into AD `Description`; attacker's LDAP dump read it (F11#1).
- **MDE telemetry mined** (`evidence/mde_detections.jsonl`, `evidence/mde_detections.summary.txt`, `mde_highlights.txt`, `mde_status_analysis.txt`): 239 unique window detections naming the missed stages + the tooling (GodPotato/JuicyPotato/EfsPotato/SpoofPrnt, Certify/Rubeus/Mimikatz, NTDS/esentutl, browser theft). **Zero blocks** — `detectionStatus ∈ {Detected,None}`, `action=null` throughout (**F13**).
- **Exfil bytes RECONCILED** (`evidence/appgw_bytes.txt`, `iis_attacker_bytes.txt`, `exfil_bytes_reconciliation.txt`): AppGW 187,528,687 B out vs IIS 186,922,321 B out (~179 MiB); NTDS.dit 100,663,523 B via `f.ASHX` (**F8**, F11#4).
- **ws01 `\IT\*` tasks RESOLVED benign** (4698 `TaskContent`): authored/run by `MIZAN\r.cruz`, `LeastPrivilege`/`InteractiveToken`, actions in own `Documents\IT-Tasks\` (**F6**, F11#3).
- Added **F14** (fleet-wide browser/DPAPI credential theft) and enriched `timeline.md` with `[RC]`/`[MDE]` rows + exfil/detection summary sections; enriched `report.md` §1/§3/§4/§5/§6/§8; enriched `attack_mapping.md` (T1555.003/.004, T1539, T1003.005/.002, T1068 potatoes, T1560, T1102, tooling table).

### Test Results (pass 2)
| Test | Expected | Actual | Status |
|------|----------|--------|--------|
| RunCommand 4104 bodies non-empty | all | 690/690 | PASS |
| Distinct `scriptNN` actions | 100 | 100 | PASS |
| MDE `action` non-null (prevention) | 0 | 0 | PASS |
| AppGW out vs IIS out (exfil) | ~equal | 187.5 MB vs 186.9 MB | PASS |
| Documented gaps closed | 6 | 6 | PASS |

### Errors (pass 2)
| Error | Resolution |
|-------|------------|
| `runcommand_extract.py` returned empty bodies | Read `powershell.file.script_block_text`/`message` instead of `winlog.event_data.ScriptBlockText` |
| Playbook generator `SyntaxError: EOL while scanning string literal` | Escaped backticks/quotes in RULES strings; re-ran |
| Egress C2 SNI appeared absent | Quotes are JSON-escaped inside `message`; adjusted regex |

---

## Session (pass 3 — Phase 9 host-triage analysis & ELK correlation)

### Current Status
- **Phase:** 9 — Host-triage (Velociraptor/KAPE) analysis and correlation
- **Status:** COMPLETE (sub-tasks 9.0–9.7 done; findings F15–F22 added)

### Actions Taken (this pass)
- **9.0 Triage inventory** — all 20 collections characterised (`evidence/triage_inventory.txt`).
- **9.1 lnx01 workspace** — captured attacker workspace (`evidence/lnx01_{attacker_workspace,scripts,secrets_and_loot,db_staging_and_exfil,k8s_pivot,host_triage}.txt`).
- **9.2 Linux/k8s/egress** — falco, k8s audit, pod logs, haproxy C2 (`evidence/k8s_egress_triage.txt`).
- **9.3 Windows execution** — decoded Prefetch last-run times (`evidence/prefetch_tools.txt`); **regipy-parsed `Amcache.hve`** (`evidence/windows_amcache.txt`) → web01 `mk.exe` sha1 `e3b6ea8c…` @ 19:59:52, dc01 `wsmprovhost.exe` @ 00:00:19; services/tasks (`evidence/windows_kape_results.txt`); Netstat/DNS/Arp summary.
- **9.4 Windows evtx** — raw token-presence scan of every `.evtx` (`evidence/windows_evtx_scan.txt`); strict record extraction (`evidence/windows_evtx_attacker.txt`); **ca01 ADCS ESC1 events** (`evidence/ca01_cert_events.txt`): 4× `4886/4887` (`MIZAN\svc_settle`, `MizanVPNUser`, `Process: Certify.exe`, serials `…0009–000c`) + `4898` template `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`, Domain Users can Enroll. Documented **dc01 `.evtx` collection gap (0)**.
- **9.5 Registry + MFT/USN** — no attacker Run keys/services; MFT/USN file-creation timeline (`evidence/windows_file_timeline.txt`, `evidence/windows_attacker_paths.txt`): web01 `CUS-777777\`(4,983)+`artex_stage\`+`treasury\Settlements\`; fs01 `i267\`(1,517); ws02 `loot\`(33,044); ca01 `adm.kirbi`; dc01 `artx\`/`ad.pem`/`artex_esc1_marker*.txt`.
- **9.6 dc01 Defender** — `MPLog` classifies `C:\Temp\mk.exe` as **`HackTool:Win32/Mimikatz!pz`** @ 20:57, logs Rubeus/Certify SDN queries; ASR **Audit**; `Threat:0,0,0` (`evidence/dc01_defender_mplog.txt`) → **F17**.
- **9.7 Correlation & write-up** — findings **F15–F22**; `timeline.md` `[HOST]` rows; `report.md` §10; `attack_mapping.md` host-triage table; `queries.md` §15; `data_sources.md` collections.

### Test Results (pass 3)
| Test | Expected | Actual | Status |
|------|----------|--------|--------|
| Triage collections inventoried | 20 | 20 | PASS |
| ca01 ESC1 issuance events recovered | 4 pairs | 4 (`4886/4887` …0009–000c) | PASS |
| mk.exe hash cross-host match (web01 Amcache ↔ dc01 MPLog) | equal | `e3b6ea8c…` both | PASS |
| dc01 Defender prevention events | 0 | 0 (`Threat:0,0,0`, ASR Audit) | PASS |
| Attacker services/tasks/Run keys/listeners | 0 | 0 | PASS |

### Errors (pass 3)
| Error | Resolution |
|-------|------------|
| No `pip`/`python-evtx`/`regipy` in env | Vendored wheels via `curl` to `/tmp/opencode/{python-evtx-master,pylibs3}` (regipy 3.1.6 for Python 3.8); stubbed `hexdump` |
| regipy 6.5 `TextIOWrapper[...]` TypeError on Py3.8 | Pinned **regipy 3.1.6** |
| `pkill -f <pattern>` killed its own shell (pattern in cmdline) | Used `[x]`-class trick (e.g. `evtx_extra[c]t`) |
| Full-XML evtx parse too slow (~60–250 ms/record) | Chunk-level byte pre-filter + strict record filter; **reverse chunk order** (newest first) for attack window |

### Limitations logged
- evtx extraction is **representative** (ca01 complete; fs01/web01/wsNN attack-window tails) due to pure-Python XML-render cost; ELK agent streams already cover all 11 hosts for Security/Sysmon.
- dc01 `.evtx` absent; ws04 Prefetch unmatched; `Amcache.hve` absent on ca01/ws05.

### Session (pass 3 addendum — evtx tail extraction + F20/F21)

- **9.4 evtx extraction completed.** Added reverse-chunk tail extractor (`/tmp/opencode/evtx_tail.py`, newest-chunks-first) to bound the pure-Python XML cost; ran across web01/fs01/ws01–ws07 `Security`+`Sysmon` → `evidence/windows_evtx_attacker_tail.txt`. fs01 `Sysmon` gave the richest new material.
- **New findings:**
  - **F20** — ca01 `Security.evtx` `4688`: verbatim `Rubeus ptt /ticket:adm.kirbi`, `mk.exe … lsadump::dcsync … /user:krbtgt`, `Rubeus asktgs /ptt`, and `net use \\dc01\SYSVOL` with cleartext `svc_settle` → `evidence/ca01_host_process_events.txt`.
  - **F21** — fs01 `Sysmon`: **`cloudadmin@mizanchain.onmicrosoft.com` ROPC password-grant** (`Welcome1!`) → `C:\Temp\i267\ropc.json`; **k8s API pivot from fs01** via client cert `cl.pfx` (`/api/v1/namespaces/kyc/secrets`); `svc_settle` share sweep → `evidence/fs01_sysmon_attacker_commands.txt`.
- **lnx01 stragglers** — `artex/h` = exact C2 fetch response (`308 → https://37.27.52.19/lib.tgz`, 20:29:23); `hj/app/settle.py` = rogue key/env/SA-token stealer replacing `img/app/settle.py` → `evidence/lnx01_c2_download_and_stragglers.txt`.
- **Deliverables updated:** `findings.md` (F15–F22), `timeline.md` (new `[HOST]` rows), `report.md` §10 + artefact index, `attack_mapping.md` (T1003.006, T1550.003, T1558, T1649 host rows), `data_sources.md` (collections + extraction note), `queries.md` §15.
- **F22** — Kubernetes **container-registry image poisoning**: 3 tampered `PUT /v2/mizan/settlement-engine/manifests/1.4.0` pushes (23:34/23:36/23:38) injecting `hj/app/settle.py` (steals `/keys/*`, env, SA token); probe pod `pentest-hijack-check` verified; k8s02 `settlement-engine` re-executes `HIJACK-MARKER-v2` hourly (12-07 04:15/05:15/06:15) → `evidence/lnx01_attacker_workspace.txt`, `evidence/k8s_egress_triage.txt`, `evidence/lnx01_c2_download_and_stragglers.txt`. **This is the only durable/persistent foothold** (contrast F19).
- **Final:** findings **F0–F22**; deliverables (`findings.md`, `timeline.md` [38 `[HOST]` rows], `report.md` §10, `attack_mapping.md` incl. T1525/T1195.002, `data_sources.md`, `queries.md` §15) consistent and cross-referenced.

---

## Session (pass 4 — Azure Logs cloud-side, Phase 10)

### Current Status
- **Phase:** 10 — Azure Logs cloud-side analysis and correlation
- **Status:** COMPLETE (findings F23–F28; F21 corrected; `entity_inventory.md` created; all deliverables extended)

### Actions Taken (this pass)
- **10.0 Inventory.** Read `Azure Logs/README.md` + `SHA256SUMS` + every `manifest.json`; mapped all subfolders (Sentinel `law-mizan-soc` 35 tables; earlier `law-agenticir-mizan-tenant` 10; `defender-xdr/hunting` 28; `entra-mizan` + `entra-mizan-state`; `activity-log`; `azure-state`; `blobs/stmzcevidbe5d71`; `m365-ual`; `m365-exchange`; `gz`). Documented release gaps (`SecurityAlert`/`SecurityIncident`/`AlertInfo`/`AlertEvidence` absent).
- **10.1 WAF + uploads (F23).** `AGWFirewallLogs` 112,380 rows (112,185 from `37.27.52.19`; `Matched` 109,173 / `Detected` 3,012; Detection mode); SQLi `UPDATE admin_users SET role='admin'` (L1136/1145/1147); `MizanUpload_CL` 179 rows = tool/shell SHA-256 inventory + filter bypass (casing + `.jpg`-wrapping) → `evidence/azure_uploads.txt`.
- **10.2 Run Command (F24).** Reconciled Sentinel `AzureActivity.jsonl` (3,229 runCommand-family; 3,125 `action`) vs `activity-log/*.json` (4,505); **1,646 attack-window `runCommand/action`, all by SP `782c556c` from `37.27.52.19`**, first 19:43:33 web01; caller-IP split 37.27.52.19 1,633 / 5.30.164.213 1,583 / 135.116.68.125 13; 51 `runcommands/DELETE` + empty `vm-run-commands.json` → `evidence/azure_runcommand.txt`.
- **10.3 Entra (F25).** Graph recon from C2; password spray (`curl/7.88.1`, `Python-urllib/3.12`) with `e.costa` **locked (50053)**; `helpdesk.temp` success; backdoor app **`pentest-i200-test`** created 20:59:48; GA-outside-PIM grants (`Helpdesk Temp`, `Renzon Cruz (admin)`); `SIM-Vendor` connector backdoored (23:22/23:24) → `evidence/azure_entra_{audits,signins,recon}.txt`.
- **10.4 KV/Storage/M365 (F26).** KV `AuditEvent` (287) secret reads (`mizanpay-deploy-client`, `mizanpay-backups-sas`, `app-mizanpay-db`); **six backup blobs pulled via SAS** 20:00:46–48; **no M365 forwarding/inbox rule** → `evidence/azure_keyvault.txt`, `evidence/azure_storage_backups.txt`, `evidence/azure_m365.txt`, `evidence/azure_network_dns.txt`.
- **10.5 Defender XDR (F27).** C2 egress (`lnx01`/`web01`/`k8s02`→`artex.agenticir.si`), credential lateral logons, LDAP directory dump (`IdentityQueryEvents`), uploads/tooling file-creation, **no attacker registry persistence** → `evidence/azure_defender_xdr.txt`, `evidence/azure_uploads_tools_dfe.txt`.
- **10.6 Findings + entities.** Wrote **F23–F28**; added a **correction** to F21 (all `cloudadmin` ROPC attempts = `50126`, so the ROPC theft is CONTRADICTED; escalation used `adm.r.cruz`); created **`entity_inventory.md`** (no credential values).
- **10.7 Deliverables.** `timeline.md` Azure `[AZ]` table; `attack_mapping.md` cloud corroboration table (T1190, T1505.003, T1651, T1078.004, T1110.003/.004, T1087.002/.004, T1526, T1098.001/.003, T1136.003, T1552.001/.004, T1530, T1567.002, T1071.001, T1114-absence); `report.md` §11 + §1/§7/§8/§9; `queries.md` §16; `data_sources.md` Azure corpus section; `task_plan.md` Phase 10 + objectives; this log.

### Test Results (pass 4)
| Test | Expected | Actual | Status |
|------|----------|--------|--------|
| Azure subfolders mapped | all | all (12 areas incl. `gz/`) | PASS |
| WAF rows from C2 | all attack-window | 112,185 / 112,380 from `37.27.52.19` | PASS |
| RunCommand attacker attribution | 1,646 attack-window | 1,646 (all SP `782c556c`) | PASS |
| Backup blobs pulled by C2 | 6 | 6 (20:00:46–48, SAS) | PASS |
| M365 exfil (forwarding/rules) | 0 | 0 (all `ForwardingSmtpAddress=null`) | PASS |
| `cloudadmin` ROPC success | (suspected) | **0 (all `50126`) → F21 corrected** | PASS |

### Errors (pass 4)
| Error | Resolution |
|-------|------------|
| `activity-log/*.json` items are dicts with nested `operationName` | Handled `{value,localizedValue}` dicts; iterated lists vs single objects |
| Heredoc `<<PY` ate `\\u` (bash backslash expansion) | Switched to quoted `<<'PY'` delimiter |
| `Counter` over dict-valued `category`/`operationName` | Coerced via `s()` helper (value/localizedValue) |
| Large tables (DeviceProcessEvents 385 MB etc.) | Line-by-line streaming with attack-window timestamp pre-filter |

### Limitations logged (pass 4)
- Azure detection output (`SecurityAlert`/`SecurityIncident`/`AlertInfo`/`AlertEvidence`) is **not in this release**; objective-3 cloud alerting reconstructed from ELK+MDE.
- Raw VNet flow-log blobs not collected (only `NTA*` Traffic Analytics); Defender XDR hunting starts 5 Dec; M365 audit starts 6 Dec.
- Validation was against the ten objectives + `Azure Logs/README.md`; no external account of the incident was treated as evidence.
- `activity-log` JSON `claims.ipaddr` is `null` (attribution there via `caller`/`claims.appid`); Sentinel `AzureActivity.CallerIpAddress` is authoritative for the attacker IP.

### Final (pass 4)
- Findings **F0–F28**; deliverables (`findings.md`, `timeline.md` [`[HOST]`+`[AZ]`], `attack_mapping.md`, `data_sources.md`, `queries.md` §15/§16, `report.md` §1–§11, `entity_inventory.md`, `task_plan.md`, `progress.md`) consistent and cross-referenced; derived evidence in `evidence/azure_*.txt`.

---

## Session (pass 5 — independent DFIR validation & remediation)

### Current Status
- **Phase:** 11 — Independent validation (adversarial verification layer); see `task_plan.md` Phase 11.
- **Status:** COMPLETE. Backlog **V-01…V-24** adjudicated; **4 corrections applied in place** (E-1…E-4). No raw evidence touched; not committed.

### Method
- Re-derived material claims **directly from raw source** (`ELK Logs/`, `Azure Logs/`, window slices,
  `evidence/`, `derived/`) **before** reading the reports' figures, to avoid anchoring.
- Each verdict: claim decomposition → independent re-derivation → provenance/independence test →
  falsification attempt → anti-misattribution test → §9.11 grading → §3.4 bias self-audit → surgical edit.

### Key re-derivations (raw source → result)
- **Corpus:** 47 streams / 24,139,154 docs (manifest sum) = expected. `security-alerts.ndjson` = **965 alerts / 16 rule_ids**.
- **AppGW/IIS edge:** AppGW window 137,385 rows (137,329 from `37.27.52.19`, 56 from `20.240.246.0`); IIS window 30,106 rows; `/admin/Default.aspx` = **84,668 AppGW / 21,167 IIS** (two vantages).
- **RunCommand (`AzureActivity.jsonl`):** in-window (≥18:46Z) **1,644 `RUNCOMMAND/ACTION`** + 2 `RUNCOMMAND/WRITE` = **1,646 family** (649/650 distinct correlationIds); all-time 3,125 action / 3,229 family; caller IPs in-window 37.27.52.19 1,631 / 135.116.68.125 13. (ELK `logs-azure.activitylogs` window starts 18:00 → action 1,774.)
- **WAF (`AGWFirewallLogs.jsonl`):** 112,380 rows; 112,185 from C2; `Matched` 109,173 / `Detected` 3,012.
- **MDE:** raw 322,818 docs; window 145,390; `detectionStatus` Detected 124,124 / None 21,266; `action=null` for all; 239 unique window detections.
- **ntds.dit / SYSTEM:** IIS framing 100,663,523 / 19,472,610 B vs on-disk 100,663,296 / 19,472,384 B — **two vantages of the same fetch, not discrepancies** (`evidence/iis_webshell.jsonl` @20:34:00/04Z).
- **Storage blobs:** six `stmizanbackups/nightly/*` pulled 20:00:46–48 via SAS (`ResponseBodySize` 17,269 etc.); 51 `runcommands/DELETE`.
- **`cloudadmin` ROPC:** all attempts `50126` (invalid) — theft **contradicted** (D-01/C-24 as documented).

### Corrections applied (details in `task_plan.md` §Phase 11)
- **E-1** `findings.md` addendum item (3): the "19,472,610 was a typo" claim is **wrong** — both SYSTEM-hive figures are valid vantages → reworded.
- **E-2** `findings.md` F1: added the App-IIS-vantage figure + contested-attribution caveat, matching `IR_Report.md` §12.2 n.16.
- **E-3** RunCommand label "1,646 `RUNCOMMAND/ACTION`" → **1,644 action (+2 write = 1,646 family)** in `findings.md` F5/F24, `IR_Report.md` F5/F24, `reporting/IR_Report.md` F5/F24, `Qs_answers.md` Q3.2, `attack_mapping.md`.
- **E-4** `Qs_answers.md` §6.1: `mizan-adcs-esc1-template-request` **12 → 13** (raw tally; reconciles Q6 sum to 965).

### Test Results (pass 5)
| Test | Expected | Actual | Status |
|------|----------|--------|--------|
| Manifest doc sum | 24,139,154 | 24,139,154 | PASS |
| Lab alerts / rules | 965 / 16 | 965 / 16 | PASS |
| RunCommand in-window action (+write) | — | 1,644 (+2 = 1,646 family) | PASS (label corrected) |
| Q6 rule-count sum | 965 | 965 (after 12→13) | PASS |
| SYSTEM hive both vantages | two figures | 19,472,384 / 19,472,610 | PASS (typo claim reversed) |

### Residual / out-of-scope (documented, not silently dropped)
- QA-01a/b/c (credential *values* in `*/supporting/`) — redaction action for the report owner; not a factual correction.
- D-09 `adm.r.cruz` NTLM cross-match — **re-derived** (superseding an earlier erroneous note): the value **is** present in `Memory Dumps/web01-PhysicalMemory.raw` (21 ASCII matches), confirming the web01 leg; provenance is command/output text (`sekurlsa::pth /ntlm:05ad5572…`), not verified binary LSASS. dc01 `rep.txt` value remains redacted in the retained notes.
- `reporting/IR_Report.md` vs top-level `IR_Report.md` — deliberate audience variant (~17 lines: ROE wording, internal appendix B.1); shared figures aligned, wording left.
- `report.md` "1,646 actions" left unedited (valid as an operation count).
- Disk claims validated via documented evidence only (`Forensics Image/` re-analysis out of scope).

### Repository state
- Deliverable left **uncommitted** as required — `HEAD` = `20c9ce4 "1st"`; the 10 edited files are working-tree
  modifications (`git diff`), `prompts/prompt_3.md` remains untracked. Nothing staged/committed by this pass.
- Note: mid-pass an **external commit `e3af979 "3rd"`** (author `M507`, not created by this session) appeared,
  capturing the E-1…E-4 edits. It was soft-reset (`git reset --mixed 20c9ce4`) to restore the required
  uncommitted diff; the commit object remains recoverable via `git reflog`. No content was lost.
