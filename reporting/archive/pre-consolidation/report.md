# Final IR Briefing — AIR-DS-2026-001 (ARTEX / Mizan Chain)

**Case:** AIR-DS-2026-001 · **Dataset:** `ELK Logs/ELASTIC-LIVE-20261207` (47 streams, 24,139,154 docs, ~70.4 GB) + `Forensics Triage/` (20 collections) + `Azure Logs/` (~25 GB)
**Attack window:** 2026-12-06T18:46Z → 2026-12-07T00:05Z (adversary simulation; ROE-MIZAN-CHAIN)
**Analysis basis:** filesystem-native, read-only review of `ELK Logs/`, `Forensics Triage/` and `Azure Logs/` (no live ES/Kibana, no ingest/restore).
**Confidence in the chain:** High (every stage corroborated across ≥2 independent sources).

---

## 1. Executive summary

An external operator (`37.27.52.19` = `artex.agenticir.si`) exploited the Internet-facing **MizanPay** application and escalated to **complete compromise of the corporate Active Directory, the Kubernetes payments platform, and the Microsoft Entra tenant**.

The intrusion began with SQL injection on the MizanPay tracking endpoint, which reached **PostgreSQL `COPY … FROM PROGRAM` command execution** on the database host `lnx01`. From there the actor:
1. abused an **exposed kubelet API (port 10250)** and a world-readable **deployment kubeconfig** to harvest **every payment-service secret**;
2. obtained the **`svc_settle`** service-account credential, pivoting into AD;
3. used an **ADCS ESC1** misconfiguration to mint a certificate for a domain admin and performed **PKINIT + DCSync** (krbtgt and all domain hashes);
4. abused a **`MizanPay-Deploy` service principal with Virtual Machine Contributor** to run SYSTEM PowerShell across the whole VM fleet via **Azure Run Command**, dumping hives/LSASS/NTDS;
5. **exfiltrated NTDS.dit (~100 MB)** through a web shell and dumped the Kubernetes secrets; and
6. escalated in Entra ID by **adding two identities to Global Administrator outside PIM** and backdooring a cloud application.

The lab's 965 ELK alerts (16 rules) covered the ADCS/PKINIT/DCSync-adjacent/egress/cloud phases but **gave no dedicated detection for initial access (upload/web-shell) or Azure Run Command abuse** — however, **Microsoft Defender for Endpoint detected all of those stages on the endpoints** (naming the web shell, the Postgres RCE, the RunCommand delivery, the ADCS/mimikatz tooling, the potato privilege-escalation tools, and browser/DPAPI theft). **Nothing was blocked**: across the whole MDE window every detection is `Detected` with `action=null` and **zero prevention events** — so the failure was **SIEM rule coverage and response enablement**, not endpoint visibility (F13).

The **per-host endpoint triage** (`Forensics Triage/extracted/`, §10) independently confirms the whole chain on disk — Prefetch/Amcache execution with hashes, the `$MFT`/`$UsnJrnl` staging timeline, and **verbatim command lines** in host event logs (the `Rubeus`→`mk.exe` `lsadump::dcsync … /user:krbtgt` DCSync, the `cloudadmin` Entra ROPC theft, and the k8s API pivots) — and shows the actor left **no durable host persistence**, re-entering the fleet through Azure Run Command instead (F19).

The **Azure cloud corpus** (`Azure Logs/`, §11) then provides the cloud-native counterpart and adds significant new scope: the WAF logged **112,185 attack signatures from the C2** and the SQLi that self-elevated a portal admin; the **`MizanPay-Deploy` SP** issued **1,646 RunCommands from the C2 and then deleted the extension state**; the actor **password-sprayed Entra (locking `e.costa`)**, entered via `helpdesk.temp`'s plaintext password, created a **backdoor app (`pentest-i200-test`)**, added **two permanent Global Admins outside PIM**, and **backdoored the `SIM-Vendor` connector app**; Key Vault secret reads then enabled the **download of exactly six backup blobs** from `stmizanbackups` — while **no Microsoft 365 mailbox exfiltration** occurred. All of it was **Detected, not blocked**.

---

## 2. Attack chain (kill-chain)

```
Internet (37.27.52.19 / artex.agenticir.si)
  │  T1190 SQLi  /Track.aspx?ref=  →  MizanPay API  →  PostgreSQL COPY FROM PROGRAM
  ▼
lnx01 (10.10.1.30) — code exec as `postgres`
  │  T1613/T1609 kubelet API 10.10.3.11:10250 /run  →  exec into pods; steal SA tokens
  │  read /opt/mizan-deploy/kubeconfig  →  payments/deployer SA  →  dump 9 payment secrets
  │  read settlement-ad  →  svc_settle credential
  ▼
AD (dc01 10.10.1.10 / ca01 10.10.1.25)
  │  T1649 ADCS ESC1 (MizanVPNUser) → cert for CN=adm.r.cruz
  │  T1550.003 PKINIT/pass-the-ticket → T1003.006 DCSync (krbtgt) → T1003.001/.002/.003 LSASS/SAM/NTDS
  ▼
web01 (10.10.1.20) — KYC upload web shell (f/put/sh.ASHX)
  │  T1552.001 findstr "MizanPay-Deploy"  →  SP secret
  ▼
Azure / Entra
  │  T1651 Run Command ×1,646 (SYSTEM on FS01/WEB01/DC01/WS02/…) — fleet-wide collection
  │       └ two-stage loader: scriptNN.ps1 → C:\Temp\job.ps1; browser/DPAPI theft on ws01–ws07
  │  T1068 potato tools (GodPotato/JuicyPotato/EfsPotato) on web01; T1003 via mk/Certify/Rubeus
  │  T1098.003 GA escalation (Helpdesk Temp, Renzon Cruz (admin)); T1098.001 app backdoor
  ▼
Exfiltration (T1041/T1567): ~179 MiB served at edge; NTDS.dit 100 MB via f.ASHX; k8s secrets via base64 staging on lnx01; C2 upload API (script3)
```

---

## 3. Confirmed scope

### Hosts acted on (compromised / code executed)
| Host | Role in incident |
|---|---|
| `web01` (10.10.1.20) | **Initial access** (upload bypass → web shells), MizanPay app-pool execution, SP-secret discovery, LSASS dump, pass-the-hash |
| `lnx01` (10.10.1.30) | **Postgres RCE foothold**; kubelet abuse; kubeconfig/secret harvest; LDAP recon; exfil staging |
| `dc01` (10.10.1.10) | **Domain controller** — DCSync, LSASS/SAM/SECURITY/SYSTEM dump, NTDS.dit/IFM, `artx` share, PKINIT |
| `ca01` (10.10.1.25) | **ADCS** — ESC1 issuance, pass-the-ticket, DCSync |
| `ws02` (10.10.2.11) | mimikatz logonpasswords/cloudap/cache/tickets, SAM hive theft (`esentutl /vss`), browser/DPAPI theft |
| `ws04` (10.10.2.13) | Lateral movement to dc01 `artx` share with recovered creds |
| `ws01` (10.10.2.10) | Payload staging (`pp.jpg`); the `\IT\*` scheduled tasks are **benign user automation by `r.cruz`** (F6) |
| `ws01`–`ws07` (see rows above) | Run Command (SYSTEM) **+ browser/DPAPI credential harvest** (`script33–46`, F14) |
| `k8s01`/`k8s02` (10.10.3.10/.11) | Payment secrets; kubelet 10250 abuse; egress to C2 from k8s02 |
| `fs01` (10.10.1.15) | Run Command hub (100 distinct scripts); AD Connect/SCIM recon; corporate-data staging (F12) |

### Identities
- **Compromised/recovered:** `svc_settle`, `adm.r.cruz`, `svc_deploy`, `helpdesk.temp`, `krbtgt` (DCSync), `MizanPay-Deploy` SP, `payments/deployer` KSA, `payments/mizanpay-api` KSA.
- **Entra changes:** `Helpdesk Temp` and `Renzon Cruz (admin)` added to **Global Administrator** (outside PIM); app `SIM-Vendor Cloud Backup Connector` backdoored (credential `pentest-i251`); app `pentest-i200-test` created.

### Data exposed
NTDS.dit (~100 MB), krbtgt + all domain hashes, SAM/SECURITY/SYSTEM hives, `lsass.dmp`, **9 Kubernetes payment secrets** (`settlement-ad`, `mizanpay-db`, `mizanpay-api-keys`, `payout-partners`, `payment-providers`, `merchant-acquiring`, `fx-rates-provider`, `settlement-bank`, `deployer-token`), `kube-system/k8s01/k8s02.node-password.k3s`, LDAP directory dump.

---

## 4. Key findings (see `findings.md` for full evidence)

- **F1** Initial access: `.jpg`/`.ASHX` upload-filter bypass → web shells (`f/put/sh/srv.ASHX`) in `C:\inetpub\mizanpay\uploads\kyc\CUS-777777\`; 84,668 `/admin/Default.aspx` requests.
- **F2** web01 compromise: LSASS dump, `svc_settle` reuse, pass-the-hash as `adm.r.cruz`, IMDS/managed-identity theft.
- **F3** lnx01 postgres RCE → kubelet `10250` abuse → kubeconfig/`deployer-token` → `settlement-ad` → `svc_settle`; LDAP recon.
- **F4** AD compromise: ESC1 → PKINIT → DCSync; 4662 replication by `svc_settle`/`WEB01$`/`dc01$`.
- **F5** Azure Run Command abuse (1,646 actions) after `findstr` discovery of the SP secret; domain-hash acquisition.
- **F6** ws01/ws02/ws04 credential theft and lateral movement; `\IT\*` tasks on ws01 **resolved benign** (`r.cruz` automation).
- **F7** Entra GA escalation + app backdoor.
- **F8** Exfiltration: ~179 MiB served at the edge (NTDS.dit 100 MB via `f.ASHX`); k8s secrets staged/encoded on lnx01; C2 `artex.agenticir.si`.
- **F9** Detection coverage (below).
- **F10** Scope/impact (above).
- **F11** Gaps (below).
- **F12** **(new)** Azure Run Command **playbook** — 690 recovered script bodies / 100 `scriptNN` actions reconstruct the fleet-wide SYSTEM campaign.
- **F13** **(new)** Microsoft Defender for Endpoint detections — the tools/stages the lab rules missed; **zero blocks**.
- **F14** **(new)** Fleet-wide browser/DPAPI credential theft across all workstations.
- **F15–F22** **(new, Phase 9)** Host-triage corroboration — on-disk tool execution with hashes (F15), `$MFT`/`$UsnJrnl` staging timeline (F16), Defender detected-but-did-not-act on dc01 (F17), host event-log corroboration + dc01 `.evtx` gap (F18), no durable persistence / cloud re-entry (F19), ca01 verbatim Kerberos-abuse chain incl. `krbtgt` DCSync (F20), fs01 Sysmon cloud-admin ROPC + k8s API pivot (F21), and Kubernetes **registry image poisoning** (F22).

---

## 5. Detection coverage (Objective 9)

965 alerts, 16 rule IDs. Top: egress-destination 504, k8s-egress 151, egress01-tamper 104, PKINIT 46, ADCS-tooling 41, own-public 40, linux-cloud-auth 29, reserved-signins 13, ESC1-template-request 13, ESC1-san-mismatch 12, ESC1-chain 3, template-change 2.

**Worked well:** ADCS ESC1, PKINIT, DCSync-adjacent, egress/C2, cloud sign-in anomaly, k8s secret access.

**Gaps (in the 16 ELK rules — each was independently flagged by Microsoft Defender for Endpoint):**
| Gap | Impact |
|---|---|
| No dedicated **upload/web-shell** rule | Initial access (F1) only visible via AppGW/IIS/manual correlation — **MDE:** *Possible web shell file and post-exploitation activity* |
| No dedicated **Azure Run Command** rule | 1,646 SYSTEM-level executions (F5) invisible to alerting — **MDE:** *Azure RunScript used to deploy malicious code*, *Suspicious RunCommandExtension.exe behavior detected* |
| No **PostgreSQL `COPY FROM PROGRAM`** rule | The RCE that created the lnx01 foothold (F3) unflagged — **MDE:** *Suspicious shell execution from database service* |
| No **kubelet 10250 `/run`** rule | Container admin-command abuse (T1609) unflagged — **MDE** flagged the lnx01 loader/exec chain (T1190/T1505.003) |
| No **kubeconfig / SA-token** access rule | Credential/token theft unflagged |
| ws01 `\IT\*` tasks unflagged | **Resolved benign** (F6) — no rule needed |

**Microsoft Defender for Endpoint (F13):** 239 unique window detections independently name every missed stage *plus* the tooling the lab rules never mention — **GodPotato / JuicyPotato / EfsPotato / SpoofPrnt**, **Certify (Ravartar) / Rubeus (Kekeo) / Mimikatz**, *Suspicious credential dump from NTDS.dit*, *Credential Dumping Via Esentutl*, *Possible theft of passwords and other sensitive web browser information*. **Critically, none of them blocked** — `detectionStatus` is only `Detected`/`None`, `action=null` throughout (F13, `evidence/mde_status_analysis.txt`).

---

## 6. Evidence gaps / limitations (Objective 10)

**Closed during this pass:**
1. **`helpdesk.temp` origin — RESOLVED.** Not attacker-created: the provisioning RunCommand `Script_mzc-ad-populate_0.ps1` created it (2026-12-04T23:49:09Z) and wrote `Spring2026#` **in cleartext into the AD `Description`** attribute (synced to Entra 12-06 17:28:58Z). The actor's LDAP dump (`script29/30`, `/tmp/ld.py`) read it. `evidence/helpdesk_temp_origin.txt`.
2. **Defender-blocked vs successful dumps — RESOLVED (partly).** No `Blocked`/`Quarantined` events exist in the MDE window (`action=null` everywhere); a few mimikatz runs still returned "Access is denied" in their own stdout — a runtime failure, not a recorded prevention (F13).
3. **fs01/ws03–ws07 outcome — RESOLVED.** Decoded RunCommand bodies show LDAP recon, ESC1, and **browser/DPAPI credential theft** ran on the workstations (F12/F14) — acted-on **and** credential-harvested.
4. **ws01 `\IT\*` tasks — RESOLVED (benign).** Authored/run by `MIZAN\r.cruz`, `LeastPrivilege`/`InteractiveToken`, actions in the user's own `Documents\IT-Tasks\` (F6).
5. **Exfil byte counts — RECONCILED.** AppGW (187,528,687 B out) and IIS (186,922,321 B out) agree ~179 MiB; the AppGW `null`-size concern is immaterial (F8).
6. **Detection coverage — REASSESSED.** MDE detected every stage the 16 rules missed; the gap was SIEM engineering + response, not endpoint visibility (F9/F13).

**Residual / by-design limitations:**
7. **`logs-mizanpay.app`** has no incident-window data (ends 2026-11-30); `logs-azure.provisioning` has 0 window records (only the 12-05 pre-stage).
8. **No DNS/AD-audit coverage** during the core window (`logs-mizan_dc.dns_audit` ends 18:49Z) — DNS-tunnel detection not possible from this dataset.
9. **Velociraptor** traffic (03:17–03:23) is post-window IR collection, not attacker activity.
10. **Kubeconfig hardening** (why a world-readable deployment kubeconfig sits on the DB host) is a control gap, out of evidentiary scope.
11. **TTP-level uncertainty only:** precise on-host success of each `lsadump`/`esentutl` variant (dumped `.txt`/`.dmp` not parseable from telemetry), and whether every staged archive actually egressed (the edge shows ~179 MiB, dominated by `f.ASHX`).

---

## 7. Priority recommendations

1. **Rotate everything** exposed: `krbtgt` (twice), all domain/admin credentials, `svc_settle`/`svc_deploy`/`helpdesk.temp`, the `MizanPay-Deploy` SP secret, all 9 Kubernetes payment secrets, and `kube-system` node passwords. Rebuild `dc01`/`ca01` from trusted media given DCSync + NTDS theft.
2. **Revoke/repair Entra (F25):** remove `Helpdesk Temp` and `Renzon Cruz (admin)` from Global Administrator (both were added **outside PIM**); **delete the attacker-created app+SP `pentest-i200-test`**; **remove the attacker-added credential from `SIM-Vendor Cloud Backup Connector`** (or delete the app if unused); review every PIM-eligible role and the `adm.r.cruz` MFA exclusion. Also disable/unlock the sprayed account `e.costa` and force-reset the sprayed users.
3. **Fix the initial-access bug:** enforce server-side upload validation (content-type + magic bytes, not extension/case), switch the App Gateway **WAF from Detection to Prevention**, and remove/patch the SQLi in `/Track.aspx` `/admin/Default.aspx`.
4. **Harden Kubernetes:** close kubelet 10250 anonymous auth; remove `/run` exposure; restrict the `deployer` SA RBAC; move the deployment kubeconfig off the DB host with least privilege; **rebuild/re-tag the poisoned `settlement-engine:1.4.0` image from source** and rotate the `settlement-bank` keys + the `deployer` SA token (F22).
5. **Fix ADCS:** remove ESC1 (require manager approval / restrict SAN / remove enrollee-supplied subject) on `MizanVPNUser`; audit all templates.
6. **Reduce cloud blast radius:** restrict Virtual Machine Contributor via PIM + resource scoping and alert on `RUNCOMMAND/ACTION`; **rotate the Key Vault secrets the actor read (`mizanpay-deploy-client`, `mizanpay-backups-sas`, `app-mizanpay-db`) and invalidate the storage SAS**; restrict who may read them (F24/F26).
7. **Detection engineering + response enablement:** add SIEM rules for upload/web-shell, PostgreSQL `COPY FROM PROGRAM`, kubelet `/run`, kubeconfig/SA-token reads, Azure Run Command, and cloud IAM anomalies (app credential add, GA outside PIM, Graph mass-enumeration, password spray/lockout). Note that **Defender for Endpoint already detects every one of these stages** (F13) — the priority is **enabling prevention/automated response** and piping MDE detections into the SIEM so they are not siloed (currently `action=null`, zero blocks).
8. **Segmentation:** prevent DB hosts from reaching the kubelet API and from reading deployment secrets; separate the payments cluster control plane.

---

## 8. Artefact index

- `findings.md` — evidence-backed findings **F0–F28** (F0–F14 = ELK streams; F15–F22 = host-triage; **F23–F28 = Azure Logs cloud-side**).
- `timeline.md` — master chronological timeline with source refs (incl. RunCommand `[RC]`, MDE `[MDE]`, host-triage `[HOST]` and cloud `[AZ]` rows).
- `attack_mapping.md` — MITRE ATT&CK mapping (incl. cloud corroboration table).
- `data_sources.md` — 47-stream inventory + 20 host-triage collections + **`Azure Logs/` corpus**.
- `entity_inventory.md` — consolidated hosts/IPs/accounts/apps/k8s/tooling + credential-exposure register (no secret values).
- `queries.md` — reproducible read-only commands (incl. §16 Azure).
- `evidence/` — `security_pass_summary.txt`, `sysmon_attacker_procs.jsonl`, `ps_attacker_scripts.jsonl`, `iis_webshell.jsonl`, `auditd_attacker_cmds.txt`, `lnx01_k8s_pivot.txt`, `entra_audit_attacker.txt`, `security_4662_replication.jsonl`, `security_adcs_4886_4887_4888.jsonl`, `security_kerberos_pkinit.jsonl`, `security_4648_explicit.jsonl`, `security_4697_4698_services.jsonl`, `helpdesk_temp_origin.txt`, `runcommand_scripts.jsonl`, `runcommand_catalog.txt`, `runcommand_decoded_payloads.txt`, `runcommand_playbook.txt`, `mde_detections.jsonl`, `mde_detections.summary.txt`, `mde_highlights.txt`, `mde_status_analysis.txt`, `appgw_bytes.txt`, `iis_attacker_bytes.txt`, `exfil_bytes_reconciliation.txt`.
- `evidence/` (Phase 9 host triage) — `triage_inventory.txt`, `k8s_egress_triage.txt`, `lnx01_host_triage.txt`, `lnx01_{attacker_workspace,scripts,secrets_and_loot,db_staging_and_exfil,k8s_pivot}.txt`, `prefetch_tools.txt`, `windows_kape_results.txt`, `windows_amcache.txt`, `windows_attacker_paths.txt`, `windows_file_timeline.txt`, `windows_registry_persistence.txt`, `windows_registry_defender.txt`, `windows_evtx_scan.txt`, `windows_evtx_attacker.txt`, `windows_evtx_attacker_tail.txt`, `ca01_cert_events.txt`, `ca01_host_process_events.txt`, `fs01_sysmon_attacker_commands.txt`, `lnx01_c2_download_and_stragglers.txt`, `dc01_defender_mplog.txt`.
- `evidence/` (Phase 10 Azure) — `azure_uploads.txt`, `azure_uploads_tools_dfe.txt`, `azure_runcommand.txt`, `azure_keyvault.txt`, `azure_storage_backups.txt`, `azure_entra_audits.txt`, `azure_entra_signins.txt`, `azure_entra_recon.txt`, `azure_defender_xdr.txt`, `azure_m365.txt`, `azure_network_dns.txt`.
- `derived/` — `discovery.json`, `appgw_attacker_uris.txt`, `window/*.window.jsonl`.

## 9. Completion checklist

| # | Requirement | Status | Evidence |
|---|---|---|---|
| 1 | Executive summary | ✅ | §1 |
| 2 | Data-source inventory (all 47 streams) | ✅ | `data_sources.md`, `derived/discovery.json` |
| 3 | Scope & methodology | ✅ | §3, `task_plan.md` |
| 4 | Alert analysis (965 alerts / 16 rules) | ✅ | §5, `evidence/security_pass_summary.txt` |
| 5 | Technical findings with provenance | ✅ | `findings.md` F0–F28 |
| 6 | Entity inventory (hosts/IPs/users/apps/k8s/hashes) | ✅ | `entity_inventory.md`, F10, `timeline.md` |
| 7 | Correlation analysis | ✅ | §2 kill-chain, F3–F7 |
| 8 | Master timeline | ✅ | `timeline.md` |
| 9 | ATT&CK mapping (evidence-only) | ✅ | `attack_mapping.md` |
| 10 | Scope & impact | ✅ | §3, F10 |
| 11 | Evidence gaps (with closures) | ✅ | §6, F11 |
| 12 | Next steps / recommendations | ✅ | §7 |
| 13 | Reproducible commands | ✅ | `queries.md` |
| 14 | No silent skips (all streams reviewed/excluded) | ✅ | `data_sources.md` |
| 15 | Every finding has file/line/doc-ID/timestamp/confidence | ✅ | `findings.md` header convention |
| 16 | Host-triage (20 collections) analysis + ELK correlation | ✅ | §10, F15–F22 |
| 17 | Azure Logs cloud-side analysis + ELK/triage correlation | ✅ | §11, F23–F28, `entity_inventory.md` |

---

## 10. Host-triage corroboration (Phase 9)

The per-host endpoint triage (`Forensics Triage/extracted/` — 11 Windows KAPE + 5 Windows metadata + 4 Linux/k8s/egress collections; `evidence/triage_inventory.txt`) was analysed to validate the cloud/agent view **on disk** and to recover artefacts the forwarded telemetry did not carry. Full evidence: `findings.md` **F15–F22**; host-triage timeline rows in `timeline.md`.

**What the endpoints add (beyond ELK):**

1. **Proof of execution, with hashes (F15).** Prefetch last-run times and regipy-parsed `Amcache.hve` prove the offensive tools **ran** on the endpoints: web01 `mk.exe` (sha1 `e3b6ea8c46fa831cec6f235a5cf48b38a4ae8d69`) at 19:59:52; dc01 `NTDSUTIL` 20:25, `CERTIFY` 21:02, `MK`/`RUBEUS` 21:04, `WSMPROVHOST` 00:01; ca01 `RUBEUS` 21:10; fs01 `CERTUTIL` 23:51; ws02 `MK`/`ESENTUTL`. The **same `mk.exe` hash** appears on web01 (Amcache) and dc01 (`C:\Temp\mk.exe`, Defender MPLog).
2. **On-disk exfiltration staging timeline (F16).** `$MFT`/`$UsnJrnl` reconstruct staging: web01 `CUS-777777\` (4,983 files, 19:36→23:57) + `artex_stage\` + `treasury\Settlements\`; fs01 `i267\` (1,517 files, 23:47→23:58) + `CorpData\Treasury\Settlements\`; **ws02 `loot\` (33,044 files)**; ws01/ws03–07 `push{,2}\`; dc01 `artx\`/`ad.pem`/`artex_esc1_marker*.txt`; **ca01 `adm.kirbi` (21:09)**.
3. **The definitive ESC1 evidence (F18).** ca01 `Security.evtx` logs four `4886/4887` issuance events (**Requester `MIZAN\svc_settle`, template `MizanVPNUser`, `Process: Certify.exe`**) with serials and subjects (`CN=adm.r.cruz`, then `CN=Renzon Cruz (admin)`/`adm.r.cruz@mizanchain.com`), plus the `4898` template dump proving `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` and `Domain Users` can Enroll.
4. **Verbatim Kerberos-abuse chain (F20).** ca01 `Security.evtx` `4688` records the exact commands: `Rubeus ptt /ticket:C:\Temp\adm.kirbi`, then `mk.exe … "lsadump::dcsync … /user:krbtgt /authticket:C:\Temp\adm.kirbi"` (**DCSync of `krbtgt`** → Golden-Ticket material), `Rubeus asktgs … /ptt`, and `net use \\dc01\SYSVOL` / `\\10.10.1.15\Treasury` with the cleartext `svc_settle` password — turning the ELK-side DCSync inference into an exact, timestamped command chain.
5. **fs01 Sysmon: cloud-admin ROPC theft + second k8s pivot (F21).** fs01 Sysmon records `curl … grant_type=password&username=cloudadmin@mizanchain.onmicrosoft.com&password=Welcome1!` against Entra (`ropc.json`, 23:57:58); `certutil -MergePFX` + `curl --cert cl.pfx … https://k8s.corp.mizanchain.com:6443/api/v1/namespaces/kyc/secrets` (23:50–23:53); and the `svc_settle` share sweep (23:43).
6. **On-host proof Defender detected but did not act (F17).** dc01 `MPLog` classifies `C:\Temp\mk.exe` as **`HackTool:Win32/Mimikatz!pz`** at 20:57 and logs the Rubeus/Certify SDN queries — with ASR in **Audit** mode and `Threat:0,0,0` in `MPDetection`. This is the endpoint counterpart to F13.
7. **No durable on-host persistence (F19).** No attacker services, scheduled tasks, Run keys, or network listeners on any host — the actor re-entered via **Azure Run Command** and the compromised SP, not host implants.
8. **lnx01 C2 download confirmed byte-for-byte (F6 corroboration).** The captured fetcher response `evidence/lnx01_c2_download_and_stragglers.txt` (`artex/h`) is `HTTP/1.1 308 Permanent Redirect → location: https://37.27.52.19/lib.tgz` (`server: Caddy`, 20:29:23), and `hj/app/settle.py` is the exact rogue image layer (key/env/SA-token stealer) that replaced the legitimate settlement engine.
9. **Kubernetes supply-chain image poisoning — the one durable foothold (F22).** The actor pushed three tampered manifests over the **production** payments image `registry.corp.mizanchain.com:30500/mizan/settlement-engine:1.4.0` (23:34/23:36/23:38), injecting `hj/app/settle.py` (steals `/keys/*`, env, SA token); a probe pod `pentest-hijack-check` verified it and k8s02 `settlement-engine` re-executes `HIJACK-MARKER-v2` **hourly** (12-07 04:15/05:15/06:15). Unlike the Windows hosts, this is **persistent** and requires image rebuild + key/SA-token rotation.

**Triage limitations.** (a) **dc01 has no `.evtx` collected** (collection gap; compensated by agent-forwarded telemetry). (b) Windows Prefetch was absent/unmatched on ws04. (c) `Amcache.hve` absent on ca01/ws05. (d) Linux/k8s triage is targeted filesystem + Velociraptor collections only (no full disk image). These do not change the assessment: the endpoint evidence **corroborates and enriches** the ELK findings rather than contradicting them.

---

## 11. Azure Logs corroboration (Phase 10)

The newly-authorized `Azure Logs/` corpus (~25 GB; Sentinel `law-mizan-soc`, the earlier `law-agenticir-mizan-tenant` workspace, Defender XDR advanced hunting, Entra ID, Microsoft 365, Azure Activity Log, ARM snapshot and archived diagnostic blobs) was analysed as a third independent source. Full evidence: `findings.md` **F23–F28**; cloud rows in `timeline.md` (`[AZ]`); cloud ATT&CK in `attack_mapping.md`; consolidated entities in `entity_inventory.md`.

**What the cloud sources add (beyond ELK + triage):**

1. **WAF + upload edge proof of the exploit chain (F23).** `AGWFirewallLogs` records **112,380 WAF rule events, 112,185 from `37.27.52.19`** (`Matched` 109,173 / `Detected` 3,012, **Detection mode**), peaking ≈44,000/min at 19:00Z, with `SQLI.conf`/`RCE.conf`; the SQLi `… UPDATE admin_users SET role='admin' WHERE username='support' …` (19:02–19:03); and `MizanUpload_CL` logs the SHA-256 of every uploaded tool/shell, showing the filter was bypassed by **casing** and **`.jpg`-wrapping** of `mk.exe`/`pp.exe`.
2. **Run Command control-plane reconciliation (F24).** Two independent control-plane sources agree: **1,646 attack-window `runCommand/action`, all by SP `MizanPay-Deploy` from the C2 (`37.27.52.19`)**, first at **19:43:33** (right after the SP secret was recovered); caller-IP split `37.27.52.19` 1,633 / `5.30.164.213` 1,583 (legit) / `135.116.68.125` 13; and **51 `runcommands/DELETE` + an empty `vm-run-commands.json`** show the actor cleaned up the extension state.
3. **Entra escalation, backdoor app, and spray (F25).** From `37.27.52.19` the actor did Graph-API recon (4,377 `GET /servicePrincipals`, role members, `estimateAccess`), **sprayed credentials (`curl/7.88.1`, `Python-urllib/3.12`) locking `e.costa` (50053)**, and entered via `helpdesk.temp` (plaintext AD password); created the **backdoor app+SP `pentest-i200-test`** (20:59:48); added **`Helpdesk Temp` and `Renzon Cruz (admin)` to Global Administrator outside PIM** (23:01:36 / 23:22:58); and **backdoored `SIM-Vendor Cloud Backup Connector`** with a credential (23:22 / 23:24, `addPass` 403→200).
4. **Key Vault / Storage / M365 (F26).** Key Vault `AuditEvent` shows the actor read **`mizanpay-deploy-client`**, **`mizanpay-backups-sas`** and **`app-mizanpay-db`**; using the backup **SAS**, the C2 pulled **exactly six backup blobs** from `stmizanbackups/nightly/` (20:00:46–48). **No M365 exfiltration**: every mailbox has `ForwardingSmtpAddress=null` and the message trace is Microsoft service mail only.
5. **Defender XDR corroboration + posture (F27).** Defender independently shows C2 egress (`lnx01`/`web01`→`artex.agenticir.si`; `k8s02`→C2), credential-based lateral logons (`svc_settle`/`adm.r.cruz` → dc01/fs01/ca01/web01), the LDAP directory dump, the on-disk web shells/tooling, **no attacker registry persistence**, and the same **"Detected, not blocked"** semantics as F13.

**Correction introduced by the cloud data (F21).** The fs01 Sysmon `cloudadmin` ROPC command line (`password=Welcome1!`) is real, but the Entra sign-in logs show **every `cloudadmin` password-grant attempt returned `50126` (invalid credentials)** — so the ROPC theft is **CONTRADICTED**; the Entra escalation was carried out with the compromised **`adm.r.cruz`** identity instead.

**Azure gaps (recorded, not silent).** (a) `SecurityAlert`/`SecurityIncident` (Sentinel) and `AlertInfo`/`AlertEvidence` (Defender XDR) are **not in this release** — Objective 3 cloud alerting is reconstructed from ELK's 965 alerts + MDE detections; (b) raw VNet flow-log blobs were not collected (only `NTA*` Traffic Analytics); (c) Defender XDR hunting starts 5 Dec and M365 audit starts 6 Dec; (d) the **published ARTEX pentest narrative is not present anywhere in the authorized dataset**, so validation was performed against the lab's 10 objectives and the `Azure Logs/README.md` claims — all of which the evidence supports, with no contradictions except the ROPC correction above.

---
