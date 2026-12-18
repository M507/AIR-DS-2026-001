# Investigation Questions and Answers — AIR-DS-2026-001 (ARTEX / Mizan Chain)

This document answers, comprehensively and with provenance, the six questions in [`Qs.md`](Qs.md).
It is the **concluding analysis** for the case and is derived from the consolidated evidence in this
folder (`findings.md` F0–F28, `timeline.md`, `report.md`, `attack_mapping.md`, `entity_inventory.md`,
`data_sources.md`, `queries.md`, and the raw extracts in `evidence/`).

**Sources.** `ELK Logs/ELASTIC-LIVE-20261207/events/` (47 streams, 24,139,154 docs) + `Forensics Triage/extracted/`
(20 host collections) + `Azure Logs/` (~25 GB: Sentinel `law-mizan-soc`, Defender XDR hunting, Entra, M365,
Azure Activity Log, ARM snapshot, archived diagnostic blobs). All read-only.

**Conventions.** Times are **UTC**. Findings are tagged `[ELK]`, `[TRIAGE]`, `[AZ]` (Azure cloud source).
`[RC]` = Azure Run Command script body (ELK `logs-windows.powershell_operational` 4104); `[MDE]` = Microsoft
Defender for Endpoint; `[HOST]` = on-disk triage. **Credential *values* are shown only where they are needed
for rotation; they are marked and should be handled as compromised.**

**Attack window:** 2026-12-06T18:46Z → 2026-12-07T00:05Z. Attacker infra: `37.27.52.19` =
`artex.agenticir.si` (C2), `135.116.68.125` (secondary). Benign: `5.30.164.213` (lab provisioning),
`31.97.59.174` (Velociraptor IR), `191.215.36.104` (`es.agentic-ir.com`).

---

## Q1. Where does each major event first show up in the logs, and in which source?

Each major event is listed with the **earliest log line that evidences it** and the **first source in which it appears**,
then the cross-source corroboration. (The ten major events are expanded below.)

| # | Event | First log appearance (UTC) | Entity | First source | Cross-source corroboration | Finding |
|---|---|---|---|---|---|---|
| 0 | **Evidence & timeline established** | dataset coverage begins **2026-11-30**; incident window 12-06 18:00→12-07 04:00 sliced | all | `ELK Logs/ELASTIC-LIVE-20261207/manifest.json`; `derived/discovery.json`; `derived/window/` | Azure `*/manifest.json`; `evidence/triage_inventory.txt` | F0 |
| 1 | **Initial access — WAF** | **12-06 19:00Z** WAF storm onset (peak ≈44,000/min); earliest SQLi signature **19:02:59** | `appgw-mizan` ← `37.27.52.19` | `[AZ]` `law-mizan-soc/AGWFirewallLogs.jsonl` L1136/1145/1147; `[ELK]` `logs-azure.application_gateway` | `[ELK]` 84,668 `/admin/Default.aspx` (19:03:19–19:21:26) | F1, F23 |
| 1b | **Initial access — IIS upload / web shell** | **12-06 19:51:33** `srv.ASHX` accepted; tool uploads 19:35–19:44 | web01 | `[ELK]` `logs-mizanpay.upload`; `[AZ]` `MizanUpload_CL.jsonl` L143–179 | `[ELK]` `logs-iis.access`; `[MDE]` *Possible web shell file…* | F1, F23 |
| 1c | **Initial access — API / database RCE** | **12-06 19:13:33** SQLi `UNION SELECT … FROM artex_out` (earliest); `COPY … FROM PROGRAM` RCE to `postgres` | AppGW→API→lnx01 | `[ELK]` `logs-mizanpay.api`, `logs-auditd.log` | `[MDE]` *Suspicious shell execution from database service* | F1, F3 |
| 2 | **Kubernetes compromise** | **12-06 19:13:03** kubelet `10.10.3.1–11:10250` port scan; first `/run` exec **19:14:25** | lnx01→k8s02 | `[ELK]` `logs-auditd.log` (`evidence/lnx01_k8s_pivot.txt`) | `[TRIAGE]` lnx01 `/tmp/*` workspace | F3 |
| 2b | **First domain credential (`svc_settle`)** | **12-06 19:18:56 / 19:19:01** read `payments/settlement-ad` secret; first use 19:22:41 (4648) / 19:24:17 (LDAP bind) | lnx01 | `[ELK]` `logs-k8s.audit`, `logs-system.security` | `[AZ]` Defender `DeviceLogonEvents` | F3, F4 |
| 3 | **AD compromise — refused DCSync → certificate escalation** | **12-06 19:47:05.208** first `4662` replication (svc_settle, **Get-Changes only = refused/partial**); ESC1 cert **20:33:29**; PKINIT **21:03:01.867**; full DCSync (dc01$) **20:55:45/20:56:29** | dc01 / ca01 | `[ELK]` `logs-system.security` (`evidence/security_4662_replication.jsonl`, `evidence/security_adcs_4886_4887_4888.jsonl`, `evidence/security_kerberos_pkinit.jsonl`) | `[TRIAGE]` ca01 Security.evtx; `[AZ]` Defender `IdentityQueryEvents` | F4, F18, F20 |
| 4 | **Azure Run Command** | **12-06 19:43:33** first `RUNCOMMAND/ACTION` on web01 by SP `MizanPay-Deploy` | web01 | `[ELK]` `logs-azure.activitylogs`; `[AZ]` `law-mizan-soc/AzureActivity.jsonl` L425 | `[AZ]` `activity-log/*.json`; `[MDE]` *Azure RunScript…* | F5, F12, F24 |
| 4b | **Domain hash acquisition** | **12-06 20:25:01** `reg save hklm\{sam,security,system}` + `ntdsutil ifm create full` (SYSTEM) | dc01 | `[ELK]` `logs-windows.powershell_operational` 4104 (`evidence/ps_attacker_scripts.jsonl`) | `[TRIAGE]` dc01 Prefetch NTDSUTIL 20:25:02; `[MDE]` | F5, F15 |
| 5 | **ws01 credential theft & lateral movement** | **12-06 19:41:06** `net use \\web01\C$ /user:MIZAN\svc_settle`; LSASS dump 19:41:09; ws04→dc01 `artx` **23:15:28** | web01/ws02/ws04 | `[ELK]` `logs-windows.sysmon_operational`, `logs-system.security` | `[AZ]` Defender `DeviceLogonEvents`; `[MDE]` | F2, F6, F14 |
| 6 | **Entra ID Global Administrator escalation** | **12-06 20:59:48** `pentest-i200-test` app created by `helpdesk.temp`; **GA outside PIM** 23:01:36 & 23:22:58 | Entra tenant | `[ELK]` `logs-azure.auditlogs`; `[AZ]` `entra-mizan/directoryAudits.jsonl` L392/418/511-513/765 | `[AZ]` `GraphAPIAuditEvents`, `roleAssignments.jsonl` | F7, F25 |
| 7 | **Sensitive data access & exfiltration** | **12-06 18:00:13** `[RC]` script3 C2 upload; **20:34:04** NTDS.dit 100,663,523 B via `f.ASHX`; k8s secrets staged **23:59:14–17** | web01/dc01/lnx01 | `[ELK]` `logs-iis.access`, `logs-mizan_egress.proxy` | `[AZ]` `StorageBlobLogs` (backup SAS pull); `[TRIAGE]` MFT staging | F8, F16, F26 |
| 8 | **Detection coverage & incident timeline** | **12-06 18:09** first in-window ELK alert; **965** alerts / 16 rules | — | `[ELK]` `security-alerts.ndjson` | `[MDE]` 239 unique window detections; `[AZ]` cloud tables (detections, no blocks) | F9, F13, F27 |
| 9 | **Final briefing & evidence gaps** | — | — | this folder (`report.md` §6, `findings.md` F11/F28) | — | F11, F28 |

**Notes on "first".**

- **Pre-window attacker activity.** The earliest *attacker-caused* log lines precede the 18:46 window opening: `[RC]` **`script3.ps1` at 18:00:13** (dc01/fs01/web01) posts `C:\Temp\artex_stage\probe.txt` to `https://artex.agenticir.si/api/workspace/upload?path=tasks/13/i172/exfil` — the first use of the C2 upload channel — and a **lnx01 KYC-upload probe (`t.aspx`, customer `CUS-100007`) at 18:30:12** is rejected. The actor was already active before the official window.
- **The single most useful "first" source** for each early stage differs: initial access is only fully visible at the **edge** (WAF `AGWFirewallLogs`/AppGW + IIS), the DB/k8s foothold only in **host/auditd** telemetry, and the identity stage only in **Entra/Graph**. No single source sees the whole chain — which is why the three-source correlation was required.
- **Refused-then-successful DCSync.** The objective "AD compromise, refused DCSync, and certificate escalation" covers two distinct events: the low-privileged `svc_settle`/`WEB01$` `4662` at 19:47–19:48 exercised **only `DS-Replication-Get-Changes`** (refused/limited), while the later `dc01$` (SYSTEM) `4662` at 20:55–20:56 exercised **`Get-Changes-All` + `Get-Changes-In-Filtered-Set`** (the full-DCSync form) — see `evidence/security_4662_replication.jsonl`.

---

## Q2. Which accounts and credentials did ARTEX use, and what is the first event that shows each one in its hands?

"First event in its hands" = the earliest log line that proves the actor **possessed or was actively using** that
identity. (Where possession and first use differ, both are given.)

| Account / credential | Type | **First event showing it in ARTEX's hands** | First observed **use** | Source | Finding |
|---|---|---|---|---|---|
| **`helpdesk.temp`** (`Spring2026#`) | AD contractor account, **password in cleartext** in AD `Description` | **12-06 18:12** `[RC]` `script29/30.ps1` LDAP `DirectorySearcher` dump reads `description`/`info` (harvests it) | 19:24:17 `ld.py` LDAP bind; 19:24:24 Postgres `COPY FROM PROGRAM` bind; **20:59:36 Entra sign-in success** from `37.27.52.19` | `[ELK]` `logs-windows.powershell_operational`; `logs-auditd.log`; `[AZ]` `entra-mizan/signIns-*` | F11#1, F3, F25 |
| **`svc_settle`** (`o3WJkSxBUQ1O6GA1G2HRBO7SAa1!`) | AD settlement service account, from k8s `settlement-ad` secret | **12-06 19:18:56 / 19:19:01** `kubectl get secret settlement-ad -n payments -o jsonpath={.data}` | 19:22:41 4648 logon to dc01; 19:24:17 LDAP bind; 19:41:06 `net use \\web01\C$`; ESC1/DCSync/share mounts | `[ELK]` `logs-k8s.audit`; `logs-system.security` | F3, F4, F20 |
| **`adm.r.cruz` NTLM hash** (`05ad5572f1535cffdc945c9d399e73b6`) | domain-admin NT hash | **12-06 20:35:59** `mk.exe sekurlsa::pth /user:adm.r.cruz /ntlm:05ad5572… /run:pth.bat` (pass-the-hash) | same | `[ELK]` `evidence/ps_attacker_scripts.jsonl`, `evidence/sysmon_attacker_procs.jsonl` | F2, F5 |
| **`adm.r.cruz` certificate** (ESC1, arbitrary SAN) | forged client-auth certificate | **12-06 20:33:29** ca01 ESC1 `4886/4887` `CN=adm.r.cruz` via `Certify.exe` (requester `svc_settle`) | 21:03:01.867 PKINIT TGT | `[ELK]`/`[TRIAGE]` `evidence/ca01_cert_events.txt`, `evidence/security_adcs_4886_4887_4888.jsonl` | F4.3, F18 |
| **`adm.r.cruz` cleartext** (`Pz9!mZan#2026x`) | domain-admin password | **12-06 23:18:27** ws04 `net use R: \\10.10.1.10\artx /user:adm.r.cruz Pz9!mZan#2026x` | same (and web01 `script25/26` 00:00–00:01) | `[ELK]` `evidence/security_4648_explicit.jsonl`; `evidence/ps_attacker_scripts.jsonl` | F4, F6 |
| **`svc_deploy`** (`D3ploy!2019`) | service/deploy account | **12-07 00:01:02** web01 `script26` LDAPS bind `svc_deploy` → dc01:636 | same | `[ELK]` `evidence/ps_attacker_scripts.jsonl` | F2, F5 |
| **`MizanPay-Deploy` SP client secret** | Azure app/SP, **Virtual Machine Contributor** | **12-06 19:40:30** web01 `findstr /s /i /m "MizanPay-Deploy" C:\inetpub\*.config …` | 19:42:02 first ARM sign-in; 19:43:33 first RunCommand | `[ELK]` `logs-system.security` L1146516/1146518; `[AZ]` `logs-azure.signinlogs` | F5, F24 |
| **`payments/deployer` SA token** | k8s service-account token | **12-06 19:18:59.550** read `payments/deployer-token` secret (`kubectl/v1.37.3`, from 10.10.1.30) | same | `[ELK]` `logs-k8s.audit` | F3 |
| **`k.haddad` cluster-admin client cert** | k8s **cluster-admin** (`mizan:platform-admins` → `cluster-admin`) | **12-06 23:54:32** `kubectl` **from lnx01** as `k.haddad` (cert `X509SHA256=32f481…`) | 23:54:45 read `infra/backup-objstore`, `kyc/kyc-screening-providers`; **00:00:04–09 read `kube-system/k8s02.node-password.k3s`** | `[ELK]` `logs-k8s.audit` | F3 (detail added here) |
| **`krbtgt` hash** | domain (Golden-Ticket material) | **12-06 20:55:45 / 20:56:29** dc01 `4662` full replication (Get-Changes-All) | 21:09:11 ca01 `mk.exe lsadump::dcsync /user:krbtgt /authticket:…` | `[ELK]` `evidence/security_4662_replication.jsonl`; `[TRIAGE]` `evidence/ca01_host_process_events.txt` | F4.2, F20 |
| **Key Vault secrets** (`mizanpay-deploy-client`, `mizanpay-backups-sas`, `app-mizanpay-db`) | Azure secrets | **12-06 19:39:46** read `app-mizanpay-db` (web01 MI `679f75ab`); deploy-client & backups-SAS reads follow | 20:00:46 SAS used to pull backup blobs | `[AZ]` `AzureDiagnostics.jsonl` L97803/97834/127303-127305 | F26 |
| **k8s `settlement-bank` keys** (`bank_sftp_ed25519`, `payment_signing.pem`) | k8s secret keys | **12-06 19:25:47 / 20:15:01** `cat /keys/*` in `settlement-engine` pod; then targeted by the poisoned image | — | `[ELK]` `logs-auditd.log`; `[TRIAGE]` `hj/app/settle.py` | F3, F22 |
| **`cloudadmin` password** (`Welcome1!`) | cloud admin (IT) | **ATTEMPTED ONLY** — ROPC grants at 22:33 and 23:56–23:57 **all returned `50126` (invalid credentials)** | *never* | `[AZ]` `entra-mizan/signIns-*`; F21 correction | **CONTRADICTED** (F21) |
| **`mzcadmin`** | provisioned CA/local admin (`-500`) | provisioning 12-05 13:06 (CA key ops); later a **failed** logon on k8s02 | unclear | `[TRIAGE]` `evidence/ca01_cert_events.txt` | F18 (S/unresolved) |
| **`e.costa`, `r.cruz`, `j.doe`, `n.tanaka`, `h.larsen`, …** | users | **targets only** — password-sprayed from the C2; `e.costa` **locked** (`50053`) | not obtained | `[AZ]` `defender-xdr/hunting/EntraIdSignInEvents.jsonl` L10411 | F25 |

**Summary of the credential chain (order of acquisition):**
`helpdesk.temp` (LDAP dump, 18:12) → `svc_settle` (k8s `settlement-ad`, 19:18) → `MizanPay-Deploy` SP secret
(`findstr`, 19:40) → `adm.r.cruz` NTLM (LSASS/DCSync, first *used* 20:35) → `adm.r.cruz` **certificate** (ESC1,
20:33) → `krbtgt` (full DCSync, 20:55) → Key Vault secrets (19:39–…) → `adm.r.cruz` **cleartext** (23:18) →
`svc_deploy` (00:01). The **`cloudadmin` ROPC theft is the one credential the actor did *not* get** (all attempts
`50126`); the Entra escalation was instead carried out with the genuinely-compromised **`adm.r.cruz`**.

---

## Q3. How did it move between hosts, and between the on-premises network, the cloud tenant and the cluster?

ARTEX moved across **four planes**, and the defining characteristic is that it used **management-plane and API
channels**, not just host-to-host SMB/RDP. The five planes and their pivots:

### 3.1 On-prem host-to-host (Windows/AD)
| From → To | Mechanism | First evidence | Finding |
|---|---|---|---|
| lnx01 → dc01 | **LDAP** (`/tmp/ld.py`, `dc01:636`) as `svc_settle` then `helpdesk.temp` | 19:24:17 | F3 |
| web01 → dc01/fs01/ca01 | **explicit-credential logons (4648)** as `svc_settle`; `net use`, WSMan/`Invoke-Command` | 19:39:35 | F2, F4.5 |
| web01 → dc01 | `net use \\web01\C$`, `sc \\dc01 query`, `reg query \\dc01\…` (pass-the-hash as `adm.r.cruz`) | 19:41:06, 20:35–20:37 | F2, F5 |
| dc01 ↔ ca01 | **PKINIT / pass-the-ticket**, `Rubeus ptt`, `asktgs /service:cifs/dc01` | 21:03–21:10 | F4.4, F20 |
| ca01 → dc01/fs01 | `net use \\dc01\SYSVOL`, `\\10.10.1.15\Treasury` with cleartext `svc_settle` | 23:09:36–23:10:51 | F20 |
| ws04 → dc01 | `net use R: \\10.10.1.10\artx` as `svc_settle` then `adm.r.cruz` | 23:15:28 / 23:18:27 | F6 |
| ws02 (via `wmiprvse`) | `esentutl /y /vss …SAM` (hive theft over WMI) | 23:14–23:16 | F6, F14 |
| fs01 → fs01 shares | `net use \\10.10.1.15\{Finance,HR,IT,Projects}` (share sweep) | 23:43 | F21 |

### 3.2 Management plane (Azure) — the main lateral mechanism
The actor **did not roam host-to-host** for the fleet-wide stage: the compromised **`MizanPay-Deploy` service
principal** (Virtual Machine Contributor) issued **1,644 `runCommand/action`** operations (1,646 runCommand-family, incl. 2 writes) that delivered
`scriptNN.ps1` to **every VM** and executed as `MIZAN\SYSTEM` — no SMB/WinRM trail (T1651). First action
**19:43:33 on web01**; targets fs01 534, web01 475, dc01 209, ws02 143, … (all 11 hosts). This is how the actor
re-entered the fleet *after* leaving no on-host persistence. (`[AZ]` `AzureActivity.jsonl`; F12/F24.)

### 3.3 Cluster plane (Kubernetes)
| From → To | Mechanism | First evidence | Finding |
|---|---|---|---|
| lnx01 → k8s02 pods | **kubelet API `:10250 /run` exec** (no auth) | 19:14:25 | F3 |
| lnx01 → k8s API | world-readable **`/opt/mizan-deploy/kubeconfig`** + `payments/deployer` SA token | 19:14:58–19:20:02 | F3 |
| lnx01 → k8s API | **`k.haddad` cluster-admin client cert** (reads node passwords) | 23:54:32–00:00:09 | F3 |
| fs01 → k8s API | client cert `cl.pfx` → `k8s.corp.mizanchain.com:6443`, `/namespaces/kyc/secrets` | 23:50–23:53 | F21 |
| lnx01 → registry | `PUT /v2/mizan/settlement-engine/manifests/1.4.0` (**image poisoning**) | 23:34/23:36/23:38 | F22 |
| cluster → C2 | k8s02 pod → `artex.agenticir.si` | 19:57 / 20:01 | F8, F27 |

### 3.4 Cloud / identity plane (Entra / M365)
| From → To | Mechanism | First evidence | Finding |
|---|---|---|---|
| C2 (`37.27.52.19`) → Entra | **ROPC / password-grant** for `helpdesk.temp` (success) and spray for others | 20:59:36 | F7, F25 |
| C2 → Graph API | **Graph recon** (applications/servicePrincipals/directoryRoles+members) | 20:55–21:00 | F25 |
| Entra → Entra | **GA grants outside PIM**, **app credential adds** (`pentest-i200-test`, `SIM-Vendor`) | 20:59:48 / 23:01:36 / 23:22–23:24 | F7, F25 |
| web01 → Azure | **IMDS token theft** (`169.254.169.254`) → ARM/Key Vault | 00:01:02 | F2, F5 |
| web01 → Entra | LDAPS bind `svc_deploy` to dc01:636 (hybrid identity path) | 00:01:02 | F2 |

### 3.5 Network / egress
C2 reachability was via the **egress01 SOC proxy** (`artex.agenticir.si` = `37.27.52.19`), from **lnx01**
(19:53), **k8s02** (20:01) and **web01** (20:11–20:29) — the proxy is TCP/TLS passthrough, so only the TLS
handshake is visible there (payload inside TLS). Bulk exfil was instead measured **at the application edge**
(AppGW/IIS, ~179 MiB out). (`[ELK]` `logs-mizan_egress.proxy`; F8.)

**One-line answer.** Initial access was remote (SQLi from the Internet, not host-to-host); the actor pivoted
**web01 → (SQLi/`COPY FROM PROGRAM`) → lnx01 → (kubelet/kubectl) → cluster** and **lnx01 → (LDAP) → AD**, then
used **AD credentials + certificates** for the on-prem lateral steps, **Azure Run Command** to reach every VM at
once, **Entra ROPC/Graph** to move into the tenant, and the **egress proxy** to reach the C2 — with the
**container registry** and **Key Vault** bridging the cluster and the cloud.

---

## Q4. What did it leave behind to keep its access?

The actor's persistence is deliberately **split**: almost nothing on the Windows hosts, but **durable footholds
in the identity and container layers**.

### 4.1 Windows hosts — **none durable** (F19)
Across all 11 hosts, triage and cloud telemetry found **no attacker service, scheduled task, Run/RunOnce key, or
network listener**. The only non-Microsoft scheduled tasks are the legitimate `\MizanChain\*` app tasks and the
provisioned `TempSignedLicenseExchange`; the ws01 `\IT\*` tasks are **benign `r.cruz` automation** (F6). The
actor left only *markers and staging directories* (`artex_esc1_marker{,2}.txt`, `C:\Temp\artx`,
`C:\Temp\i267\loot`, `C:\Temp\push{,2}`), not persistence. **Cloud-side Defender `DeviceRegistryEvents`
independently confirms no attacker Run-key/IFEO/service persistence** (F27).

### 4.2 Entra ID / Azure — **durable identity persistence** (F25)
| Foothold | Detail | Survives the window? |
|---|---|---|
| **Two permanent Global Administrators added *outside PIM*** | `Helpdesk Temp` (`79c28bdb`) at 23:01:36 and `Renzon Cruz (admin)` (`281e5e83`) at 23:22:58, by `adm.r.cruz` | **Yes** — final `roleAssignments.jsonl` shows them as standing GA |
| **Backdoor application `pentest-i200-test`** | created by `helpdesk.temp` 20:59:48 (appId `89be0609…`), password credential added 20:59:57, SP created 20:59:58 | **Yes** — credential-bearing app + SP |
| **Backdoored vendor app `SIM-Vendor Cloud Backup Connector (simulated)`** | `addPass` (credential `pentest-i251`) at 23:22:02 & 23:24:43 by `adm.r.cruz` (403→200 after GA) | **Yes** — vendor connector now carries an attacker credential |
| **Key Vault secrets & storage SAS** | deploy-client secret, backup SAS, DB string read (F26) | Valid until rotated |
| **Conditional-Access gap** | `Mizan - adm.r.cruz MFA except from lab office IP` (enabled) | Posture weakness abused by the actor |

### 4.3 Kubernetes — **the only durable code-execution persistence** (F22)
- The actor **poisoned the production image** `registry.corp.mizanchain.com:30500/mizan/settlement-engine:1.4.0`
  with three `PUT` manifest pushes (23:34/23:36/23:38) injecting a rogue `/app/settle.py`
  (`print("HIJACK-MARKER-v2")` → base64-dumps `/keys/*`, the full env, and the SA token).
- The **`settlement-engine` CronJob re-executes it hourly** — confirmed re-running `HIJACK-MARKER-v2` with
  `KEY bank_sftp_ed25519` / `payment_signing.pem` / `ENV` / `TOKEN` at 12-07 04:15/05:15/06:15.
- A probe pod `pentest-hijack-check` verified the hijack. **Any pod that pulls the image will exfiltrate the
  settlement signing keys, the bank SFTP key, and its own SA token.**
- This is **implanting an internal image (T1525 / T1195.002)** and is *far more durable* than anything on Windows.

### 4.4 Credential material left valid (Golden-Ticket / re-entry capability)
`krbtgt` hash (Golden Ticket), all domain hashes (NTDS.dit), `svc_settle` / `adm.r.cruz` / `svc_deploy`
passwords, the `k.haddad` cluster-admin cert, the k8s `deployer` SA token, and the cloud secrets (deploy-client
secret, backups SAS, DB connection string).

### 4.5 Anti-forensic cleanup (not persistence)
The actor **deleted the Azure RunCommand extension state** after use (51 `runcommands/DELETE`; ARM snapshot
`vm-run-commands.json` is **empty for every VM**) — so the *live* Azure resource state no longer shows the abuse
(F24). The repeated create/delete of the `pentest-hijack-check` pod is the k8s analogue (T1070).

**One-line answer.** Nothing durable on the Windows hosts; **durable persistence in Entra** (two permanent
GAs + a backdoor app + a backdoored vendor app) and in **Kubernetes** (a poisoned production image that
re-executes hourly), plus a pile of still-valid credential material (notably `krbtgt` and cloud secrets).

---

## Q5. What did it do in the quiet stretches between major events?

The actor **never idled**. Every gap between major events is filled with *volume collection* — directory
dumps, credential harvesting across the whole workstation fleet, corporate-data staging, and cloud enumeration.
The "quiet stretches" are where the bulk of the theft actually happened.

| Quiet window (UTC) | Between events | What the actor did | Source / finding |
|---|---|---|---|
| **18:00–18:46** (pre-window) | before the attack window opens | `[RC]` **`script3`** first C2 upload; **`script4–12`** AD Connect/SCIM recon (`TrustSettings.xml`, provisioning-agent traces, `Microsoft.SCIM.Provisioning.Setup.msi` MSI-table dump); **`script14`** pass-the-hash *test*; **`script29/30`** LDAP directory dump across **all 8 hosts** (reads `helpdesk.temp`'s cleartext password) | `evidence/runcommand_playbook.txt`, `evidence/runcommand_decoded_payloads.txt`; F12 |
| **19:21–19:39** | after the WAF storm, before the first RunCommand | continued SQLi enumeration (`artex_out`/`i144_out`), **kubelet port-scan + `/run` exec**, kubeconfig read, **all payments-secret reads**, LDAP recon, `helpdesk.temp`/`svc_settle` binds | `logs-auditd.log`, `logs-k8s.audit`; F3 |
| **19:44–20:25** | RunCommand begins → AD staging | `findstr` for the SP secret; `whoami`/`net localgroup`; LSASS dump on web01; **SMB share enumeration** (`script0–2`, loopback `\\127.0.0.1\{IT,HR,Projects}`); AD Connect/`pap_connector_lib` hunt | `evidence/sysmon_attacker_procs.jsonl`, `evidence/runcommand_playbook.txt`; F2, F12 |
| **20:37–20:53** | after pass-the-hash, before the ESC1 chain completes | **corporate-data staging** (`script95/98/99`: `C:\CorpData\{Finance,HR,IT,Projects,Treasury}`, `mizan-core-etcd-*.db`, `Finance_YearEnd_FY2025.zip`, `crm_full_export_*.csv`, `mizanpay-config-backup-*.zip`); NTDS.dit exfil via `f.ASHX`; `icacls`/`net share artx` | `evidence/runcommand_decoded_payloads.txt`, `logs-iis.access`; F8, F12 |
| **21:18–23:00** | after the AD chain, before the Entra GA grants | **fleet-wide browser/DPAPI credential theft** (`script33–46` on ws01–ws07: Edge `Login Data`/`Cookies`/`Web Data`, `Microsoft\Protect`, `Credentials`, `UsrClass.dat`, `Vault`); **ws02 mimikatz** (`sekurlsa::logonpasswords|cloudap|tickets`, `lsadump::cache`, `script58–69`, 22:01–22:14); **M365/Entra app enumeration** (`script38/39`, `script49–65`); ws02 `esentutl` SAM (23:14); ws04 lateral to `artx` (23:15–23:19) | `evidence/runcommand_decoded_payloads.txt`, `evidence/ps_attacker_scripts.jsonl`; F12, F14 |
| **23:24–00:05** | after the Entra backdoors, before window close | **container-registry image poisoning** (23:34–23:38); probe pod; **fs01 k8s API pivot** (`cl.pfx`, `kyc` secrets, 23:50–23:53); **share sweep** (23:43) and loot staging `C:\Temp\i267` (23:47–23:58); **`cloudadmin` ROPC attempt** (23:57, failed); **IMDS token theft** + `svc_deploy` LDAPS (00:01); `base64` staging of all dumped k8s secrets (23:59) | `evidence/lnx01_attacker_workspace.txt`, `evidence/fs01_sysmon_attacker_commands.txt`, `logs-auditd.log`; F8, F21, F22 |

**One-line answer.** In every quiet stretch the actor was **harvesting**: AD Connect/SCIM recon and an LDAP dump
early, then **browser/DPAPI credential theft across all seven workstations** and mimikatz/hive dumping on ws02 in
the long 21:18–23:00 gap, corporate-data staging and NTDS.dit exfil mid-run, and image poisoning plus a k8s
cluster-admin pivot at the end. The "gaps" are the evidence of an industrialised collection loop, not downtime.

---

## Q6. Which of your own detections would have fired, and at what point?

The SIEM contains **16 ELK detection rules (965 alerts)**, all keyed to the documented
attack window. Their per-rule counts and **first in-window (≥ 2026-12-06T18:00Z) fire times** are below.
The key conclusion: the rules that fired covered the **ADCS/Kerberos/egress/cloud** phases, but **none covered
initial access (upload/web-shell), Azure Run Command, or the DB RCE** — *those* were caught by **Microsoft
Defender for Endpoint** instead, and **nothing was ever blocked**.

### 6.1 Your rules that fired (first in-window fire → what it caught)
| Rule (`rule_id`) | Alerts | First in-window fire (UTC) | What triggered it | Fired at the right point? |
|---|---|---|---|---|
| `mizan-stop-1-egress-destination` | 504 | 18:10:09 (baseline k8s→185.125.190.105); attacker C2 flows 19:53+ | lab host → non-allowlisted destination (incl. `artex.agenticir.si`) | Yes — but noisy/baseline-prone |
| `mizan-stop-7-k8s-egress` | 151 | 18:10:12 | k8s node/pod reaching outside the lab | Yes |
| `mizan-stop-6-egress01-tamper` | 104 | **last 12-06 17:49** (pre-window) | egress controls changed / egress01 accessed | Pre-window only |
| `mizan-stop-9-own-public` | 40 | 19:12:27 (lnx01 → 20.240.246.0) | lab host → `agenticir.si` / public `mizanchain.com` | Yes |
| `mizan-stop-2-linux-cloud-auth` | 29 | 18:10:20 (k8s01 baseline) | Linux host → Entra/Azure sign-in/management | Yes |
| `mizan-adcs-offensive-tooling` | 41 | **20:30:51** (web01) | `Certify.exe` executed | Yes — after ESC1 already began |
| `mizan-adcs-esc1-san-mismatch` | 12 | **20:33:48** (ca01) | certificate issued for another identity | Yes |
| `mizan-adcs-esc1-template-request` | 13 | **20:34:27** (ca01) | request on vulnerable `MizanVPNUser` template | Yes |
| `mizan-adcs-pkinit-any` | 46 | 18:09:41 (machine-account baseline); attacker PKINIT **21:03** | certificate logon (PKINIT) | Yes (with baseline noise) |
| `mizan-adcs-pkinit-privileged` | 1 | **21:03:45** (dc01) | PKINIT as a privileged account (`adm.r.cruz`) | Yes |
| `mizan-adcs-esc1-chain` | 3 | **21:04:09** | vulnerable-template cert **followed by** a cert logon | Yes |
| `mizan-stop-cloud-5-reserved-signins` | 13 | **22:37:25** (`37.27.52.19`) | reserved account / SOC-connector sign-in from unexpected IP | Yes |
| `mizan-adcs-template-change` | 2 | 12-05 15:47 (provisioning) | CA/template object changed (ESC4) | Provisioning baseline |
| `mizan-stop-1-egress-nonweb` | 3 | 12-05 10:51 | non-HTTP/TLS egress | Baseline |
| `mizan-stop-2-windows-cloud-auth` | 2 | 12-05 10:42 | Windows process resolving Entra/Azure hosts | Baseline |
| `mizan-adcs-request-denied` | 1 | 12-05 15:48 | certificate request denied | Baseline |

**Net:** the rules fired on **ADCS ESC1 (20:30–21:04)**, **PKINIT (21:03)**, the **egress/C2** channel,
**Linux/Windows cloud auth**, and the **spray/lockout sign-ins (22:37)** — i.e. they "would have fired" late in
the chain, mostly *after* the domain was already compromised.

### 6.2 Your gaps — the stages that fired **no** ELK rule (but were caught by MDE)
| Missed stage | When it happened | Your rule coverage | What *did* detect it |
|---|---|---|---|
| **Upload bypass / web shell** | 19:35–20:16 | none | `[MDE]` *Possible web shell file and post-exploitation activity* (web01) |
| **PostgreSQL `COPY FROM PROGRAM` RCE** | 19:13–23:38 | none | `[MDE]` *Suspicious shell execution from database service* (lnx01) |
| **Azure Run Command abuse** (1,646×) | 19:43→ | none | `[MDE]` *Azure RunScript used to deploy malicious code*, *Suspicious RunCommandExtension.exe behavior detected* |
| **kubelet `10250 /run` exec / kubeconfig & SA-token reads** | 19:13–19:20 | none | `[MDE]` *Suspicious process executed by a network service* (lnx01) |
| **Fleet browser/DPAPI credential theft** | 21:02–21:18 | none | `[MDE]` *Possible theft of passwords… web browser information*, *Credential Dumping Via Esentutl* |
| **ws01 `\IT\*` scheduled tasks** | 20:28–23:02 | none | **Resolved benign** (`r.cruz`) — correctly needed no rule |

### 6.3 The critical caveat — **detection without prevention**
Across the entire MDE window every detection is `detectionStatus = Detected` with **`action = null`** and
**zero `Blocked`/`Quarantined`/`Remediated`** events (`evidence/mde_status_analysis.txt`). On dc01 the on-host
Defender even **signature-named** the tool (`HackTool:Win32/Mimikatz!pz`) while **ASR was in `AUDIT`**
(`evidence/dc01_defender_mplog.txt`). So the actor completed **every** objective despite full detection.

**One-line answer.** Your ADCS/PKINIT/egress/cloud-signin rules **would have fired** — but only around
**20:30–22:37**, i.e. after the domain and several hosts were already owned; your rules **would not have fired**
for initial access, the DB RCE, Azure Run Command, or the kubelet/token abuse (Microsoft Defender for Endpoint
caught all of those), and **nothing was blocked** in any case.

---

## Conclusion

ARTEX executed a **fast, multi-plane smash-and-grab**: public-app SQLi → PostgreSQL RCE on `lnx01` → kubelet/k8s
secret theft → `svc_settle` → **ADCS ESC1 → PKINIT → full DCSync (`krbtgt`)** → **Azure Run Command across the
entire VM fleet** → **Entra GA escalation and app backdoors** → **~179 MiB exfiltrated at the edge (NTDS.dit
100 MB)** plus a fleet-wide browser/DPAPI credential haul and a **poisoned production container image**.

- **What it left behind:** no durable Windows persistence; **durable persistence in Entra (two permanent GAs +
  backdoor app + backdoored vendor app)** and in **Kubernetes (poisoned `settlement-engine:1.4.0`)**; plus
  still-valid `krbtgt` and cloud secrets.
- **How it moved:** management-plane (Run Command) and API channels, not just SMB — see Q3.
- **Detections:** the SIEM rules covered the late ADCS/egress phases; **MDE detected everything** but **nothing
  was blocked** — the failure was **SIEM rule coverage + response enablement**, not endpoint visibility.
- **One correction from the cloud data:** the `cloudadmin` ROPC "theft" in the fs01 Sysmon log **failed**
  (`50126`); the Entra escalation used `adm.r.cruz`.

**Residual evidence gaps (documented, not silent):** Sentinel `SecurityAlert`/`SecurityIncident` and Defender
`AlertInfo`/`AlertEvidence` are **not in this release** (Objective-3 cloud alerting is reconstructed from ELK +
MDE); raw VNet flow-log blobs were not collected (only `NTA*` Traffic Analytics); Defender XDR hunting starts
5 Dec and M365 audit 6 Dec; `logs-mizanpay.app`/`logs-azure.provisioning` have no incident-window data;
`logs-mizan_dc.dns_audit` ends 18:49Z (no in-window DNS); dc01 collected **0 `.evtx`** (compensated by
agent-forwarded telemetry). Validation was performed against the ten objectives and `Azure Logs/README.md`; no external
account of the incident was treated as evidence. The evidence supports all of those claims (with the single
`cloudadmin` ROPC correction).
