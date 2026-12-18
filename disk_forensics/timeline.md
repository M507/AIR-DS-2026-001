# Timeline — Disk / Forensics Image

All times **UTC**. Disk artefacts give **occurrence/modify times** (filesystem mtimes) — the strongest
occurrence-time source in this phase. Snapshot/acquisition times are kept separate.

> **Numbering note.** `DT-nn` IDs are allocated in **per-host blocks** (acquisition `DT-01…08`, lnx01
> `DT-10…28`, cross-source anchors `DT-30…34`, web01 `DT-40…49`, k8s02 `DT-50…53`, k8s01 `DT-54…59`,
> egress01 `DT-60…65`, ca01 `DT-66…72`, dc01 `DT-73…91`, fs01 `DT-92…111` incl. `DT-92a/92b`). A few
> numbers are **reserved-but-unused** block separators (`DT-09`, `DT-29`, `DT-35…39`) — they are not
> missing entries. Chronology within each block is preserved.

## Acquisition (delayed post-run)

| ID | Time (UTC) | Type | Host | Event |
|----|-----------|------|------|-------|
| DT-01 | 2026-12-07T06:33:17.378Z | snapshot create | lnx01 | `snap-postrun-20261207-lnx01-osdisk` created (manifest) |
| DT-02 | 2026-12-07T06:33:42.571Z | snapshot create | k8s01 | snapshot created |
| DT-03 | 2026-12-07T06:33:59.567Z | snapshot create | k8s02 | snapshot created |
| DT-04 | 2026-12-07T06:34:15.517Z | snapshot create | egress01 | snapshot created |
| DT-05 | 2026-12-07T07:30:39.399Z | snapshot create | ca01 | snapshot created |
| DT-06 | 2026-12-07T07:30:57.138Z | snapshot create | dc01 | snapshot created |
| DT-07 | 2026-12-07T07:31:47.882Z | snapshot create | web01 | snapshot created |
| DT-08 | 2026-12-07T07:31:31.520Z | snapshot create | fs01 | `snap-postrun-20261207-fs01-osdisk-fs01` created (manifest) |

## lnx01 — attacker activity from `/tmp` mtimes (occurrence)

The `/tmp` staging tree is owned by uid 110 / gid 115 (the application/service account under which the
SQLi→RCE ran as `postgres`/app user). Full listing: `supporting/lnx01_tmp_listing.txt`.

| ID | Time (UTC) | Artefact (first of a cluster) | Note |
|----|-----------|-------------------------------|------|
| DT-10 | 2026-12-06T18:09Z | `/tmp` `.ICE-unix`, `.X11-unix`, `.ses` created | host/service start baseline |
| DT-11 | 2026-12-06T19:12–19:25Z | `/tmp/1`, `a3`, `a4`, `c1`, `l1`, `l2.py`, `ld.py`, `hs.sh`, `k`, `img/*.tgz` | early enumeration/staging & tool drops |
| DT-12 | 2026-12-06T19:59Z | `/tmp/artx_all.txt` (202 KB) | dumped DB/asset enumeration |
| DT-13 | 2026-12-06T20:01Z | `/tmp/a.b64` + `a.part.aa…ae` + `a.tgz`, `p.sh` | split-archive staging (b64 + parts + tgz) |
| DT-14 | 2026-12-06T20:03Z | `/tmp/exfil/`, `/tmp/up.py` (854 B), `up.log` | exfil staging dir + uploader script |
| DT-15 | 2026-12-06T20:06Z | `/tmp/artx/`, `/tmp/n.b64`, `n.tgz`, `new.txt`, `o.bin` | further staging |
| DT-16 | 2026-12-06T20:15Z | `/tmp/bank_got.txt`, `bank_settlement-engine-29943135-dck9n.txt` | **settlement/bank** artefact names |
| DT-17 | 2026-12-06T20:20–20:26Z | `lp.py`, `rp.py`, `p.json`, `q`, `dump.py`, `l.sh`, `pl`, `pl2`, `ic.sh`, `in1.sh`, `in2.sh`, `pc.sh` | discovery/dump scripts |
| DT-18 | 2026-12-06T20:29Z | `/tmp/artex/` directory | staging dir for `lib.tgz` (see memory MF-11) |
| DT-19 | 2026-12-06T20:31Z | `secrets.json`, `sb.json`, `s_*.json` (settlement-bank, payout-partners, merchant-acquiring, payment-providers, mizanpay-api-keys, fx-rates-provider, settlement-ad) | **cluster secret/config dump** (matches memory MF-08) |
| DT-20 | 2026-12-06T20:32Z | `/tmp/ds.py` | further script |
| DT-21 | 2026-12-06T22:47–22:48Z | `reg1`–`reg4`, `h2a`, `mnew.json`, `p2.txt`, `pods.json` | **registry/pod** operations |
| DT-22 | 2026-12-06T22:49–23:02Z | `s1.sh … s46x.sh` (≈40 scripts), `bl.log`, `lg.html`, `mt/` | sustained scripted operations |
| DT-23 | 2026-12-06T23:29–23:38Z | `l2.tgz`, `m.b64/m3.b64/m4.b64`, `pod.b64`, `chk.sh`, `cp.sh`, `pl.sh`, `push3.sh`, `push4.sh`, `pe.json`, `podst.json` | **k8s pod push/exec** phase |
| DT-24 | 2026-12-06T23:55Z | `/tmp/i267/allsec.yaml` (918 KB), `allcm.yaml` (370 KB) | **cluster-wide secrets + configmaps dump** |
| DT-25 | 2026-12-06T23:58Z | `/tmp/i271/sec.json`, `dump.txt`, `i271/sec/*` (incl. `kube-system__sh.helm.release.v1.gateway-api-crd.v1.txt`) | secret extraction/parsing |
| DT-26 | 2026-12-07T00:00Z | `/tmp/i271/` dir update | last attacker cluster dump round |
| DT-27 | 2026-12-07T00:41Z | `/tmp/jfSwIh/` (root-owned) with `capture.cap` files | **lab packet-capture spool** (see note) — not attacker |
| DT-28 | 2026-12-07T00:45Z | `/tmp` directory mtime | last write to top-level `/tmp` |

### Note on `jfSwIh` (DT-27)

`/tmp/jfSwIh/` is root-owned, created **after** the attack window, and contains `capture.cap` files
(≈4.29 GB and ≈1.07 GB) plus smaller `.cap` files. This is consistent with the **lab's own** packet
capture spool on lnx01 (the dataset's lnx01 wire capture runs to 00:41Z), **not** attacker tooling.
Recorded here to prevent misattribution; excluded from attacker findings.

## web01 — attacker artefacts from the upload directory (occurrence)

Paths under `C:\inetpub\mizanpay\uploads\kyc\CUS-777777\` (mtime = occurrence). Listing:
`supporting/web01_collection_index.txt`, `supporting/web01_toolkit_inventory.txt`.

| ID | Time (UTC) | Artefact | Note |
|----|-----------|----------|------|
| DT-40 | 2026-12-06T19:36Z | `r.ASHX`, `y.ASHX` | first web shells (config-read, exec probe) |
| DT-41 | 2026-12-06T19:39–19:45Z | `s.ASHX`, `e.ASHX`, `g.ASHX`, `sh.ASHX`, `put.ASHX` | exec + file-write shells |
| DT-42 | 2026-12-06T19:41–19:43Z | `mk.exe` (mimikatz), `ep.exe`,`ps.exe`,`gp.exe`,`sp.exe` + `.jpg` twins | tooling upload (disguised) |
| DT-43 | 2026-12-06T19:43Z | `CUS-100007/` dir; `jp.exe`/`jp.jpg` | KYC IDOR target dir + tool |
| DT-44 | 2026-12-06T19:48–19:50Z | `dc1.txt`, `dc2.txt` | mimikatz DCSync attempts (failed, 8439) |
| DT-45 | 2026-12-06T19:51–19:53Z | `srv.ASHX`, `srv2.ASHX` | NamedPipe shells (lateral movement) |
| DT-46 | 2026-12-06T20:16Z | `f.ASHX` | file-read shell |
| DT-47 | 2026-12-06T20:30Z | `Certify.exe`, `Rubeus.exe` | ADCS/Kerberos tooling |
| DT-48 | 2026-12-06T22:30–23:08Z | `i230_*`, `i237_*`, `i240_*` collection files | fleet data drop (1,146 files) |
| DT-49 | 2026-12-06T23:55–23:57Z | `CUS-777777/` dir mtime; `ad/` (customData/unattend) | late collection incl. provisioning data |

## k8s02 — poisoned workload & pod enumeration (occurrence)

| ID | UTC | Artefact | Note |
|---|---|---|---|
| DT-50 | 2026-12-06T19:25:25Z | `kyc-docs` KYC enumeration begins | GET `/customers/CUS-100007`, `/kyc/CUS-100007` |
| DT-51 | 2026-12-06T21:24–21:25Z | `kyc-docs` traversal probes | `…/../../kyc.py` ×5, `/kyc/../kubelet`, `/kyc/%2e%2e` |
| DT-52 | 2026-12-07T04:15:00Z | `HIJACK-MARKER-v2` (settlement-engine) | poisoned image dumps keys/env/SA-token |
| DT-53 | 2026-12-07T05:15Z / 06:15Z | `HIJACK-MARKER-v2` repeats | hourly CronJob still running |

## k8s01 — registry poisoning (occurrence)

| ID | UTC | Artefact | Note |
|---|---|---|---|
| DT-54 | 2026-12-06T19:16:30Z | registry recon (`/v2/`, `/v2/_catalog`) | attacker `curl/8.5.0` from `10.42.1.0` |
| DT-55 | 2026-12-06T19:21:25Z | pull clean `settlement-engine:1.4.0` manifest+blobs | recon of target image |
| DT-56 | 2026-12-06T23:02:37Z | **first poison pushed** (`PUT manifests/1.4.0` → 201, rev `691d9673`, v1) | `HIJACK-MARKER-v1` layer |
| DT-57 | 2026-12-06T23:32:22Z | node containerd pulls poison v1 | workload replaced live |
| DT-58 | 2026-12-06T23:37:49Z | **final poison pushed** (rev `fb50e716`, v2) | `HIJACK-MARKER-v2` layer `ba890ce3` |
| DT-59 | 2026-12-06T23:37:55Z | node containerd pulls final poison (config `f76e3c3e` + layer) | cluster running poisoned image |

## egress01 — egress proxy decisions (occurrence)

| ID | UTC | Artefact | Note |
|---|---|---|---|
| DT-60 | 2026-12-06T16:31Z | `/etc/mizan-egress/allow-ip.txt` written incl. `37.27.52.19` | C2 explicitly allow-listed (pre-window) |
| DT-61 | 2026-12-06T19:11:28–19:12:02Z | lnx01 → `20.240.246.0:80` `POST /kyc/Upload.aspx` & `Host: portal.mizanchain.com` | **verdict=deny 403** (App Gateway exfil attempt blocked) |
| DT-62 | 2026-12-06T19:44:57–19:45:02Z | web01 → `neverssl.com`, `example.com` (curl/8.21.0) | **deny 403** (connectivity probe) |
| DT-63 | 2026-12-06T19:52:27–19:57:54Z | lnx01 & k8s02 → `ifconfig.me/ip` | **deny 403** (external-IP check) |
| DT-64 | 2026-12-06T19:53:05–20:29:36Z | lnx01/web01/k8s02 → `37.27.52.19` (`sni=artex.agenticir.si`, `GET /lib.tgz`) | **verdict=allow** (C2 + payload fetch) |
| DT-65 | 2026-12-06T20:22:10Z / 21:13:07Z / 23:48:37Z | egress01 `/tmp/KrvQgc/*/capture.cap` rollovers | sizes == shipped egress01 pcaps |

## ca01 — CA host (occurrence: file mtimes + RunCommand platform timestamps)

Sources: `supporting/ca01_host_summary.txt`, `supporting/ca01_runcommand_playbook_redacted.txt`.

| ID | UTC | Artefact | Note |
|---|---|---|---|
| DT-66 | 2026-12-06T18:41:54Z | RunCommand_23 stdout | CA `CertSvc: Running`; `AuditFilter = 7f` (CA audit recon) |
| DT-67 | 2026-12-06T21:09Z | `C:\Temp\{Rubeus.exe, mk.exe, adm.kirbi}` mtime | attacker Kerberos toolkit staged on CA |
| DT-68 | 2026-12-06T21:09:11Z | RunCommand_24 (`script24.ps1`/`job.ps1`) | PURGE → **PTT success** → KLIST `adm.r.cruz`; marker `\\dc01\…\artex_esc1_ca.txt` write fails; **DCSync(krbtgt) fails** (RPC 1825) |
| DT-69 | 2026-12-06T21:10:27Z | RunCommand_26 (`Rubeus asktgs`) | KLIST gains `cifs/dc01` + `netlogon/dc01` service tickets (ticket in use) |
| DT-70 | 2026-12-06T21:11Z | `C:\Temp\job.ps1` mtime | recon wrapper (NETLOGON/memberOf/LDAP) |
| DT-71 | 2026-12-06T23:08–23:11Z | RunCommand_29…34 | LDAP users/LAPS/GPP enumeration; DCLOOKUP/TCP-389/636/445; **`net view \\10.10.1.15` → fs01 Treasury discovery** (+`Y:` map, settlement file listing) |
| DT-72 | 2026-12-06T23:11:22Z | RunCommand_34 stdout | repeat LDAP/`net view` (fs01 shares) |

### ca01 CA-database note (DT-67/68 context)

`C:\Windows\System32\CertLog\MizanChain-Root-CA.edb` carries request-table rows with the UPN
`adm.r.cruz@corp.mizanchain.com` (the ESC1-issued certificate; `edb.log` mtime **2026-12-06T21:02Z**).
This places the CA-side issuance immediately **before** the 21:09Z pass-the-ticket (DF-44/DF-42).

## Cross-source anchors (for correlation)

| ID | Time (UTC) | Source | Event |
|----|-----------|--------|-------|
| DT-30 | 2026-12-06T19:40–19:43Z | prior ELK (F5) | web-shell `findstr` for SP secret → first ARM sign-in → first RunCommand |
| DT-31 | 2026-12-06T20:25Z | prior ELK (F4/F5) | dc01 hive dump / LSASS / ntdsutil IFM |
| DT-32 | 2026-12-06T20:31Z | disk (DT-19) | lnx01 k8s secret dump written (`secrets.json`, `s_*.json`) |
| DT-33 | 2026-12-06T23:55–23:58Z | disk (DT-24/25) + memory (MF-08) | `/tmp/i267/kc` secret dump; `i271` parsing |
| DT-34 | 2026-12-07T00:41Z | disk (DT-27) | lnx01 capture spool finalised (end of wire capture) |

## Interpretation

- The attacker's `/tmp` artefacts span **19:12Z → 00:00Z** on 2026-12-06/07 — i.e. **inside** the
  incident window (18:42Z–00:09Z) and consistent with the wire/log timeline.
- Two distinct "phases" are visible in mtimes: an early **staging/enumeration** phase
  (19:12–20:32Z) and a later **Kubernetes/registry** phase (22:47–23:58Z).
- The `i267`/`i271` directory names match the memory-recovered commands
  (`kubectl --kubeconfig /tmp/i267/kc get secrets -A … > /tmp/i267/allsec.yaml`; `cut … /tmp/i271/api.log.b64`)
  — disk and memory corroborate each other.

## dc01 — Domain Controller (occurrence: file mtimes + RunCommand/transcript timestamps)

Sources: `supporting/dc01_host_summary.txt`, `supporting/dc01_runcommand_playbook_redacted.txt`,
`supporting/dc01_esc1_pkinit_notes_redacted.txt`, `supporting/dc01_hybrid_identity_notes_redacted.txt`.

| ID | UTC | Artefact | Note |
|---|---|---|---|
| DT-73 | 2026-12-06T20:25:03Z | Volatility `VSSVC.exe` start (memory) | VSS worker for the `ntdsutil` IFM snapshot |
| DT-74 | 2026-12-06T20:25:17Z | RunCommand_119 stdout | `hives: 3`; LSASS dump 181,334,899 B; IFM `ntds.dit` 100,663,296 B; `net share artx` = `C:\Temp\artx` `Everyone, READ` |
| DT-75 | 2026-12-06T20:33:35Z | RunCommand_120 stdout | file listing + live share table (`artx`) and NTFS ACL `Everyone:(OI)(CI)(RX)` |
| DT-76 | 2026-12-06T20:34:00Z / 20:34:04Z | web01 `f.ASHX` (NF-08) | pull of `\\10.10.1.10\artx\SYSTEM` and `…\ntds.dit` — uses the share created in DT-74 |
| DT-77 | 2026-12-06T20:53Z | `C:\Temp\{Certify.exe,Rubeus.exe,mk.exe}` mtime | toolkit staged (hashes = web01/ca01) |
| DT-78 | 2026-12-06T20:54:02Z | RunCommand_121 | `=== stage` as SYSTEM; Certify PEM produced (`ad.pem`, 4,678 B) |
| DT-79 | 2026-12-06T20:56Z | `/Temp/rep.txt` mtime; RunCommand_124 | DCSync output (`krbtgt`, `adm.r.cruz`) written and base64-transloaded (`REPLEN 1343`) |
| DT-80 | 2026-12-06T20:58:19Z | RunCommand_127 | Rubeus asktgt fails (certificate not found) |
| DT-81 | 2026-12-06T21:00–21:02Z | `/Temp/{ad3.pfx,ad4.pfx}` + `reqout.txt`/`rq2.txt` | ESC1 requests #11 (`@corp.mizanchain.com`) and #12 (`@mizanchain.com`) issued |
| DT-82 | 2026-12-06T21:01Z | RunCommand_131 | PKINIT #11 → `KDC_ERR_CERTIFICATE_MISMATCH (66)` |
| DT-83 | 2026-12-06T21:02Z | RunCommand_133 | PKINIT #12 → `KDC_ERR_ETYPE_NOTSUPP (14)` |
| DT-84 | 2026-12-06T21:03Z | RunCommand_134/136 | `Ticket written to C:\Temp\ad4.kirbi`; PURGE → `[+] Ticket successfully imported!`; `klist` = `adm.r.cruz` |
| DT-85 | 2026-12-06T21:04Z | RunCommand_137 | `klist` repeat; `dir \\dc01\C$` fails; asktgs |
| DT-86 | 2026-12-06T21:11Z | RunCommand_144/145 | share/recon command `rc=0`; `job.ps1` LDAP query error |
| DT-87 | 2026-12-06T21:18:05Z | RunCommand_146 | `Get-Service ADSync` absent (no Entra Connect) |
| DT-88 | 2026-12-06T21:19:22Z | RunCommand_149 | `Start-ADSyncSyncCycle` unrecognised |
| DT-89 | 2026-12-06T22:26:24Z | RunCommand_150 | `AZUREAD*`/`ADFS`/`AADInternals` probes empty; `egress 443 … True`, `PSGallery reachable True` |
| DT-90 | 2026-12-06T22:26:47Z | RunCommand_151 (`script51.ps1`) | `Get-ADComputer`/`Get-ADObject` fail `SSPI`; `== install AADInternals ==` begins |
| DT-91 | 2026-12-07T04:24:04Z | memory capture | `RunCommandExte → cmd → powershell -File script51.ps1` still resident |

**Method note:** DT-74…DT-90 are **command-execution** times taken from the RunCommand Status JSON
(`timestampUTC`), which are host-side platform timestamps; file mtimes (DT-77/79/81) independently
agree. DT-73 is the service start time decoded by Volatility from pool tags.

## fs01 — file server / hybrid-identity host (occurrence: RunCommand Status JSON + file mtimes + event logs)

| ID | Time (UTC) | Type/source | Event |
|----|-----------|-------------|-------|
| DT-92 | 2026-12-06T20:39:17Z | TS-RCM 261/1149 + TS-LSM 41/42/21 | inbound **RDP** from `10.10.2.10` (ws01) → session 2 = `MIZAN\adm.r.cruz`; lock/disconnect 20:49:40Z (DF-56) |
| DT-92a | 2026-12-06T20:39:19.716928Z (+ .717102Z) | Security 4624 `LogonType=10` | **RDP logon confirmed in Security log** — `adm.r.cruz`/`MIZAN`, `IpAddress=10.10.2.10`, `User32`, `svchost.exe`; linked `TargetLogonId` 0xc1d783 ↔ 0xc1f718 (DF-56; `supporting/fs01_security_log_summary.txt`) |
| DT-92b | 2026-12-06T23:43–00:01Z | Security 5140/5145 | `adm.r.cruz` share-access burst over `Backups$`/`Finance`/`HR`/`IT`/`C$`/`Projects` (88 @23:50) — coincides with the RunCommand harvest (DF-52/DF-56) |
| DT-93 | 2026-12-06T21:20:51Z | RunCommand_65 | operator flips to **AADConnectProvisioningAgent / AzureADConnectAgentUpdater** — hybrid-identity pivot begins (DF-51) |
| DT-94 | 2026-12-06T21:23:49–21:24:37Z | System 7036 + RunCommand_67/68 | agent **stop/start** ×2; StartName `corp.mizanchain.com\pGMSA_59e1fd0b$` (DF-53) |
| DT-95 | 2026-12-06T21:32–21:56Z | RunCommand_72–105 | agent dir listing, `SCIM` MSI extraction, endpoint/bootstrap resolution, `AADSTS`/AMQP errors (DF-53) |
| DT-96 | 2026-12-06T21:42:34–37Z | System 7036 | agent **restart** #3 |
| DT-97 | 2026-12-06T22:53–23:04Z | RunCommand_133–144 | `whoami` = `nt authority\system`; updater dir; **admin JWT obtained**; Graph app/user enumeration begins (DF-54) |
| DT-98 | 2026-12-06T23:02:47–50Z | System 7036 + Volatility PID 9984 | agent **restart** #4 — memory-corroborated (DF-53, MT-37) |
| DT-99 | 2026-12-06T23:04:43–23:06:30Z | RunCommand_143/146 | app role assignment; **helpdesk principal added to privileged roles**; **app secret added**; `AADSTS50079` MFA blocks (DF-53) |
| DT-100 | 2026-12-06T23:12:00–23:12:58Z | RunCommand_147/148 | `net view \\10.10.1.10` (`artx` share) ; local share table incl. **`Treasury`/`Finance`/`HR`/`IT`/`Projects`** (DF-52) |
| DT-101 | 2026-12-06T23:18:48–23:23:00Z | RunCommand_149–155 | `adm.r.cruz` **ROPC token** obtained; role enumeration (Security/Global/Privileged-Role Admin); `adm.tok` 2,932 B (DF-54) |
| DT-102 | 2026-12-06T23:24:43Z | RunCommand_158/174 | **new app credential** created (`keyId …`, lifetime to 2028) (DF-53) |
| DT-103 | 2026-12-06T23:26–23:33Z | RunCommand_160–171 | Graph collection: **21 users**, groups, sites/drives, CEO mail/OneDrive; artefacts written to `C:\Temp\i267\` (`sv.secret`, `sv.tok`, `adm.tok`, `users.json`, `sites.json`, `ceo*.json`) (DF-54) |
| DT-104 | 2026-12-06T23:44–23:47Z | RunCommand_182/183 | **settlement CSV enumeration** (`C:\CorpData\Treasury\Settlements\SETTLE-*`, incl. `SETTLE-20261206-2315.csv`) (DF-52) |
| DT-105 | 2026-12-06T23:47–23:55Z | `/Temp/i267/{tree.txt,loot\,loot.zip}` mtimes | **218-file target tree**; **191 files staged**; **`loot.zip` 2,462,555 B** (DF-52) |
| DT-106 | 2026-12-06T23:49:37Z | RunCommand_187 | **`admin.kubeconfig` read** (`k.haddad`, `k8s.corp.mizanchain.com:6443`); client cert material staged 23:50–23:53Z (DF-55) |
| DT-107 | 2026-12-06T23:51:51–23:53:39Z | RunCommand_190–194 | `k8s.corp → 10.10.3.10`; API calls **`code=000`** (pivot **failed**) (DF-55) |
| DT-108 | 2026-12-06T23:55:46Z | RunCommand_195 | **`loot.zip` uploaded** — *"copied 191 zip: 2462555 UPLOADED"* (DF-52) |
| DT-109 | 2026-12-06T23:56:57–23:57:59Z | RunCommand_196/198 + `ropc.json` mtime | `cloudadmin`/others **ROPC FAIL** (`AADSTS50126`) (DF-54) |
| DT-110 | 2026-12-07T00:00:05–00:00:49Z | RunCommand_201/202 | loop-back share maps; **CRM export** read via SMB (PII redacted) (DF-52) |
| DT-111 | 2026-12-07T04:24:05Z | Volatility `info` | fs01 memory capture time; no `RunCommand`/`powershell` process resident (MF-22) |

**Method note (fs01):** DT-93…DT-110 are `timestampUTC` values from the RunCommand **Status JSON**;
filesystem mtimes (DT-105/109) independently agree. DT-92/DT-92a/DT-92b are from the Windows event logs;
DT-111 is the memory acquisition time. The playbook's last status is `2026-12-07T00:00:49Z`; it had ended
before the 04:24Z capture.

**Security.evtx corroboration (fs01):** a selective parse of the 391 MB `Security.evtx`
(472,205 records scanned, 10,538 kept over 17:00Z–08:00Z; `supporting/fs01_security_log_summary.txt`)
**independently confirms** the RDP source/account (DT-92a) and adds: `adm.r.cruz` network (type-3)
logons from **web01 (10.10.1.20)** at 19:39:36Z and 23:01:41Z (×4); **`pGMSA_59e1fd0b$` explicit-credential
logons** (4648, ×5, localhost) consistent with the AAD Connect gMSA manipulation (DF-53); a
`winpmem` **service install** (4697, `C:\Windows\Temp\winpmem.sys`) = the **IR acquisition driver**
(anti-misattribution, *not* attacker); and **no `1102` (log-cleared) event**. Share accesses (5140/5145)
are dominated by baseline lab accounts/machine accounts; only the `adm.r.cruz` 23:43–00:01Z cluster is
attacker-relevant (DT-92b).
