# Cross-Source Correlation Matrix — AIR-DS-2026-001 (ARTEX / Mizan Chain)

Joins the three additional categories — **network** (`NF-`), **memory** (`MF-`), **disk** (`DF-`) — with
each other and with the **prior** investigation (`F0–F28` in `../findings.md`). UTC throughout.
Verdicts: **corroborated** / **partially-corroborated** / **single-source** / **contradicted** /
**unconfirmed**. Disagreements are expanded in `disagreements.md`.

| ID | Claim | Network | Memory | Disk | Prior | Verdict |
|----|-------|---------|--------|------|-------|---------|
| C-01 | External SQL injection against the Internet-facing **MizanPay** portal (`web01` `/Track.aspx`, `/api/track`) | NF-01 | — | DF-25 (IIS log), DF-26 (SQLi transcript) | F1, F23 | **corroborated** |
| C-02 | SQLi pivoted to PostgreSQL **`COPY … FROM PROGRAM`** RCE on `lnx01` | NF-03 | MF-01 (pg backend cmd) | DF-01…DF-05 (pg + `/tmp` scripts) | F1 | **corroborated** |
| C-03 | Unrestricted upload delivered **ASPX/ASHX web shells** (`f/g/sh/s/put/e/r.ASHX`) to web01 | NF-02 | — | DF-20 (shells on disk), DF-21 | F1, F2 | **corroborated** |
| C-04 | Attacker origin = **`37.27.52.19` = `artex.agenticir.si`** (VPS + Tailscale); second IP `135.116.68.125`; `191.215.36.104`=`es.agentic-ir.com` | NF-09, NF-12 | MF-02 (XFF in nginx mem) | DF-13 | F1, F12 | **corroborated** |
| C-05 | Second-stage tooling pulled from the C2/web shell (`mk.exe`=mimikatz, `Certify.exe`, `Rubeus.exe`, `EfsPotato`, `PrintSpoofer`) | NF-06 | MF-11 (`/lib.tgz` fetch attempt) | DF-21 (toolkit on web01) | F2, F15 | **corroborated** |
| C-06 | **ADCS ESC1** — `Certify.exe … --template MizanVPNUser --upn adm.r.cruz@corp.mizanchain.com` | NF-07 | MF-16 (dc01), MF-17 (ca01) | DF-21 (Certify on web01), **DF-44 (CA request table: cert actually issued)** | F4.3, F20 | **corroborated** (issuance now proven CA-side) |
| C-07 | Domain-admin reached via the ESC1 cert (PKINIT / pass-the-ticket) | — | MF-16 (`ARTEX-ESC1-DA/-PKINIT` markers 20:54–20:56Z) | **DF-42 (Rubeus PTT of `adm.r.cruz` TGT as SYSTEM on ca01), DF-44 (issuance 21:02Z)** | F4.4 | **corroborated** (memory + disk + prior) |
| C-08 | `NTDS.dit` extracted from dc01 — **100,663,296 B** | NF-08 (size + SMB) | MF-16 (`ntdsutil … ifm`) | DF-22 (file in web01 drop) | F4.2, F8 | **corroborated** |
| C-09 | **Remote** DCSync of `krbtgt` **FAILED** (0x000020f7 / RPC 1825) from web01 and ca01 | — | MF-16 (attempt) | DF-23 (web01), DF-43 (ca01) | F4.2 | **corroborated** (host-scoped: see C-28) |
| C-10 | Lateral movement abused the **unauthenticated kubelet API** (`:10250`, lnx01→k8s02) | NF-04, NF-10 | MF-03, MF-04 | DF-10/DF-11 (kubeconfig 0644) | F3 | **corroborated** |
| C-11 | Cluster-wide **secret/config theft** (namespace `payments`, incl. `settlement-bank`) | — | MF-07, MF-08, MF-09 | DF-03 (secret dump on lnx01), DF-33 | F3, F22 | **corroborated** |
| C-12 | **Container-registry image poisoning** of `mizan/settlement-engine:1.4.0` (tag re-point, no delete) | NF (k8s01/k8s02 captures) | MF-06 (poisoned workload spec) | DF-32 (registry access log), DF-33 (layers) | F22 | **corroborated** |
| C-13 | Poisoned workload dumps keys/env/SA-token — `HIJACK-MARKER-v2` (hourly CronJob) | — | MF-06 | DF-28 (k8s02 pod output) | F22 | **partially-corroborated** (memory+disk+prior) |
| C-14 | Fleet-wide workstation exfil via the file-read web shell (ws01–ws07) → web01 drop | NF-09 | MF-14 (ws01), **MF-19 (ws02–ws07 collector + timestamped mimikatz/LSASS dump)**, MF-18 (fs01 records) | DF-22 (1,146 files) | F14, F16 | **corroborated** |
| C-15 | Cloud re-entry: **Azure RunCommand** executes as SYSTEM (operator playbook) | — | MF-13 (egress01), MF-17 (ca01 `RunCommand_34` 23:11:22Z) | DF-24 (web01 customData), **DF-43 (ca01 `Status\23..34`, SYSTEM)`**, DF-30/DF-40 (anti-misattrib) | F5, F12, F24 | **corroborated** |
| C-16 | **No durable on-host persistence** (no rogue service/cron/Run-key/scheduled task/SSH key) | — | ws02–ws07 negatives (MF-19) | DF-19, DF-34, DF-36, **DF-45 (ca01: lab tasks only)**, `persistence_analysis.md` | F19 | **corroborated** |
| C-17 | Egress outcome: **C2 `37.27.52.19` explicitly allowed**; other attacker outbound (App-GW exfil, IP recon) **denied 403** | NF-13 (probes S0) | MF-13 | DF-37 (allow-list), DF-38 (verdict log) | F12 | **corroborated** (new verdict layer) |
| C-18 | `20.240.246.0` = **Azure App Gateway** egress identity, not a second attacker host | — | — | DF-38 (SQLi POSTs denied) | F (AppGw client note) | **corroborated** |
| C-19 | Attacker reached the **Treasury/Settlements** data on `fs01` as `adm.r.cruz`/`svc_settle` | NF (SMB) | MF-12, MF-18 | DF-22 (collection), **DF-43 (`net view \\10.10.1.15` + `Y:`→`Treasury` discovered from ca01)** | F12, F21 | **corroborated** |
| C-20 | Attack business objective = settlement/payment manipulation (Treasury figures, `SETTLE-*.csv`) | — | MF-12, MF-18 | DF-33 (settlement-engine) | F8, Qs_answers | **partially-corroborated** (intent inference) |
| C-21 | Entra: two permanent **Global Admins** outside PIM + backdoored apps | — | — | — | F7, F25 | **single-source** (prior/cloud only) |
| C-22 | **Lab/IR artefacts are NOT attacker** — `57.150.59.97` Azure Blob, `velociraptor-client.agenticir.si`, `mzc-*`/`MZC-*` RunCommand, host capture spools, egress allow-list telemetry | NF-14 | MF-13 | DF-13, DF-30, DF-34, DF-36, DF-40 | F12, F27 | **corroborated negative** |
| C-23 | Network PCAPs originated from **per-host capture spools** on the hosts themselves | NF (evidence_inventory rows) | — | DF-31 (k8s02), DF-35 (k8s01), DF-39 (egress01) | data_sources.md | **corroborated** |
| C-24 | `cloudadmin` ROPC credential theft | — | — | — | F21 (Sysmon) **vs** F25/Entra (`50126`) | **contradicted** → see `disagreements.md` |
| C-25 | Fleet **credential harvesting**: mimikatz `sekurlsa::logonpasswords`/`tickets`, `comsvcs.dll MiniDump` → `lsass.dmp` under `C:\Temp\loot\<host>\mimi\` | — | MF-19 (ws02 Defender engine log 22:09–23:25Z; ws03–ws07 strings) | DF-22 (uploaded `i230_*`/`i240_*` mimi/cloudap/lg2 items) | F14, F16 | **corroborated** |
| C-26 | **CA-side ESC1 weaponisation**: cert issued 21:02Z, Rubeus pass-the-ticket 21:09Z, remote DCSync failed, executed as SYSTEM via RunCommand | NF-07 (Certify request) | MF-16/MF-17 | **DF-41…DF-44** | F4.3, F4.4, F5 | **corroborated** (new host-side record) |
| C-27 | The attacker learned the **fs01 Treasury share name** from ca01 (`net view \\10.10.1.15`, 23:08–23:11Z) before accessing it | — | MF-12 (attacker note) | **DF-43** | F12 | **corroborated** (new pivot step) |
| C-28 | **Local DCSync succeeded on dc01** — `krbtgt` + `adm.r.cruz` secrets obtained (distinct from failed remote attempts) | — | (hash cross-match with web01 memory) | **DF-48** (`C:\Temp\rep.txt`), DF-23/DF-43 (remote failures) | F4.2 (needs qualification) | **corroborated** → `disagreements.md` D-09 |
| C-29 | The DC loot (`ntds.dit` 100,663,296 B, SAM/SECURITY/SYSTEM, `lsass.dmp`) was exposed through an attacker-created **`net share artx`** (Everyone, READ) and pulled by web01's `f.ASHX` | NF-08 (`\\10.10.1.10\artx\…` GETs, 20:34Z) | MF-16 (`ntdsutil … ifm`) | **DF-46** (share + files at 20:25Z), DF-22 | F4.2, F8 | **corroborated** (mechanism now proven) |
| C-30 | Post-takeover **hybrid-identity probe** on dc01: Entra Connect absent, `AZUREADSSOACC$`/`AADInternals` attempted, AD module auth failed; outcome unresolved | — | MF-21 (`script51.ps1` live at capture) | **DF-49** (RunCommand 146–151) | F7, F25 (cloud side) | **partially-corroborated** (attempt proven, effect unconfirmed) |
| C-31 | **fs01 was a second, independent Azure RunCommand pivot** — operator playbook executed as SYSTEM (Status 65–202, 21:20:51Z–00:00:49Z) | — | MF-22 (Provisioning-Agent restart 23:02:47Z matches playbook) | **DF-51** (`Status\{0..202}`; 65–202 attacker; full `System`/`Security`/TS logs) | F5, F12, F24 (cloud channel) | **corroborated** |
| C-32 | **Business objective realised:** Treasury/Finance/HR/IT/Projects shares harvested → `C:\Temp\i267\loot.zip` (**2,462,555 B**) uploaded (23:55:46Z) | NF-09 (web01-side `SETTLE-*`/Treasury collection) | MF-12/MF-18 (Treasury access as `adm.r.cruz`) | **DF-52** (`tree.txt` 218 → `loot\` 191 files → `loot.zip`) | F8, F12, F21, Qs_answers | **corroborated** (objective now proven end-to-end) |
| C-33 | **Hybrid-identity abuse \*executed\*, not merely probed:** AAD Connect Provisioning Agent (gMSA) restarted + a **new Entra app credential created** (23:24:43Z) | — | MF-22 (agent PID 9984 @ 23:02:47Z) | **DF-53** (agent stop/start 21:23/21:24/21:42/23:02Z; new credential) | F7, F25 (cloud side); **extends C-30** | **corroborated** |
| C-34 | Tenant-wide **Entra/Graph collection** (21 users, groups, sites/drives, CEO mail/OneDrive) **plus kubeconfig theft** with a *failed* k8s API connect (`code=000`) | — | — | **DF-54** (Graph artefacts in `C:\Temp\i267`), **DF-55** (`admin.kubeconfig` read; API `code=000`) | F3 (k8s), F7, F25 (cloud) | **partially-corroborated** (disk + prior; k8s pivot failed) |
| C-35 | Interactive **RDP side-session** into fs01 from ws01 (`10.10.2.10`) as `adm.r.cruz` at 20:39:17Z (lock 20:49:40Z) | — (no distinct NF row; see NF rollover) | **MF-22** (session-2 process cluster; `winlogon` 20:39:17Z) | **DF-56** (TS-RCM 261/1149 + TS-LSM 41/42/21 + **Security 4624 `LogonType=10`, `IpAddress=10.10.2.10`**) | F4.4 (`adm.r.cruz`) | **corroborated** (three independent host-log/memory sources agree on source IP + account) |

## Coverage notes

- Every **stage of the chain is now corroborated by ≥2 independent sources**, except C-13 and C-20
  (memory/disk/prior pairs), C-21 (cloud-only) and C-30 (attempt proven, effect unresolved). C-07 moved
  from partially-corroborated to **corroborated** once the CA-side issuance/pass-the-ticket was
  recovered; C-09 was **narrowed** to remote attempts and complemented by C-28 (local success).
- The **new categories add**: the egress **verdict** layer (C-17/C-18), on-disk **toolkit bodies** and the
  **registry push log** (C-12), the **memory** reconstruction of station-level credential harvesting
  (C-25) and fs01 Treasury access (C-19), the **CA-side** ESC1 issuance → PTT → failed remote DCSync →
  Treasury discovery sequence (C-26/C-27), the **DC loot share** and **local DCSync success**
  (C-28/C-29), the **hybrid-identity probe** (C-30), and **capture provenance** (C-23).
- The **fs01 pass adds** a second independent cloud-control pivot (C-31), the **end-to-end proof of the
  business objective** (C-32: `loot.zip` upload), the **executed** hybrid-identity abuse that advances
  C-30 from *probe* to *effect* (C-33), the tenant-wide Graph collection + failed k8s pivot (C-34), and
  the interactive RDP side-session corroborated across memory and disk (C-35). C-30 (dc01) remains the
  *probe* layer; C-33 (fs01) is the *execution* layer — they are complementary, not contradictory.
- No new contradiction was introduced; the one standing contradiction (C-24) is pre-existing.
