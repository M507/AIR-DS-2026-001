# Consolidated Indicators of Compromise — AIR-DS-2026-001

> **Quick-reference extraction.** This file is a convenience subset of **`IR_Report.md` §7** (Entity
> Inventory and Consolidated Indicators); the report is authoritative if the two ever differ. It contains
> **no credential values** — only the fact and location of exposure. Times are UTC. Status legend:
> **A** = attacker-controlled/used · **V** = victim/compromised · **B** = benign/legitimate (do **not**
> block) · **S** = suspicious/unresolved.

## Network indicators

| Indicator | Role | Status |
|---|---|---|
| `37.27.52.19` | Primary C2 / operator (`artex.agenticir.si`) | A |
| `135.116.68.125` | Attacker secondary IP (Entra/ADCS phase) | A |
| `artex.agenticir.si` | C2 DNS name (resolves to `37.27.52.19`) | A |
| `artex.tail8bbedf.ts.net` | Attacker Tailscale FQDN (NODATA on the wire) | A |
| `5.30.164.213` | Azure deploy/provisioning IP (`cloudadmin`) — **legitimate** | B |
| `31.97.59.174` | Velociraptor IR client (`velociraptor-client.agenticir.si`) — **benign** | B |
| `191.215.36.104` | `es.agentic-ir.com` Elastic/IR sink — **benign** | B |
| `20.240.246.0` | Azure App Gateway egress identity — **benign** (not attacker) | B |
| `57.150.59.97` | Azure Blob (lab backups / pcap shipping) — **benign** (not exfil) | B |
| `168.63.129.16` | Azure platform / wire-server — **benign** | B |
| `es.agentic-ir.com` / `kibana.agentic-ir.com` | Elastic/Fleet IR telemetry — **benign** | B |

## Tooling (SHA-256)

| Tool | SHA-256 |
|---|---|
| `mk.exe` (mimikatz 2.2.0, 1,355,264 B) | `61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1` |
| `Rubeus.exe` (474,112 B) | `aaeb69f93cfbbcb481b50157531d1f8a38fb13723262d49fe3a945361ba5a8b1` |
| `Certify.exe` (995,840 B) | `19f8744d31864991d5312abbc53a1706fd13e0a227fc42bccf6060b35bd8f5ec` |
| `findstr.exe` (LOLBIN used to loot SP secret) | `867816f8a714a87f5f573ebbe3a526931fbe787cc03b4ec7ac8a970c9d8c0264` |
| `pp.jpg` / `pp.exe` (PrintSpoofer) | `441cb057…` |
| `f.ASHX` (web shell) | `c9c51c0e…` |
| `job.ps1` (RunCommand loader) | `6158c9e50d84cdd4…` |
| `adm.kirbi` (Kerberos TGT) | `7a2c9b3b3f6429f2…` |
| Poisoned image layer (`HIJACK-MARKER` v1/v2) | `46d26dd0…` / `ba890ce3…` (clean base `9d58a28b…`) |
| Web shells | `x/y/r/g/s/e/sh/put/srv/srv2/f.ASHX` (in `uploads/kyc/`) |

## Hosts

| Host | IP | Role | Status |
|---|---|---|---|
| `web01` | 10.10.1.20 | IIS MizanPay KYC + AppGW backend (initial access) | V |
| `dc01` | 10.10.1.10 | AD domain controller (domain compromise) | V |
| `ca01` | 10.10.1.25 | AD CS CA (ESC1) | V |
| `fs01` | 10.10.1.15 | File server + shares | V |
| `lnx01` | 10.10.1.30 | PostgreSQL + k8s deploy host | V |
| `k8s01` / `k8s02` | 10.10.3.10 / 10.10.3.11 | k8s control plane / node + registry NodePort 30500 | V |
| `ws01`–`ws07` | 10.10.2.10–.16 | Workstations | V |
| `egress01` | 10.10.0.4 | Egress proxy (used as pivot) | V |

## Accounts / identities (facts only — no values)

| Identity | Status | Note |
|---|---|---|
| `svc_settle` | A/compromised | from k8s `settlement-ad` secret |
| `adm.r.cruz` | V/A | ESC1 cert → PKINIT; Entra GA; pass-the-hash |
| `svc_deploy` | A/compromised | deploy account |
| `helpdesk.temp` | A/compromised | cleartext password in AD `Description`; Entra foothold |
| `cloudadmin@…` | V | ROPC attempts **failed**; legitimate RunCommand author |
| `admin@mizanchain.onmicrosoft.com` | V (pre-existing GA) | emergency admin |
| `e.costa@…` | V | password-sprayed → locked |
| `mzcadmin` | S | role unconfirmed |
| `krbtgt` | V | `ntds.dit` + local SYSTEM DCSync |

## Cloud / Kubernetes

| Entity | Value / location |
|---|---|
| Tenant ID | `074e3f93-4944-43f3-9f8d-6847e6bd7e04` |
| Subscription | `8dd530e7-ea00-47a8-914d-97e55b939292` |
| Backdoor app | `pentest-i200-test` (`89be0609-…`, created 20:59:48) |
| Backdoored app | `SIM-Vendor Cloud Backup Connector` (`a79f1031-…`) |
| Attacker-used SP | `MizanPay-Deploy` (`91327cda-…`, SP `782c556c-…`) |
| Poisoned image | `mizan/settlement-engine:1.4.0` (`registry.corp.mizanchain.com:30500`) |
| Persistence | `settlement-engine` CronJob → `HIJACK-MARKER-v2` hourly |

## Anti-misattribution — explicitly NOT attacker

`mzc-*` / `MZC-*` RunCommand tooling and lab-simulation rows; Velociraptor
(`velociraptor-client.agenticir.si`); `57.150.59.97` (Azure Blob); `es/fleet/kibana.agentic-ir.com`;
per-host capture spools (`/tmp/jfSwIh`, `/tmp/zR0M2U`, `/tmp/TLHFrE`, `/tmp/KrvQgc`); `MizanChain`
scheduled tasks and `C:\ProgramData\MizanChain\`; `\IT\*` user tasks; `winpmem`; Elastic Agent / Azure
Monitor / `WaAppAgent` / Azure Guest Agent; Defender/EDR detection-rule text; managed/JIT RWX `malfind`
regions; the pre-installed AAD Connect Provisioning Agent binaries; `20.240.246.0` (App Gateway); and the
fictional Treasury business note (scenario text).

---

*Full detail, per-claim evidence references and the correlation register (C-01…C-35, D-01…D-10) are in
`IR_Report.md` §7, §4.10 and Appendix F.*
