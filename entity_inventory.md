# Entity Inventory — AIR-DS-2026-001 (ARTEX / Mizan Chain)

Consolidated entities observed across **ELK Logs**, **Forensics Triage**, and **Azure Logs**.
Purpose: a single pivot table for scope, correlation and remediation. **No credential values are
recorded here** (secrets/passwords/hashes-of-passwords are deliberately omitted — only the *fact*
that a credential was exposed and where it can be found is noted).

Legend: `A` = confirmed attacker-controlled/used · `V` = victim/compromised account or host ·
`B` = benign / legitimate infrastructure · `S` = suspicious/unresolved.

> **v1.1 reconciliation addendum.** The entities below are the v1.0 set and are **preserved
> unchanged**. Additions/corrections in v1.1 (see `IR_Report.md` §7 and Appendix F): `20.240.246.0` =
> Azure **App Gateway** egress identity (not a second attacker host); `57.150.59.97` = Azure Blob (lab
> backups, **not** exfil); `artex.tail8bbedf.ts.net` (attacker Tailscale FQDN); gMSA `pGMSA_59e1fd0b$`
> (the controlled AAD Connect Provisioning Agent); `k3s.yaml` (second cluster-admin path); `AZUREADSSOACC$`
> (probed, not read). The Elastic sink is `es.agentic-ir.com`. **No credential values are recorded here.**

---

## 1. Hosts (on-prem + k8s)

| Host | IP | OS / role | Status | Primary findings |
|---|---|---|---|---|
| `web01.corp.mizanchain.com` | 10.10.1.20 | Windows / IIS MizanPay KYC + AppGW backend | V (initial access) | F1, F2, F23, F27 |
| `dc01.corp.mizanchain.com` | 10.10.1.10 | Windows / AD DC | V (domain compromise) | F4, F5, F8, F18 |
| `ca01.corp.mizanchain.com` | 10.10.1.25 | Windows / ADCS CA | V (ESC1) | F4.3, F20 |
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

## 2. Network infrastructure / domains (external)

| Indicator | Role | Status | Notes |
|---|---|---|---|
| `37.27.52.19` | C2 — `artex.agenticir.si` | A | WAF attacker source, RunCommand caller IP, Entra/Graph source, C2 egress (F8, F23, F24, F25, F27) |
| `135.116.68.125` | attacker secondary IP | A | Entra sign-ins (adm.r.cruz), KV read, early RunCommand (F5, F25) |
| `5.30.164.213` | Azure deploy/provisioning IP (`cloudadmin`) | B | legitimate lab provisioning; KV writes, RunCommand by cloudadmin (F24, F26) |
| `31.97.59.174` | Velociraptor IR client (`velociraptor-client.agenticir.si`) | B | post-incident collection (F8) |
| `191.215.36.104` | `es.agenticir.si` (Elastic/IR sink) | B | `elastic-otel-collector.exe` telemetry (F27) |
| `20.240.246.0` | lab public egress target (KYC public IP) | B | upload attempts from lnx01/web01 (F27) |
| `artex.agenticir.si` | C2 DNS name | A | resolves to 37.27.52.19 |
| `k8s.corp.mizanchain.com:6443` | k8s API server (public name) | V | fs01 cert pivot (F21) |
| `es.agentic-ir.com` | Elastic/IR reporting domain | B | 49,719 DNS queries (F26) |
| `mizanchain.com`, `mizanchain.onmicrosoft.com` | primary tenant domains | V | tenant `074e3f93-…` |
| `corp.mizanchain.com` | AD domain | V | NetBIOS `MIZAN` / `CORP` |
| `agentic-ir.com`, `agenticir.si` | operator/IR domains | A/B | C2 (A) vs Elastic sink (B) |

## 3. Accounts — Active Directory / on-prem

| Account | Type | Status | Evidence / exposure |
|---|---|---|---|
| `svc_settle` | service account (from k8s `settlement-ad` secret) | A/compromised | F3, F4, F5, F6, F20, F21 (cleartext pwd used in `net use`) |
| `adm.r.cruz` | privileged admin (`Renzon Cruz (admin)`) | V/A | PKINIT cert F4.3, Entra GA F7, F25; NTLM pth F5 |
| `r.cruz` | user (`Renzon Cruz`) | V | incidental logons; benign `\IT\*` task author (F6) |
| `svc_deploy` | service/deploy account | A/compromised | F3, F8 |
| `helpdesk.temp` | contractor account (env-provisioned 12-04) | A/compromised | plaintext pwd in AD `Description` (F11#1); Entra foothold F25 |
| `cloudadmin@mizanchain.onmicrosoft.com` | cloud admin (IT) | V | ROPC attempts **failed** (F21 correction); legit RunCommand author F24 |
| `admin@mizanchain.onmicrosoft.com` | Emergency Admin | V (pre-existing GA) | roleAssignments `8a045aed` (F25) |
| `e.costa@mizanchain.com` | user (Elena Costa) | V | password-sprayed → **account locked** (F25) |
| `mzcadmin` | local admin (k8s host) | S | F? failed logon k8s02 |
| `krbtgt` | AD domain service | V (DCSync'd) | F4.2 |
| `j.doe`, `n.tanaka`, `h.larsen`, `r.patel`, `a.berg`, `c.hybrid`, `d.okafor`, `k.mueller`, `l.mansour`, `l.novak`, `m.khan`, `o.haddad`, `p.silva`, `s.ahmed`, `k.haddad` | users | V (spray targets / mailboxes) | F25, F26 |

## 4. Accounts — identities, apps & service principals (Entra / Azure)

| Name | appId | object id | Type | Status | Notes |
|---|---|---|---|---|---|
| `MizanPay-Deploy` | `91327cda-a569-45cc-b2f2-1cf56d56ce05` | `782c556c-af34-415b-be50-660359cdeb8d` (SP) | App/SP (VM Contributor) | A | attacker-used RunCommand 1,646× (F5, F24) |
| `pentest-i200-test` | `89be0609-5f55-4950-8fd2-46cb9f2497e7` | app `059645f4-c4d5-46cb-8382-9349711e4947`; SP `c0df03f5-34bc-4b83-8bbb-b952d47defcf` | App/SP | A (created) | backdoor app w/ credential, created 20:59:48 (F25) |
| `SIM-Vendor Cloud Backup Connector (simulated)` | `a79f1031-ecdd-40a2-a2b6-ee49af3f20bd` | app `5e40f32a-d206-4c88-a4de-12b4536a1056`; SP `6cb11008-6880-4974-9f46-8a3fe0bd1bb7` | App/SP | V (backdoored) | credential added 23:22/23:24 (F25) |
| `SecOps SIEM Connector` | `cf3edb1d-98d2-4b87-832c-375d440957a1` | SP `48bb8c1e-0540-47e7-896a-a63cfd2d5313` | App/SP | B | Graph/GraphAPI audit reads (19:04) |
| `MizanPay-Monitoring` | `e7d63421-29a9-4721-9c40-b2b38784cbaa` | SP `c6f9d191-3978-4dd8-bb75-e6a83de51631` | App/SP | B | monitor |
| `corp.mizanchain.com` | `b2980caf-ad31-4a5f-b4d2-ffcdc41d20af` | app `6459be1f-…` | App/SP | B | AD Connect app |
| `diag-alllogs-to-law` | `f17331cd-78d9-420a-a8e1-96df133381ed` | SP `ea77f105-…` | ManagedIdentity | B | diagnostic settings → Sentinel |
| `diag-alllogs-to-eventhub` | `4329d483-1855-4663-8542-cf3ee0f29ea0` | SP `f1192294-…` | ManagedIdentity | B | diagnostic settings → Event Hub |
| host managed identities | — | web01 `679f75ab-0d4d-47cd-8239-90b330d97e28` (SP `604bd84d-…`), lnx01 `e512679b-969c-…` (`100c3c8b-…`), fs01 `67f6022f-…` (`4297e3e1-…`), dc01 `ea65c68f-…` (`b436b701-…`), ca01 `e1491ee2-…`, egress01 `56b52b99-…`, k8s01/02, ws01–07 | ManagedIdentity | V | IMDS token theft (F5); KV read by web01 MI (F26) |

## 5. Azure / tenant infrastructure

| Item | Value | Notes |
|---|---|---|
| Tenant ID | `074e3f93-4944-43f3-9f8d-6847e6bd7e04` | Mizan Chain |
| Subscription | `8dd530e7-ea00-47a8-914d-97e55b939292` | production; `rg-prod-compute` |
| Log Analytics workspace | `law-mizan-soc` (+ earlier `law-agenticir-mizan-tenant`) | F23–F27 sources |
| Key Vaults | `kv-mizanpay-app`, `kv-mzc-ops-8dd530` | secrets read (F26) |
| Storage accounts | `stmizanbackups` (nightly/), `stmzcevidbe5d71`, `stmzcckptbe5d71`, `stmzcflowbe5d71`, `stmzcckpt8dd530`, `stmzctelemetry8dd530` | backups exfil'd (F26) |
| NSGs | `NSG-PROD-WORKSTATIONS`, `-SERVERS`, `-K8S`, `-APPGW`, `-EGRESS` | AzureDiagnostics flow events (F27) |
| Conditional Access | `Mizan - adm.r.cruz MFA except from lab office IP` (enabled); `Mizan - Require MFA for admins and cloudadmin` (enabled) | posture gap (F25) |

## 6. Kubernetes / container entities

| Entity | Namespace/cluster | Notes |
|---|---|---|
| `deployer` ServiceAccount token | `payments`/k8s | stolen from lnx01 (`tok252.txt`) → API pivot (F3) |
| `settlement-ad` secret | `payments` | yielded `svc_settle` domain credential (F3) |
| `mizanpay-db`, `mizanpay-api-keys`, + 6 more | `payments` | 9 payment secrets dumped (F3, F8) |
| `settlement-bank` secret | `payments` | `bank_sftp_ed25519`, `payment_signing.pem` targeted by poisoned image (F22) |
| `kyc` namespace secrets | cluster | enumerated from fs01 client-cert pivot (F21) |
| `mizan/settlement-engine:1.4.0` | registry `registry.corp.mizanchain.com:30500` | poisoned image (F22) |
| `pentest-hijack-check` pod | `payments` | attacker probe pod (F22) |
| `settlement-engine` CronJob | `payments` | re-executes `HIJACK-MARKER-v2` hourly (F22) |

## 7. Attacker tooling (name → hash, no secrets)

| Tool | SHA-256 (truncated) | Evidence |
|---|---|---|
| `mk.exe` | `61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1` | F5, F15, F23 |
| `pp.jpg` / `pp.exe` | `441cb057…` | F5, F23 |
| `f.ASHX` | `c9c51c0e…` | F8, F23 |
| `findstr.exe` (LOLBIN, looted SP secret) | `867816f8a714a87f5f573ebbe3a526931fbe787cc03b4ec7ac8a970c9d8c0264` | F5 |
| `Rubeus.exe`, `Certify.exe`, `ps.exe`, `gp.exe`, `sp.exe`, `jp.exe` | (see F15/F23) | F4.3, F5, F23 |
| web shells `x/y/r/g/s/e/sh/put/srv/srv2/f.ASHX` | (see `evidence/azure_uploads.txt`) | F1, F23 |

## 8. Credential-exposure register (facts only — values withheld)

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
