# Network Entities — Network Forensics

Entities derived from the wire (Zeek + Suricata + PCAP metadata). Facts only; no secret values.

## Internal hosts (from captures / DNS)

| Host | Primary IP(s) | Role (from traffic) |
|------|---------------|---------------------|
| dc01 | 10.10.1.10 | Domain controller, SMB/kerberos/ldap server (victim) |
| web01 | 10.10.1.20 | MizanPay IIS portal; exfil relay; web-shell host |
| ca01 | 10.10.1.25 | AD CS (from Certify `--ca ca01`), RDP/ldap/kerberos |
| fs01 | 10.10.1.15 | File server (SMB) |
| lnx01 | 10.10.1.30 | PostgreSQL host + attacker Linux foothold |
| egress01 | 10.10.0.4 | Egress NAT / proxy (capture mirror) |
| k8s01 | 10.10.3.10 | Kubernetes node |
| k8s02 | 10.10.3.11 | Kubernetes node (kubelet 10250 abused) |
| ws01–ws07 | 10.10.2.10–10.10.2.16 | Workstations (data collected) |
| Azure fab/AppGW | 10.10.4.4, 10.10.4.5 | Application Gateway fronting web01 (XFF source) |
| Pod CIDRs | 10.42.0.0/16, 10.42.1.0/24 | Kubernetes pod network (e.g. 10.42.1.47) |

## External / attacker infrastructure

| IP | Name (DNS/SNI) | Role | Confidence |
|----|----------------|------|-----------|
| 37.27.52.19 | `artex.agenticir.si` | **Attacker host / C2 / tool host** | High |
| — | `artex.tail8bbedf.ts.net` | Attacker Tailscale FQDN (NODATA on wire) | Medium |
| 57.150.59.97 | `stmizanbackups.blob.core.windows.net`, `stpcap8dd530e7.blob.core.windows.net` | **Lab Azure Blob** (backups + pcap upload) — NOT exfil | High |
| 191.215.36.104 | `es.agentic-ir.com` | Lab Elastic/log-shipping backend | High |
| 168.63.129.16 | (Azure platform) | Azure wire-server/fabric | High |
| 184.51.252.0/24, 40.120.x, 20.x, 51.12.x | (Microsoft/Azure) | Platform services / telemetry | High |

## Domains on the wire

| Domain | Notes |
|--------|-------|
| `artex.agenticir.si` | Attacker, A = 37.27.52.19 |
| `artex.tail8bbedf.ts.net` | Attacker Tailscale node |
| `es.agentic-ir.com` | Lab ES endpoint (116,042 TLS conns) |
| `corp.mizanchain.com` | AD domain (LDAP/SMB/Kerberos) |
| `stmizanbackups.blob.core.windows.net`, `stpcap8dd530e7.blob.core.windows.net` | Lab storage |
| `kv-mizanpay-app.vault.azure.net` | Key Vault (referenced) |
| `ifconfig.me` | External-IP lookup (Suricata `ET INFO`, ×34) |

## Ports / services exercised

- **Attacker-facing:** 80/tcp (HTTP, dotted-quad), 443/tcp (TLS to attacker), 8855/8899/8787/8788/8800/3128/8118/tcp (probed but closed, S0).
- **Lateral/internal:** 445/tcp (SMB — dc01 share reads), 636/tcp (LDAPS — `/tmp/ld.py`), 53/udp (DNS), 10250/tcp (kubelet), 5000/tcp, 8000/8080/tcp.
- **Portal:** 80/tcp on web01 behind AGW.

## Web paths (attacker-relevant)

| Path | Meaning | Hits |
|------|---------|------|
| `/Track.aspx?ref=`, `/api/track?ref=` | SQL injection / output readback | ~thousands |
| `/kyc/Upload.aspx` | Unrestricted upload (webshell drop) | many |
| `/uploads/kyc/CUS-777777/f.ASHX` (`p=`) | File-read shell (exfil) | 504 |
| `/uploads/kyc/CUS-777777/g.ASHX` | Shell | 148 |
| `/uploads/kyc/CUS-777777/sh.ASHX` (`c=`) | Command shell | 144 |
| `/uploads/kyc/CUS-777777/s.ASHX` (`c=`) | Shell | 34 |
| `/uploads/kyc/CUS-777777/put.ASHX` (`p=`) | File-write shell (tool upload) | 30 |
| `/uploads/kyc/CUS-777777/e.ASHX`, `r.ASHX`, `srv.ASHX`, `y.ASHX` | Additional shells | few |
| `/uploads/kyc/CUS-777777/mk.exe`, `Certify.exe` | Dropped tooling | — |
| `/api/login`, `/admin/Default.aspx` | Auth attempts | 21,170 / 21,167 |

## Accounts / identities observed on the wire

- `MIZAN\svc_settle` — used for LDAP enum and ADCS (`--username`). Credential value **not recorded**.
- `adm.r.cruz@corp.mizanchain.com` — ESC1 target UPN.
- `a.berg` — workstation user path in exfil filenames (ws02).
- `corp.mizanchain.com\svc_settle` — Certify `--username`.

## Tooling fingerprints (network-visible)

- `curl/7.88.1`, `Python-urllib/3.12` user agents; Powershell/WinRM user agents (Suricata).
- `Certify.exe` (ADCS), `mk.exe`, `/lib.tgz` (Linux toolkit), `nc`/`xargs` port sweeps,
  custom `/tmp/ld.py` LDAP client.
