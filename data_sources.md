# Data Sources Inventory — AIR-DS-2026-001

Source root: `ELK Logs/ELASTIC-LIVE-20261207/events/` (NDJSON, one Elasticsearch hit per line; outer keys `_index`, `_id`, `_source`; event time inside `_source.@timestamp`).

- Streams: **47** (event + metrics data streams listed in `manifest.json`).
- Total documents: **24,139,154**; total bytes: **70,374,896,595 (~70.4 GB)**.
- Discovery artefacts: `derived/discovery.json` (per-stream docs, bytes, sha256, head/tail line timestamps, sampled field types, host/IP map), `derived/discover.log`.
- Time coverage (dataset): **2026-11-30 → 2026-12-07T15:48Z**. Files are roughly newest-first.
- Incident window used for extraction: **2026-12-06T18:00Z → 2026-12-07T04:00Z** → `derived/window/<stream>.window.jsonl` (per-stream slice with `_evidence_file`, `_line`, `_id`, `_index` provenance).

> **v1.1 reconciliation addendum.** This inventory covers the ELK corpus (47 streams) and is
> **preserved unchanged**. The additional phase added three evidence planes — see `IR_Report.md` §3.4–§3.6,
> Appendix C (C.4–C.7) and the per-plane `evidence_inventory.md` under `network_forensics/`,
> `memory_forensics/`, `disk_forensics/`: network **22/22 captures (~26 GB)**, memory **11 Windows + 4
> Linux process archives**, disk **8 of 15 hosts staged**, plus the `correlation/` layer (C-01…C-35,
> D-01…D-10).

> "Line ts head/tail" below are the newest/oldest `@timestamp` observed by the discovery sampler; coverage column shows oldest → newest.

## Event streams

| # | Stream (`logs-*`) | Docs | Bytes | Coverage (oldest → newest) | Relevance |
|---|---|---|---|---|---|
| 1 | `logs-system.security` | 6,430,714 | 20.6 GB | 12-05T06:40 → 12-07T15:48 | **Primary AD telemetry** — logons, 4662 DCSync, ADCS 4886/4887, Kerberos, 4648, tasks |
| 2 | `logs-system.syslog` | 5,145,939 | 10.1 GB | 12-04T23:27 → 12-07T15:16 | Linux system logs (lnx01, egress01, k8s nodes) |
| 3 | `logs-auditd.log` | 4,108,682 | 7.9 GB | 12-04T23:28 → 12-07T14:45 | **Linux process exec** — k8s/kubectl, ld.py, pl.sh, secret exfil |
| 4 | `logs-windows.powershell_operational` | 3,839,675 | 14.3 GB | 12-05T06:44 → 12-07T13:06 | **RunCommand script bodies (4104)**, mimikatz/Certify/Rubeus |
| 5 | `logs-windows.sysmon_operational` | 1,191,063 | 3.9 GB | 12-06T13:59 → 12-07T12:50 | **Process-create tree**, hashes, credential-theft binaries |
| 6 | `logs-system.application` | 8,767 | 24.9 MB | 12-06T13:49 → 12-07T11:20 | Windows app logs |
| 7 | `logs-system.system` | 21,118 | 43.8 MB | 12-05T06:40 → 12-07T11:59 | Windows system channel |
| 8 | `logs-system.auth` | 3,585 | 7.7 MB | 12-04T23:27 → 12-07T11:55 | Linux auth (SSH/sudo) |
| 9 | `logs-windows.windows_defender` | 8,347 | 23.5 MB | 12-05T06:41 → 12-07T11:56 | Defender AV operational |
| 10 | `logs-falco.events` | 24 | 104 KB | 12-05T07:21 → 12-07T01:11 | Container runtime detections |
| 11 | `logs-elastic_agent` | 13,418 | 27.0 MB | 12-06T14:47 → 12-07T03:29 | Agent health |
| 12 | `logs-elastic_agent.filebeat` | 22,310 | 46.2 MB | 12-05T08:02 → 12-07T11:59 | Agent health |

## Azure / M365 / cloud streams

| # | Stream | Docs | Bytes | Coverage | Relevance |
|---|---|---|---|---|---|
| 13 | `logs-azure.platformlogs` | 690,078 | 2.5 GB | 12-05T14:23 → 12-07T12:47 | **VM extension / RunCommand provisioning detail** |
| 14 | `logs-azure.activitylogs` | 7,922 | 69.6 MB | 12-05T14:24 → 12-07T11:26 | **ARM `RUNCOMMAND/ACTION`**, SP identity |
| 15 | `logs-azure.signinlogs` | 11,700 | 121.4 MB | 12-05T14:49 → 12-07T11:55 | **Entra sign-ins** (attack IPs, SP sign-ins) |
| 16 | `logs-azure.auditlogs` | 1,737 | 14.4 MB | 12-06T06:02 → 12-07T11:53 | **Entra directory audit** (GA role adds, app backdoor) |
| 17 | `logs-azure.graphactivitylogs` | 28,685 | 175.2 MB | 12-05T14:40 → 12-07T11:55 | Graph API activity |
| 18 | `logs-azure.identity_protection` | 12 | 43 KB | 12-06T16:02 → 12-07T00:05 | Entra ID Protection risk detections |
| 19 | `logs-azure.provisioning` | 61 | 933 KB | 12-06T03:30 → 12-06T17:29 | Provisioning logs (no window records) |
| 20 | `logs-azure.application_gateway` | 138,090 | 683.8 MB | 12-05T16:28 → 12-07T05:11 | **WAF/AppGW requests** — SQLi, `/admin/Default.aspx`, web shells |
| 21 | `logs-azure_network_watcher_vnet.log` | 37,570 | 2.0 GB | 12-05T16:27 → 12-07T11:58 | VNet flow |
| 22 | `logs-m365_defender.alert` | 4,408 | 18.2 MB | 12-05T10:28 → 12-07T11:52 | M365 Defender alerts |
| 23 | `logs-m365_defender.event` | 215,360 | 2.0 GB | 12-06T02:03 → 12-07T12:20 | M365 Defender raw events |
| 24 | `logs-m365_defender.incident` | 47,174 | 230.5 MB | 12-06T02:39 → 12-07T12:12 | M365 Defender incidents |
| 25 | `logs-microsoft_defender_endpoint.log` | 322,818 | 975.7 MB | 12-06T14:28 → 12-07T12:33 | Defender for Endpoint (EDR) |

## Windows / domain-controller auxiliary streams

| # | Stream | Docs | Bytes | Coverage | Relevance |
|---|---|---|---|---|---|
| 26 | `logs-mizan_dc.directory_service` | 835 | 2.5 MB | 12-04T23:42 → 12-07T11:04 | DIT/DS changes |
| 27 | `logs-mizan_dc.kdc` | 39 | 87 KB | 12-05T01:27 → 12-07T03:49 | KDC errors |
| 28 | `logs-mizan_dc.netlogon` | 447 | 947 KB | 12-05T07:40 → 12-07T11:51 | Netlogon |
| 29 | `logs-mizan_dc.ntlm` | 533 | 1.5 MB | 12-05T07:39 → 12-07T11:34 | NTLM audit |
| 30 | `logs-mizan_dc.powershell_classic` | 131,806 | 701.0 MB | 12-05T11:20 → 12-07T12:00 | DC PowerShell classic |
| 31 | `logs-mizan_dc.wmi` | 67,418 | 177.0 MB | 12-05T06:41 → 12-07T11:59 | DC WMI activity |
| 32 | `logs-mizan_dc.dns_audit` | 108 | 275 KB | 12-04T23:43 → 12-06T18:49 | DNS server audit |
| 33 | `logs-mizan_windows.rdp` | 144 | 320 KB | 12-06T18:10 → 12-07T03:23 | RDP connections |
| 34 | `logs-mizan_windows.winrm` | 1,284 | 2.9 MB | 12-06T13:50 → 12-07T11:57 | WinRM |
| 35 | `logs-mizan_windows.wmi` | 161,825 | 429.9 MB | 12-05T15:52 → 12-07T12:24 | WMI |

## Network / egress

| # | Stream | Docs | Bytes | Coverage | Relevance |
|---|---|---|---|---|---|
| 36 | `logs-mizan_egress.proxy` | 602,800 | 1.2 GB | 12-04T23:28 → 12-07T12:44 | **Egress proxy allow/deny, C2 (`artex.agenticir.si`), bytes** |

## Application streams

| # | Stream | Docs | Bytes | Coverage | Relevance |
|---|---|---|---|---|---|
| 37 | `logs-mizanpay.api` | 44,989 | 94.6 MB | 12-06T03:20 → 12-07T12:06 | **MizanPay API** — SQLi `ref=`, track endpoint |
| 38 | `logs-mizanpay.upload` | 195 | 452 KB | 12-05T00:20 → 12-06T20:53 | **KYC upload decisions** — extension bypass |
| 39 | `logs-mizanpay.app` | 300 | 495 KB | **11-30 only** | App log; no incident-window data |
| 40 | `logs-iis.access` | 42,193 | 102.4 MB | 12-05T00:19 → 12-07T12:13 | **IIS requests** — web-shell command interface, ntds.dit download |
| 41 | `logs-iis.error` | 21 | 55 KB | 12-05T06:16 → 12-07T09:12 | IIS errors |
| 42 | `logs-k8s.audit` | 16,723 | 71.6 MB | 12-05T07:20 → 12-07T11:58 | **Kubernetes audit** — secret reads, pod creation, `deployer-token` |

## Metrics streams (health only; not primary evidence)

| # | Stream | Docs | Bytes |
|---|---|---|---|
| 43 | `metrics-elastic_agent.elastic_agent` | 220,625 | 395.6 MB |
| 44 | `metrics-elastic_agent.filebeat` | 108,545 | 314.9 MB |
| 45 | `metrics-elastic_agent.filebeat_input` | 350,598 | 869.3 MB |
| 46 | `metrics-elastic_agent.metricbeat` | 88,398 | 225.0 MB |
| 47 | `logs-elastic_agent.metricbeat` | 71 | 189 KB |

## Gaps / caveats

- `logs-azure.provisioning` and `logs-mizanpay.app` carry **no records in the incident window** (app log ends 2026-11-30).
- `logs-mizan_dc.dns_audit` ends 2026-12-06T18:49Z (just after the window opens) — no DNS telemetry during the main attack.
- Azure streams (`signinlogs`, `activitylogs`, `auditlogs`, `graphactivitylogs`) store parsed fields inside `event.original` (raw JSON; key casing varies).
- Sysmon `winlog.event_id` is a string; `winlog.event_data` is sparse for Sysmon.
- IIS `source.ip` is the Application Gateway; the external client is in `network.forwarded_ip` (upload) and `source.address` (app-gateway).

## Host-triage collections (Phase 9 — `Forensics Triage/extracted/`)

20 collections, ~7.5 GB extracted (`evidence/triage_inventory.txt`). Read-only.

| Collection | Host(s) | Contents (evidence used) |
|---|---|---|
| `Mizan-<host>-kape-20261207` | ca01, dc01, fs01, web01, ws01–ws07 | `results/`: Usn, NTFS.MFT, Pslist, Services, TaskScheduler, Netstat, ArpCache, DNSCache, Triage.Targets/Uploads. `uploads/auto`: Prefetch, registry hives (SYSTEM/SOFTWARE/SAM/SECURITY/NTUSER.DAT), Amcache.hve, `.evtx`, WER, Defender Support (MPLog/MPDetection), SRUM (`SRUDB.dat`) |
| `Mizan-ws01..05-metadata-20261207` | ws01–ws05 | `results/` only (Services/TaskScheduler/DNS/Netstat for ws01–05 live here, not in `-kape`) |
| `Mizan-lnx01-triage-20261207` | lnx01 | `[root]/tmp/*` attacker workspace (`sNN.sh`, `ld.py`/`l2.py`, k8s tokens, dumped secrets, DB staging, registry-layer theft, `artex/h` C2 fetch response, `hj/app/settle.py` rogue layer); `velociraptor/collections/*` (changed-file inventory, pslist, netstat, SUID, users, journal, syslog) |
| `Mizan-k8s01-triage-20261207` | k8s01 | falco `events.json(.1)`, `kubernetes/audit/audit.log`, `payments_settlement-engine` pod logs, velociraptor metadata |
| `Mizan-k8s02-triage-20261207` | k8s02 | falco events, k8s audit, `settlement-engine` pod logs (`HIJACK-MARKER-v2`) |
| `Mizan-egress01-triage-20261207` | egress01 | haproxy `var/log/haproxy.log(.1)`, `mizan-egress` allow-lists |

**Host-triage gaps/caveats:** dc01 has **0 `.evtx`** collected (compensated by agent-forwarded telemetry); ws04 Prefetch yielded no attacker-tool `.pf`; `Amcache.hve` absent on ca01/ws05; Linux/k8s collections are targeted filesystem + Velociraptor collections (no full disk image). Prefetch `.pf` are MAM-compressed (decode via `/tmp/opencode/pfdecode.py`); collection resets `.pf` mtimes so timestamps come from contents.

**Host-triage event-log extraction note:** `.evtx` record extraction is *representative* (pure-Python XML rendering is slow): ca01 `Security`/`Sysmon` extracted in full (`evidence/windows_evtx_attacker.txt`, `ca01_cert_events.txt`, `ca01_host_process_events.txt`); fs01 `Security` (partial, forward) + `Sysmon` attack-window tail (`fs01_sysmon_attacker_commands.txt`); web01/ws01–ws07 `Security`/`Sysmon` attack-window tails (`windows_evtx_attacker_tail.txt`). The agent-forwarded ELK streams (`logs-system.security`, `logs-windows.sysmon_operational`) already cover all 11 hosts, so the endpoint extraction is corroborative.

---

## Azure Logs corpus (Phase 10 — `Azure Logs/`, newly authorized)

Native Azure/M365/Entra/Defender export (~25 GB; `.jsonl` uncompressed at top level, `gz/` holds compressed duplicates). Collected 7 Dec 2026 for the window **3 Dec 00:00 UTC → collection**; the ARTEX run (6 Dec 18:46 → 7 Dec 00:05) is inside it. Per-folder reference: `Azure Logs/README.md`; integrity: `Azure Logs/SHA256SUMS`; row counts: each `*/manifest.json`.

| Folder | Source | Tables / content | Window |
|---|---|---|---|
| `law-mizan-soc/` | Sentinel workspace `law-mizan-soc` | **35 tables** incl. `AGWFirewallLogs` (112,380), `AGWAccessLogs` (25,361), `MizanUpload_CL` (179), `AzureActivity` (3,229 RunCommand-family), `AzureDiagnostics` (230,658; NSG + **Key Vault AuditEvent** 287), `StorageBlobLogs`, `NTANetAnalytics`, `DNSQueryLogs` (356k), `ASimDnsActivityLogs` (1.06M), Entra sign-in/audit tables, `OfficeActivity` (32), `SecurityEvent`/`Event`, IIS, etc. | 6 Dec 02:00 → 7 Dec 08:00 |
| `law-agenticir-mizan-tenant/` | earlier workspace | 10 tables, Mizan-tenant/subscription rows only | 4 Dec 20:36 → 6 Dec 09:01 |
| `defender-xdr/hunting/` | Defender XDR advanced hunting | **28 tables**, incl. `DeviceProcessEvents` (81,187), `DeviceFileEvents`, `DeviceEvents`, `DeviceNetworkEvents` (35,139), `DeviceLogonEvents` (5,964), `DeviceRegistryEvents` (39,706), `IdentityQueryEvents`, `IdentityLogonEvents`, `IdentityDirectoryEvents`, `CloudAppEvents` (708), `GraphAPIAuditEvents` (50,393), `EntraIdSignInEvents`/`AADSignInEventsBeta` (11,661), `DeviceFileCertificateInfo`; `AlertInfo`/`AlertEvidence` **absent** (held for later release) | 5 Dec 10:00 → 7 Dec 09:50 |
| `entra-mizan/` | Microsoft Graph audit/sign-in | `directoryAudits` (5,122), `provisioning` (220), `signIns-{interactiveUser 317, nonInteractiveUser 11,394, servicePrincipal 258, managedIdentity 1,542}` | 3 Dec → 7 Dec |
| `entra-mizan-state/` | Graph snapshot at collection | `users` (21), `groups` (4), `applications` (6), `servicePrincipals`, `roleAssignments`, `roleDefinitions`, `conditionalAccessPolicies`, `oauth2PermissionGrants`, named locations | snapshot |
| `activity-log/` | Azure Activity Log | per-day JSON, production + security subscriptions, **full `claims`/`authorization` control-plane records** | 3 Dec → 7 Dec |
| `azure-state/` | ARM snapshot at collection | resources, RBAC, policy, NSGs, routes, AppGW/WAF, flow-log settings, **VM extensions & `vm-run-commands.json` (empty)**, diagnostic settings | snapshot |
| `blobs/stmzcevidbe5d71/` | Archived diagnostic settings | 328 hourly `PT1H.json` (Entra sign-in/audit/provisioning/risk, Graph, Key Vault/AKS audit, activity) | hourly |
| `m365-ual/` | Purview Unified Audit Log | `ual.jsonl` (925 records) | 6 Dec 08:07 → 7 Dec 06:05 |
| `m365-exchange/` | Exchange Online | `mailboxes.json` (19), `message-trace.json` (27) | — |
| `gz/` | compressed duplicates | 104 files | — |

**Azure Logs gaps/caveats:** (1) `SecurityAlert`/`SecurityIncident` (Sentinel) and `AlertInfo`/`AlertEvidence` (Defender XDR) are **not in this release** (README) — Objective 3 cloud alerting is reconstructed from ELK's 965 alerts + MDE detections (F9/F13/F27); (2) raw VNet flow-log blobs not collected (only `NTA*` Traffic Analytics); (3) Defender XDR hunting starts 5 Dec (tenant onboarded) and M365 audit starts 6 Dec; (4) `.jsonl` top-level files are uncompressed (use directly); `gz/` mirrors are identical; (5) validation was against the ten objectives and the `Azure Logs/README.md` claims; no external account of the incident was treated as evidence.
**Azure Logs extraction note:** high-volume tables were stream-processed with `python3` (attack-window filter `≥2026-12-06T18:40Z` where relevant); derived evidence in `evidence/azure_{uploads,uploads_tools_dfe,runcommand,keyvault,storage_backups,entra_audits,entra_signins,entra_recon,defender_xdr,m365,network_dns}.txt`; helper `evidence/` generation scripts inline in the session log (`/tmp/opencode/azsum.py` for counts).
