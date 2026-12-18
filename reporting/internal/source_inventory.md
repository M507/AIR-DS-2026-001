# Source Inventory — artefacts examined for the DFIR report

Every generated artefact and referenced source examined while preparing `../../IR_Report.md`.
Original evidence repositories (`ELK Logs/`, `Azure Logs/`, `Forensics Triage/`, and the later
additions `Network Logs & PCAPs/`, `Memory Dumps/`, `Forensics Image/`) were treated as read-only
and were consulted only through the derived extracts and the specific lines cited below.

## A. Investigation deliverables (Markdown) — dataset-root `investigation/`

| # | File (path) | Type | Purpose | Unique findings? | Evidence refs? | Reviewed | Incorp. |
|---|-------------|------|---------|------------------|----------------|----------|---------|
| 1 | `investigation/findings.md` | MD | Authoritative findings F0–F28 with per-finding provenance | **Yes (primary)** | Yes | Yes (full) | Yes |
| 2 | `investigation/timeline.md` | MD | Master chronology incl. `[RC]`/`[MDE]`/`[HOST]`/`[AZ]` rows | Yes | Yes | Yes (full) | Yes |
| 3 | `investigation/report.md` | MD | Prior final briefing §1–§11 | No (consolidates) | Yes | Yes (full) | Yes (superseded) |
| 4 | `investigation/attack_mapping.md` | MD | MITRE ATT&CK, incl. host-triage + cloud tables | Yes (mapping) | Yes | Yes (full) | Yes |
| 5 | `investigation/entity_inventory.md` | MD | Hosts/IPs/accounts/apps/k8s/tooling + credential register | Yes | Yes | Yes (full) | Yes |
| 6 | `investigation/data_sources.md` | MD | 47 ELK streams + 20 triage collections + Azure corpus | Yes (inventory) | Yes | Yes (full) | Yes |
| 7 | `investigation/queries.md` | MD | Reproducible read-only commands §0–§16 | Yes (methods) | Yes | Yes (full) | Yes (Appendix D) |
| 8 | `investigation/Qs_answers.md` | MD | Answers to the 6 investigation questions | Yes (synthesis) | Yes | Yes (full) | Yes |
| 9 | `investigation/task_plan.md` | MD | Investigation phase plan (0–10) | No (process) | Yes | Yes | No (process) |
| 10 | `investigation/progress.md` | MD | Investigation session log | No (process) | Yes | Yes | No (process) |
| 11 | `investigation/README.md` | MD | Consolidated index of the investigation folder | No | Yes | Yes | Indirectly |
| 12 | `investigation/environment.md` | MD | Dataset layout / key paths | No | Yes (paths) | Yes | Yes (§2,§3) |
| 14 | `investigation/Qs.md` | MD | The six investigation questions | Yes (questions) | No | Yes | Yes (Appendix B) |

## B. Derived evidence extracts — `investigation/evidence/` (63 files)

Grouped by theme; all were reviewed as the backing for the report's evidence references. (JSONL extracts
carry `_evidence_file`,`_line`,`_id`,`_index` provenance.)

| Group | Files | Backs |
|-------|-------|-------|
| AD / Kerberos / ADCS | `security_4662_replication.jsonl`, `security_adcs_4886_4887_4888.jsonl`, `security_kerberos_pkinit.jsonl`, `security_tgt_4768_4771.jsonl`, `security_4648_explicit.jsonl`, `security_4697_4698_services.jsonl`, `security_tgs.jsonl`, `security_pass_summary.txt`, `security_eventid_counts.txt` | F1,F4,F5,F6,F20 |
| Host processes / tools | `sysmon_attacker_procs.jsonl(.summary)`, `ps_attacker_scripts.jsonl(.summary)`, `iis_webshell.jsonl`, `windows_evtx_attacker.txt`, `windows_evtx_attacker_tail.txt`, `windows_evtx_scan.txt`, `windows_file_timeline.txt`, `windows_attacker_paths.txt`, `windows_amcache.txt`, `windows_registry_persistence.txt`, `windows_registry_defender.txt`, `windows_kape_results.txt`, `prefetch_tools.txt`, `dc01_defender_mplog.txt` | F1,F2,F5,F15–F19 |
| Linux / k8s | `auditd_attacker_cmds.txt`, `lnx01_k8s_pivot.txt`, `lnx01_attacker_workspace.txt`, `lnx01_scripts.txt`, `lnx01_secrets_and_loot.txt`, `lnx01_db_staging_and_exfil.txt`, `lnx01_host_triage.txt`, `lnx01_c2_download_and_stragglers.txt`, `k8s_egress_triage.txt` | F3,F22 |
| Run Command | `runcommand_scripts.jsonl(.summary)`, `runcommand_catalog.txt`, `runcommand_playbook.txt`, `runcommand_decoded_payloads.txt` | F5,F12,F14 |
| Defender (MDE) | `mde_detections.jsonl`, `mde_detections.summary.txt`, `mde_highlights.txt`, `mde_status_analysis.txt` | F9,F13,F17 |
| Exfil reconciliation | `appgw_bytes.txt`, `iis_attacker_bytes.txt`, `exfil_bytes_reconciliation.txt` | F8 |
| Host-log corroboration | `ca01_cert_events.txt`, `ca01_host_process_events.txt`, `fs01_sysmon_attacker_commands.txt`, `helpdesk_temp_origin.txt`, `triage_inventory.txt` | F11,F18,F20,F21 |
| Azure cloud (`azure_*`) | `azure_uploads.txt`, `azure_uploads_tools_dfe.txt`, `azure_runcommand.txt`, `azure_keyvault.txt`, `azure_storage_backups.txt`, `azure_entra_audits.txt`, `azure_entra_signins.txt`, `azure_entra_recon.txt`, `azure_defender_xdr.txt`, `azure_m365.txt`, `azure_network_dns.txt` | F23–F28 |

## C. Derived working data — `investigation/derived/`

| Item | Purpose | Reviewed | Incorp. |
|------|---------|----------|---------|
| `derived/discovery.json` | Per-stream docs/bytes/sha256/timestamps/field-types | Yes | Yes (§3) |
| `derived/appgw_attacker_uris.txt` | Attacker request URIs at the edge | Yes | Yes (§4.1,§4.8) |
| `derived/window/` (94 slices, 26 GB) | Per-stream incident-window extracts | Yes (sampled + cited) | Yes (§4) |

## D. Source repositories (read-only)

| Repository | Type | Purpose | Coverage | Limitations | Incorp. |
|------------|------|---------|----------|-------------|---------|
| `ELK Logs/ELASTIC-LIVE-20261207/events/` (+ `security-alerts.ndjson`, `manifest.json`) | 47 NDJSON streams, 24,139,154 docs, ~70.4 GB | Primary endpoint/AD/app/k8s telemetry | 2026-11-30 → 12-07T15:48Z | dns_audit ends 18:49Z; app.provisioning empty in window | Yes |
| `Azure Logs/` | ~25 GB Sentinel/Defender XDR/Entra/M365/Activity/ARM | Cloud-native corroboration | Sentinel 12-06T02:00→12-07T08:00; XDR from 12-05 | Detection output (SecurityAlert/AlertInfo) absent | Yes |
| `Forensics Triage/extracted/` | 20 collections (11 KAPE + 5 metadata + 4 Linux/k8s/egress) | On-disk corroboration | 2026-12-07 collection | dc01 `.evtx` = 0; ws04 Prefetch absent | Yes |
| `Network Logs & PCAPs/` | 22 captures (~26 GB) + shipped Zeek/Suricata | Wire-level corroboration | 19 run captures + 3 baseline; all 15 hosts | Capture begins 18:48Z; rollover gaps; AGW obscures egress | Yes (v1.1 §3.4, §4.10, App F) |
| `Memory Dumps/` | 11 Windows images + 4 Linux process archives | In-memory corroboration | Volatility 3.2.28.2; structural ws01/dc01/fs01 | web01/ca01 strings-only; no hashdump/lsadump; ~3 MiB short | Yes (v1.1 §3.5, §4.10, App F) |
| `Forensics Image/` | 8 OS-disk images (staged) | Full-disk corroboration | lnx01/web01/k8s01/k8s02/egress01/ca01/dc01/fs01 | ws01–ws07 not staged; no `$MFT`; no carving | Yes (v1.1 §3.6, §4.10, App F) |

## E. Prior/sibling task artefacts (NOT reporting inputs; preserved)

| File | Task | Action |
|------|------|--------|
| `task_plan.md`, `findings.md`, `progress.md` (dataset root) | ELK export **restoration** (Phase 2) | Reviewed for awareness only; **not modified** |
| `restore/` | Restoration working artefacts | Not relevant to reporting; not modified |
| `Azure Logs/README.md` | Scope/release notes | Reviewed (scope, known gaps) |

## F. Artefacts that do **not** exist in this workspace (discovered, not assumed)

- No separate objectives file — the 10 objective titles are validated in `Qs_answers.md` / findings.
- No `samples/` tree at dataset root (the restore task has `restore/samples/`, unrelated).
- No prior `IR_Report.md`, no `reporting/` folder (both created by this task).
- The published ARTEX pentest narrative is **not present** anywhere in the authorised dataset.
