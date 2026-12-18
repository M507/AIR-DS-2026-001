# Investigation Folder 

This folder is the **single consolidated home** for the AIR-DS-2026-001 investigation. It contains the full
analysis of the six authorized sources — **`ELK Logs/`**, **`Forensics Triage/`**, **`Azure Logs/`**,
**`Network Logs & PCAPs/`**, **`Memory Dumps/`** and **`Forensics Image/`** — the
derived evidence, the reproducible scripts, and the answers to the investigation questions.

> **Canonical deliverable:** **[`IR_Report.md`](IR_Report.md)** (v1.1) is the single
> authoritative report. The earlier `report.md` briefing is **superseded** (preserved, not current).

## Start here

| File | What it is |
|---|---|
| **[`IR_Report.md`](IR_Report.md)** | **Canonical consolidated DFIR report (v1.1)** — executive summary → appendices A–F; single source of record. |
| **[`Qs_answers.md`](Qs_answers.md)** | **Concluding analysis** — comprehensive answers to all six questions in [`Qs.md`](Qs.md). |
| [`report.md`](report.md) | **Superseded** prior IR briefing (§1 executive summary … §11 Azure corroboration); see `IR_Report.md`. |
| [`findings.md`](findings.md) | Evidence-backed findings **F0–F28** (ELK → host-triage → Azure cloud). |
| [`timeline.md`](timeline.md) | Master chronological timeline (`[RC]`, `[MDE]`, `[HOST]`, `[AZ]` rows). |
| [`attack_mapping.md`](attack_mapping.md) | MITRE ATT&CK mapping (on-prem + host-triage + cloud tables). |
| [`entity_inventory.md`](entity_inventory.md) | Hosts / IPs / accounts / apps / k8s / tooling + credential-exposure register (no secret values). |
| [`data_sources.md`](data_sources.md) | 47 ELK streams + 20 triage collections + the `Azure Logs/` corpus inventory & gaps. |
| [`queries.md`](queries.md) | Reproducible read-only commands (§1–§16). |
| [`task_plan.md`](task_plan.md) / [`progress.md`](progress.md) | Phased plan (0–10) and per-session progress log. |
| [`environment.md`](environment.md) | Dataset layout and key paths. |
| [`Qs.md`](Qs.md) | The six questions (see `Qs_answers.md` for the answers). |

## Additional-phase forensic directories

| Folder | Contents |
|---|---|
| `network_forensics/` | 22/22 PCAP analysis — NF-01…NF-16 (Zeek/Suricata), evidence inventory and limitations. |
| `memory_forensics/` | 11 Windows + 4 Linux memory images — MF-01…MF-22 (Volatility 3). |
| `disk_forensics/` | 8 full-disk images — DF-01…DF-57 (read-only `libguestfs`). |
| `correlation/` | Cross-source correlation matrix C-01…C-35 and disagreements register D-01…D-10. |
| `reporting/` | Client delivery package, source inventory, findings matrix and QA records. |

## Evidence and working artefacts

| Folder | Contents |
|---|---|
| `evidence/` | 63 derived evidence files (`.txt`/`.jsonl`) with provenance — `security_*`, `runcommand_*`, `mde_*`, `windows_*`, `lnx01_*`, `ca01_*`, `fs01_*`, `azure_*`, `iis_*`, `appgw_bytes.txt`, `triage_inventory.txt`, … |
| `derived/` | `discovery.json` (per-stream inventory), `appgw_attacker_uris.txt`, and `window/<stream>.window.jsonl` incident-window slices. |
| `scripts/` | The extraction scripts used (`discover.py`, `security_pass.py`, `mde_extract.py`, `runcommand_extract.py`, `hostmap.py`, `rg_extract.py`, `extract_window.sh`). |

## Headline result

External operator **`37.27.52.19` (`artex.agenticir.si`)** exploited the Internet-facing **MizanPay** app (SQLi → PostgreSQL `COPY … FROM PROGRAM` RCE on `lnx01`) and escalated to **full compromise of Active Directory, the Kubernetes payments platform, and the Microsoft Entra tenant** within the 2026-12-06T18:46Z → 12-07T00:05Z window. The actor left durable footholds in **Entra** (two permanent Global Admins outside PIM + backdoor apps) and in **Kubernetes** (a poisoned production image), and exfiltrated **~179 MiB at the edge (NTDS.dit 100,663,296 B transferred)** plus a fleet-wide browser/DPAPI credential haul. **Microsoft Defender for Endpoint detected every stage, but nothing was blocked** — the failure was SIEM rule coverage and response enablement, not endpoint visibility.

*Read-only investigation. All six evidence repositories are analysed; the original evidence was never modified.
See [`IR_Report.md`](IR_Report.md) v1.1 for the consolidated, client-ready account.*
