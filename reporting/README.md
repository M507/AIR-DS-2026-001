# AIR-DS-2026-001 — DFIR Delivery Package

**Investigation:** ARTEX vs Mizan Chain · **Report version:** 1.1
**Attack window:** 2026-12-06T18:46Z → 2026-12-07T00:05Z (UTC; ROE-MIZAN-CHAIN)

This folder is the **client delivery package**. It contains one authoritative report plus a small set of
client-facing supporting files. Internal working notes, agent planning files and QA commentary are kept
out of the client set (see *Internal (not for distribution)* below).

## Client-facing contents

| File | What it is |
|---|---|
| **[`IR_Report.md`](IR_Report.md)** | **The authoritative DFIR report (v1.1)** — executive summary through Appendices A–F. This is the single source of record. |
| [`IOCs.md`](IOCs.md) | Consolidated indicators of compromise (quick-reference subset of report §7). |

The report is **self-contained for the findings**: the executive summary, methodology, evidence coverage,
all findings, the attack chain, the master timeline, the entity and ATT&CK assessments, impact, control
assessment, limitations and recommendations are all stated in it, with per-claim evidence references
resolved in Appendix A. Appendices: A (evidence index), B (objective validation), C (data sources),
D (reproducible queries), E (glossary), F (additional-phase finding register).

## Report lineage

| Version | Status |
|---|---|
| **1.1** | **Current / authoritative** — folds in the network, memory and disk forensic phase and the cross-source correlation. |
| 1.0 | Superseded. Preserved at `archive/IR_Report_v1.0.md`. |
| `report.md` (prior §1–§11 briefing) | Superseded. Preserved in the investigation tree. |

The v1.1 report is maintained at two locations in the investigation tree, kept byte-identical
(sha256 `b1115574…`): `../IR_Report.md` (dataset root) and `IR_Report.md`. The copy in
this package is the same bytes.

## Handling and credential hygiene

- **No credential or secret values are reproduced in `IR_Report.md` or `IOCs.md`** — only the fact and
  location of exposure.
- Residual cleartext credential values exist in **internal derived extracts** (the `supporting/` files of
  `../network_forensics/`, `../memory_forensics/` and
  `../disk_forensics/`, and the prior outputs named in report §12.2 note 17). Those trees
  are **excluded from this package** and flagged for a separate, verification-driven redaction pass.

## Client inputs still required (not fabricated)

The following fields are **not specified in the source material** and must be supplied by the client
before external distribution:

| Field | Current value | Action needed |
|---|---|---|
| Classification label | *Not specified* (report cover) | Apply the client's classification/marking. |
| Prepared-by / author signature | *Digital Forensics and Incident Response* (generic) | Name the accountable author and approver. |
| Approval / sign-off date | *None* | Obtain sign-off. |
| Distribution list | *None* | Confirm recipients. |

## Internal (not for distribution)

| Path | Contents |
|---|---|
| `internal/` | Prior reporting-sub-phase process documents (`task_plan.md`, `progress.md`, `quality_review.md`, `source_inventory.md`, `findings_matrix.md`) and the independent consolidation QA (`qa_report.md`). |
| `archive/` | Preserved prior versions: v1.0 report and the pre-consolidation copies of the investigation registers, plus the additional-phase originals backed up before correction. |

---

*Read-only investigation. All six evidence repositories (`ELK Logs/`, `Azure Logs/`, `Forensics Triage/`,
`Network Logs & PCAPs/`, `Memory Dumps/`, `Forensics Image/`) were treated as read-only; no original
evidence was modified.*
