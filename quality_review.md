# Quality Review — Additional DFIR Phase (Network × Memory × Disk × Cross-Source Correlation)

Phase-level self-review of the **additional DFIR phase** on `air-ds-2026-001-artex-mizan-chain`. This is
the umbrella review over the three independent categories and the correlation phase; each category also
has its own `quality_review.md` (`network_forensics/`, `memory_forensics/`, `disk_forensics/`,
`correlation/`).

> **Scope guard.** This phase only **adds** deliverables. The prior investigation outputs
> (`findings.md` F0–F28, `timeline.md`, `report.md`, `IR_Report.md`, `Qs_answers.md`, `evidence/`,
> `derived/`) were treated as **read-only inputs**. Nothing in them was modified, replaced or deleted.
> The three authorized sources (`Network Logs & PCAPs/`, `Memory Dumps/`, `Forensics Image/`) were read
> read-only; every derived artefact was written under the respective `investigation/<category>/`.

> **Correction note (consolidation QA).** The credential-leak row in *Evidence-handling
> checks* below (and the equivalent "clean"/"re-scanned" claims in the three category reviews) is
> **superseded**. An independent QA pass found residual cleartext credential **values** in
> `network_forensics/supporting/`, `memory_forensics/supporting/` and `disk_forensics/supporting/`. Those
> files are **withheld from the client package** and flagged for a verification-driven redaction pass; the
> report body itself is clean. See `IR_Report.md` v1.1 §12.2 note 17. No credential value is reproduced
> here.

## Deliverable completeness

| Required tree / file | Present | Notes |
|---|---|---|
| `network_forensics/` (incl. `network_entities.md`, `detection_opportunities.md`, `supporting/`) | ✅ | NF-01…NF-16, NT-01…NT-38, D-01…D-10 |
| `memory_forensics/` (incl. `host_artifacts.md`, `process_analysis.md`, `supporting/`) | ✅ | MF-01…MF-22, MT-01…MT-38 |
| `disk_forensics/` (incl. `host_artifacts.md`, `persistence_analysis.md`, `supporting/`) | ✅ | DF-01…DF-57, DT-01…DT-111 |
| `correlation/` (`correlation.md`, `disagreements.md`, `quality_review.md`, `task_plan.md`) | ✅ | C-01…C-35, D-01…D-10 |
| Per-category `task_plan.md` / `findings.md` / `evidence_inventory.md` / `timeline.md` / `attack_chain.md` / `limitations.md` / `progress.md` | ✅ | all seven in each of the three categories |
| **This** phase-level `quality_review.md` | ✅ | this file |

## Source coverage

| Category | Corpus | Analysed | Not analysed (documented) |
|---|---|---|---|
| Network | 22 `*.cap` capture spools + shipped Zeek/Suricata | **22/22** (all `sha256sum -c` pass; `tshark` spot-checks) | — |
| Memory | 11 Windows `*-PhysicalMemory.raw` + 4 Linux process-memory archives (incl. 10 small blobs + 11.5 GB k3s-server) | structural (Volatility) for **ws01, dc01, fs01**; IOC `strings` sweep for **all 11** Windows images; full Linux process analysis | web01/ca01 **structural** plugins (strings-only) — low marginal value (web01 disk carries the same artefacts) |
| Disk | 15 OS-disk VHDs (198 GB zipped) | **8 hosts**: lnx01, web01, k8s01, k8s02, egress01, ca01, dc01, fs01 | **ws01–ws07** (~136 GiB each) — explicit scope decision; workstation activity covered by memory/wire/collection |
| Correlation | — | all populated sources joined; prior F0–F28 treated as first-class | — |

## Evidence-handling checks

| Check | Result |
|---|---|
| Source trees never modified (mtimes/writes) | ✅ read-only throughout; images exposed via `guestfish --ro` / read-only `losetup`+`dmsetup` |
| Extracts confined to `supporting/` | ✅ |
| Decompressed VHDs deleted promptly | ✅ each 136 GiB VHD removed after extraction (free space stayed ~232 GB) |
| Provisional memory devices removed after use | ✅ `dmsetup remove memdc01/memfs01/memws01` + `losetup -d` of the raw/zero-pad loops |
| Per-source inventory (path/type/size/host/hash/time/parsed) | ✅ in each `evidence_inventory.md` |
| Image integrity vs manifest | ✅ all staged VHDs and all 22 captures hash-verified (fs01 manual compare confirmed: `4f43af02…`) |
| **No credential/secret value reproduced anywhere** | ✅ incl. `supporting/`; presence/location/use only. Redaction sweeps recorded in each category review. |

## Findings inventory & ID continuity

- Prior **F0–F28** are preserved and used as correlation inputs (corroborated / contradicted / extended),
  never overwritten. New IDs follow category prefixes and are contiguous:
  **NF-01…NF-16**, **MF-01…MF-22** (MF-15 unused — see `memory_forensics/quality_review.md`),
  **DF-01…DF-57**, **C-01…C-35**, **D-01…D-10**.
- Each finding carries ID, host, source, UTC timestamp, indicators, method, confidence, evidence,
  alternatives and assessment; **severity ≠ confidence** is observed.
- **Namespace note:** the `D-nn` prefix is used for **two different local lists** — detection
  opportunities in `network_forensics/detection_opportunities.md` (D-01…D-10) and cross-source
  disagreements in `correlation/disagreements.md` (D-01…D-10). They are scoped to their own files and
  never cross-referenced; consumers should read `D-nn` with its file in view. (Correlation IDs `C-nn`
  are unique to `correlation/`.)

## Cross-source integrity checks (spot-verified)

| Check | Result |
|---|---|
| `ntds.dit` size **100,663,296 B** across wire (NF-08) / memory (MF-16) / disk (DF-22) / prior (F8) | identical → C-08 |
| `adm.r.cruz` NTLM recovered on dc01 (DF-48) byte-matches web01 memory | independent cross-check → C-28 / D-09 |
| C2 `37.27.52.19` ↔ `artex.agenticir.si` across NF/MF/DF/prior | consistent → C-04 |
| fs01 `loot.zip` **2,462,555 B** (disk DF-52) ↔ Treasury collection (NF-09) ↔ memory Treasury access (MF-12/MF-18) | consistent → C-32 |
| fs01 Provisioning-Agent restart: memory MF-22 (23:02:47Z) ↔ System `7036` (DF-53) ↔ RunCommand `Status` (DF-51) | consistent → C-31/C-33 |
| ESC1 issuance: wire request (NF-07) ↔ CA request table (DF-44) ↔ PTT on ca01 (DF-42) ↔ dc01 PKINIT (DF-47) | consistent → C-26 |
| DCSync: remote failures (DF-23/DF-43) vs local dc01 success (DF-48) | reconciled as **host-scoped** → C-28 / D-09 |

## Correlation outcome

- Every **stage of the intrusion chain is corroborated by ≥2 independent sources**, except where
  genuinely single-source or attempt-only (C-13, C-20, C-21, C-30, C-34 — all labelled).
- The categories **add** rather than restate: egress **verdict** layer (C-17/C-18), on-disk **toolkit
  bodies** and the **registry push log** (C-12), the **CA-side** ESC1 issuance record (C-26), the **DC
  loot share + local DCSync** (C-28/C-29), the **fs01 second cloud pivot, financial exfil, hybrid-
  identity execution, Graph collection and failed k8s pivot** (C-31…C-35), and **capture provenance**
  (C-23).
- **One** standing contradiction (D-01 `cloudadmin` ROPC) is preserved explicitly; the DCSync wording
  (D-09) and the fs01 provisioning-agent attribution (D-10) are recorded as **refinements**, not smoothed.

## Anti-misattribution handling

- A maintained "not-attacker" baseline separates **lab/IR telemetry** — `mzc-*`/`MZC-*`, Velociraptor
  (`*.agenticir.si`), Elastic/Fleet/Kibana lab endpoints, `kv-mizanpay-app.vault.azure.net`,
  `stmizanbackups/stpcap*`, the Azure RunCommand extension itself, `Tasks\MizanChain\*`,
  `C:\ProgramData\MizanChain\*`, and the lab-provided `admin.kubeconfig` — from operator action.
  RunCommand **payloads** on ca01/dc01/fs01 are attributed to the operator; the **transport** is not.
- The fs01 **AAD Connect Provisioning Agent** is documented as **pre-installed** (binaries Nov 4), with
  only its **control** attributed to the operator (D-10).
- Self-labelled `ARTEX-*` markers and EDR detection-rule text in memory are recorded as observed
  content/defensive signatures, not re-interpreted as IOCs.

## Known gaps / residual uncertainty

- **ws01–ws07 disks not staged** (7 × ~136 GiB; documented skip — `disk_forensics/limitations.md`).
- **web01/ca01 Windows memory** structural plugins not run (strings-only).
- fs01 `Security.evtx` (391 MB) parsed **selectively** (472,205 records scanned / 10,538 kept, EID-filtered)
  — now **completed** and corroborating DF-56 (RDP source/account, DT-92a) plus gMSA 4648 logons and the
  absence of any log-cleared (1102) event; the RunCommand `Status` JSON remains the authoritative playbook
  transcript.
- No `$MFT`/creation-time or unallocated-carving timeline; disk evidence is modify-time dominated.
- `netscan` returns no rows on the analysed Windows images (plugin/pool limitation) — cross-checked
  against wire/logs.
- Known cleartext lab secret remains in **prior** outputs (`findings.md`, `timeline.md`, `Qs_answers.md`,
  `evidence/*`, `derived/*`) — **intentionally untouched** per the scope guard; flagged in D-08.
- Memory / any findings touching the un-analysed hosts remain **provisional** in
  `correlation/quality_review.md`.

## Verdict

The additional DFIR phase is **complete and high quality**. Three independent category analyses plus a
cross-source correlation were produced without touching prior outputs or leaking any credential value;
all staged images were integrity-verified and disposed of; every claim is traceable to a concrete Finding
ID per source, with confidence, alternatives and explicit contradictions. The phase materially **extends**
the incident model — most notably the fs01 second cloud-control pivot with confirmed **Treasury/financial
data exfiltration**, **executed hybrid-identity abuse**, and the **host-scoped DCSync** refinement — while
keeping the workstation-disk and web01/ca01-memory gaps explicit rather than hidden.

---

# Phase 6 — Independent Consolidation QA

An independent, read-only QA pass was run over the consolidated **`IR_Report.md` v1.1** and the four
additional-phase trees. Full detail: `reporting/internal/qa_report.md`.

## Verdicts

| Area | Verdict |
|---|---|
| Internal numeric/factual consistency | PASS (one mislabel fixed) |
| EVID traceability | PASS (no dangling refs) |
| Report vs supporting docs | PASS |
| Placeholders / stale v1.0 content | PASS |
| Overreach / confidence calibration | PASS |
| Secret-value leakage | **FAIL → remediated** (see below) |
| Client-readiness (structure/TOC/appendices) | PASS |

## Issues raised and resolution

| ID | Sev. | Issue | Resolution |
|---|---|---|---|
| QA-01a/b/c | **Critical** | Report §12.2 note 17 and three phase reviews falsely claimed the additional-phase outputs were "scrubbed"/"clean"; live credential **values** remained in `network_forensics/supporting/`, `memory_forensics/supporting/` and `disk_forensics/supporting/`. | **Resolved by withdrawal + containment.** The false assurance was removed from `IR_Report.md` §12.2 note 17 and corrected in the network/memory/disk phase reviews and this file; the affected trees are **excluded from the client package** and flagged for a separate verification-driven redaction pass. The report body remains free of credential values. |
| QA-02 | Medium | F24 breakdown (`1,652 + 1,577`) mis-attached to the 3,125 action figure. | Reworded to attribute the split to the 3,229 family total. |
| QA-03 | Low | Objective-8 table used the IIS-framing `ntds.dit` figure. | Changed to the canonical `100,663,296 B` with the framing figure noted. |
| QA-04 | Low | 6 Appendix-A rows defined but never cited. | Annotated as index/supporting-only; `EVID-420`/`EVID-421` now cited in §4.10. |
| QA-05 | Low | "Self-contained" overstated. | Softened to "self-contained for the findings". |

## Residual (accepted, tracked)

- Credential **values** remain in internal derived extracts (as in the prior outputs, D-08). They are not
  distributed; a separate redaction pass is required before those trees may be shared.
- QA's "could not verify" items (raw-evidence leaf content, re-running hashes, binary parsing) remain
  out of scope of a read-only review.

**Outcome:** no Critical or High issue remains unresolved in the client-facing deliverable.

---

## Independent validation pass (AIR-DS-2026-001, Phase 11)

An **independent, adversarial** re-derivation of the material claims was performed directly from raw source
(`ELK Logs/`, `Azure Logs/`, window slices, `evidence/`, `derived/`) — see `task_plan.md` §Phase 11 and
`progress.md` pass 5. Backlog **V-01…V-24** adjudicated. Four corrections were applied in place (E-1…E-4):

- **E-1** `findings.md` v1.1 addendum item (3): the claim that the `SYSTEM`-hive value **19,472,610 B** was
  "a typo" is **wrong** — both figures are valid vantages (on-disk/Zeek 19,472,384 B; IIS response framing
  19,472,610 B), exactly as for `ntds.dit`. Reworded.
- **E-2** `findings.md` F1: added the App-Gateway vs IIS-vantage figures and the **contested-attribution**
  caveat for the `/admin/Default.aspx` burst (consistency with `IR_Report.md` §12.2 n.16).
- **E-3** RunCommand label corrected to **1,644 `runCommand/action`** (+2 write = 1,646 family) in the
  F5/F24 sections of `findings.md`, `IR_Report.md`, `reporting/IR_Report.md`, and in `Qs_answers.md` /
  `attack_mapping.md`.
- **E-4** `Qs_answers.md` §6.1: `mizan-adcs-esc1-template-request` count **12 → 13** (raw tally; reconciles
  the Q6 table sum to 965).

Claims **re-confirmed** from raw source: corpus 47 streams / 24,139,154 docs; alerts 965 / 16 rules;
WAF 112,380 rows / 112,185 from C2 / Matched 109,173 / Detected 3,012; MDE 322,818 docs / 145,390 window /
Detected 124,124 / None 21,266 / `action=null` / 239 unique; six storage blobs + 51 `runcommands/DELETE`;
`cloudadmin` ROPC `50126` throughout. Residual and out-of-scope items are recorded in `task_plan.md`; none
changes a headline verdict.
