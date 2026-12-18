# Task Plan: Cross-Source Correlation (Network × Memory × Disk × Prior IR)

Durable roadmap for the **cross-source correlation phase** of the additional DFIR phase on
`air-ds-2026-001-artex-mizan-chain`. Read-only; consumes the three category outputs plus the prior
investigation (`investigation/findings.md` F0–F28, `timeline.md`, `entity_inventory.md`).

## Goal

Join the independent lines of evidence — **network** (Zeek/Suricata/PCAP), **memory** (physical images +
Linux process captures), **disk** (OS-disk VHDs) and the **prior** ELK/Azure/triage investigation — into a
single corroborated incident model. Every cross-source claim gets a **Correlation ID (C-xx)** with the
supporting Finding IDs, a concurrence verdict, and any **disagreements** recorded explicitly.

## Method

- One row per claim: `C-xx | claim | network ref | memory ref | disk ref | prior ref | verdict | notes`.
- Verdict vocabulary: **corroborated** (≥2 independent sources agree), **single-source**,
  **partially-corroborated**, **contradicted**, **unconfirmed**.
- Disagreements are recorded verbatim in `disagreements.md` (never smoothed over).
- UTC throughout; occurrence vs collection times preserved.

## Next Step

Correlation is **complete** for the eight staged disk hosts and the analysed memory images. Remaining
optional work: fold in any later web01/ca01 structural-memory results. Then produce the §13 completion
summary.

## Current Phase

Phase 4 — complete (fs01 results folded in: C-31…C-35, D-10).

## Phases

### Phase 1: Input inventory & schema
- [x] Confirm the set of consumerable findings/IDs from each category + prior
  (network NF-01…NF-16/NT-01…NT-38; memory MF-01…MF-22/MT-01…MT-38; disk DF-01…DF-57/DT-01…DT-111;
  prior F0–F28).
- **Status:** complete

### Phase 2: Correlation matrix
- [x] Build `correlation.md` (C-01…C-35).
- **Status:** complete

### Phase 3: Disagreements & gaps
- [x] Build `disagreements.md` (D-01…D-10, incl. `cloudadmin` contradiction, DCSync scope refinement,
  and the fs01 provisioning-agent anti-misattribution note).
- **Status:** complete

### Phase 4: Quality review & completion
- [x] `quality_review.md`; update category `attack_chain.md` cross-refs.
- [x] Re-check after fs01 disk/memory results landed (C-31…C-35; D-10).
- **Status:** complete

## Key Questions

1. Does the wire chain (SQLi→RCE→lateral→ADCS→k8s/registry) hold on **all three** new sources?
2. Do the **egress decisions** (egress01 proxy) match what the wire shows was attempted?
3. Is `ntds.dit` exfil **100,663,296 B** consistent across wire, disk, and memory?
4. Which host IDs/labels differ between sources (timezone, hostname vs FQDN)?
5. Are there any **contradictions** (esp. the `cloudadmin` ROPC contradiction, the host-scoped DCSync
   result, and firewall allow vs deny of C2)?

## Decisions Made

| Decision | Rationale |
|----------|-----------|
| Keep a separate `correlation/` folder | The user asked for a distinct cross-source correlation phase with Correlation IDs |
| Reuse the prior F0–F28 IDs as first-class inputs | The new phase must corroborate/contradict, not replace, prior work |
| Treat "DCSync failed" as host-scoped | Remote attempts failed (RPC 1825); local SYSTEM-context DCSync on dc01 succeeded — D-09 |

## Notes

- Do not modify prior outputs; reference them read-only.
- No credential/secret values reproduced; key names only.