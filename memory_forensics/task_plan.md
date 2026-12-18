# Task Plan: Memory Forensics (Windows physical + Linux process memory)

Durable roadmap for the memory-forensics category of the additional DFIR phase on
`air-ds-2026-001-artex-mizan-chain`. Evidence is read-only.

## Goal

Produce an independent memory-forensics analysis of the ARTEX vs Mizan Chain corpus
(`Memory Dumps/`, 166 GB: 11 Windows physical-memory images + process-memory archives for
lnx01, egress01, k8s01, k8s02) using `volatility3` and format-appropriate tools, yielding a
UTC timeline, attack-chain narrative, host artifacts, process analysis and quality review,
without touching prior investigation outputs.

## Next Step

Category complete. Cross-source correlation (`../correlation/`, C-01…C-35 / D-01…D-10) and the
phase-level `../quality_review.md` are delivered; the §13 completion summary has been produced.
(web01/ca01 structural plugins were not run — the web01 disk already carries the web shells/hashes;
recorded as a documented gap.)

## Current Phase

Phase 6 (complete) — Windows structural ws01/dc01/fs01 ✅; strings all 11 ✅; Linux complete ✅

## Phases

### Phase 1: Evidence Inventory & Environment

- [x] Catalog every memory file (raw images, zips, extracted dirs) with type/size/host/format
- [x] Record acquisition/collection metadata and available SHA-256 where present in the dataset
- [x] Verify `volatility3` runs, symbols fetch/cached, and record resource constraints (RAM/CPU)
- [x] Write `evidence_inventory.md`
- **Status:** complete

### Phase 2: Windows Memory — Host Overview

- [x] `windows.info` / `banners` per image to confirm build and capture host
- [x] Process listing (`pslist`/`pstree`/`cmdline`) for the high-value hosts
  (ws01 ✅, dc01 ✅, fs01 ✅; web01/ca01 structural plugins not run — strings-only, documented gap)
- [x] Baseline deviations: unusual parent/child, unsigned binaries, attacker paths
- **Status:** complete (web01/ca01 structural deferred — documented)

### Phase 3: Windows Memory — Targeted Artifacts

- [x] `netscan` (C2/beacon/lateral connections), `dlllist`, `svcscan`, `malfind` (handles/registry recorded
  as unavailable) — ws01 + dc01 + fs01 done (dc01/fs01 `netscan` header-only; limitation)
- [x] Carve in-memory artifacts (tools, scripts, shells) to `supporting/`
- [x] String sweeps for known attacker indicators (`mk.exe`/tool names/C2 IPs) — `ioc_tokens.txt`
- **Status:** complete (web01/ca01 structural deferred — documented; strings sweeps cover all 11)

### Phase 4: Linux Process Memory

- [x] Identify format of `lnx01`/`egress01` process-memory archives and `k8s01`/`k8s02` zips
- [x] Extract process images; analyse with format-appropriate tooling (strings, `/proc` context, base64 decode)
- [x] Recover attacker commands, dropped scripts and cluster-credential handling on lnx01
- **Status:** complete

### Phase 5: Correlation & Timeline

- [x] Normalize to UTC; build `timeline.md` (occurrence/create/modify/collection/inferred)
- [x] Correlate across hosts and against prior `investigation/findings.md`
- [x] **Cross-source** correlation formalised in `../correlation/` (C-01…C-35; `disagreements.md` D-01…D-10)
- **Status:** complete

### Phase 6: Synthesis & Delivery

- [x] Write `findings.md`, `attack_chain.md`, `host_artifacts.md`, `process_analysis.md`, `limitations.md`
- [x] Complete `quality_review.md`; validate evidence references
- [x] Produce the §13 completion summary (final deliverable)
- **Status:** complete

## Key Questions

1. Do memory artefacts confirm the poisoned `settlement-engine:1.4.0` image and the `kubeconfig`/SA abuse?
2. Is the web shell / attacker code resident in web01 or lnx01 memory, and can it be hashed?
3. Which C2/beacon endpoints are live in `netscan` for each host?
4. How do memory-captured processes/timestamps align with the wire and log timelines?
5. Does memory contradict any prior finding (e.g., the `cloudadmin` ROPC contradiction)?

## Decisions Made

| Decision | Rationale |
|----------|-----------|
| Prioritise dc01/ca01/web01/fs01/lnx01 over full-parity workstation sweeps first | Attack-critical hosts; RAM-limited (7.8 GB) so deep plugins must be staged |
| Use `volatility3` for Windows images | README confirms Windows `PhysicalMemory.raw` images |

## Errors Encountered

| Error | Attempt | Resolution |
|-------|---------|------------|
| Truncated dc01 ISF `5ABAED61…-1.json.xz` → Volatility `UnsatisfiedException` with *empty* message | 1 | Re-fetch matching `ntkrnlmp.pdb` (MSDL `<GUID><age>`) + rebuild ISF via `pdbconv`; re-ran plugins |

## Notes

- Read-only evidence; extracts under `supporting/`.
- Note RAM constraint (7.8 GB total) explicitly in `limitations.md` where it bounds plugin coverage.
