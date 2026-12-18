# Task Plan: Disk Forensics (Forensics Image — OS disks)

Durable roadmap for the disk-forensics category of the additional DFIR phase on
`air-ds-2026-001-artex-mizan-chain`. Evidence is read-only.

## Goal

Produce an independent disk-forensics analysis of the ARTEX vs Mizan Chain `Forensics Image`
corpus (198 GB: 15 hosts, each an `osdisk-<host>.vhd.zst` inside a zip), recovering the
operating-system disk evidence — dropped tools, web shells, persistence, pipelined attacker
artefacts — with a UTC timeline, attack-chain narrative, host artifacts, persistence analysis
and quality review, without touching prior investigation outputs.

## Next Step

Fold the completed fs01 disk + memory results into the correlation phase and the phase-level
`quality_review.md`; produce the §13 completion summary. (No further host staging — ws01–ws07 are a
documented skip.)

## Current Phase

Phase 5/6 — **8 of 15 hosts analysed** (lnx01, web01, k8s01, k8s02, egress01, ca01, dc01, fs01);
ws01–ws07 explicitly not staged (documented in `limitations.md`).

## Phases

### Phase 1: Evidence Inventory & Tooling

- [x] Confirm `Forensics Image/` presence/download progress; catalog per-host zip (size, sha256 from HF)
- [x] Install/verify disk tooling (`qemu-utils`, `sleuthkit`, `zstd`, libguestfs); record versions
- [x] Document space/CPU/RAM budget and extraction policy (one host at a time)
- [x] Write `evidence_inventory.md`
- **Status:** complete

### Phase 2: Image Staging

- [x] For each priority host: unzip → `zstd -d` → expose VHD read-only via `guestfish`
  (lnx01, web01, k8s01, k8s02, egress01, ca01, dc01, **fs01** ✅; ws01–ws07 **not staged**, documented skip)
- [x] Identify partition layout and filesystem(s); mount or expose read-only
- [x] Record decompressed sizes, hashes and partition offsets per host (`evidence_inventory.md`)
- **Status:** complete for staged hosts

### Phase 3: Filesystem Inventory & Triage

- [x] Inventory OS/filesystem, users, installed software, timelines (MACB) for staged hosts
- [x] Pull attacker-relevant directories (web root, /tmp, /opt, k8s configs, home dirs, startup)
- [x] dc01: `C:\Temp` + `C:\Temp\artx` + RunCommand Status 119–151 + PSTranscripts (DF-46…DF-50)
- [x] fs01: `/CorpData/*`, `C:\Temp\i267` staging, event logs, `SYSTEM.hive`, RunCommand Status 0–202 (DF-51…DF-57)
- **Status:** complete for staged hosts

### Phase 4: Artefact & Persistence Recovery

- [x] Recover web shells, dropped binaries/scripts, kubeconfigs, SA tokens, poisoned image context
  (lnx01, web01, k8s01, k8s02, ca01, dc01, fs01)
- [x] Enumerate persistence (services, Run keys, cron/systemd, scheduled tasks, WMI, startup folders)
  (all staged hosts **negative**; cloud RunCommand = re-entry channel)
- [x] Hash recovered artefacts into `supporting/` (per-host inventories)
- **Status:** complete for staged hosts

### Phase 5: Correlation & Timeline

- [x] Normalize to UTC; build `timeline.md`
- [x] Correlate across hosts and with prior `investigation/findings.md`
- [x] **Cross-source** correlation formalised in `../correlation/` (Correlation IDs C-01…C-35;
  disagreements D-01…D-10 in `../correlation/disagreements.md`)
- **Status:** complete

### Phase 6: Synthesis & Delivery

- [x] Write `findings.md`, `attack_chain.md`, `host_artifacts.md`, `persistence_analysis.md`, `limitations.md`
  (all present and kept current as hosts complete)
- [x] Complete `quality_review.md`; validate evidence references
- [x] Produce the §13 completion summary (after remaining hosts or documented skip)
- **Status:** complete (8 hosts analysed; ws01–ws07 documented skip)

## Key Questions

1. Can the disk images confirm the poisoned `settlement-engine:1.4.0` image and the deployment path?
2. What persistence is written to disk on each host, and does it survive the run?
3. Are the web shell (`f.ASHX`) and dropped tooling still present and hashable on disk?
4. How do filesystem MACB timestamps align with the wire/log timelines?
5. Do disk artefacts contradict any prior finding?
6. **(fs01)** Did the operator exfiltrate Treasury/financial data, and did the hybrid-identity pivot
   succeed from fs01? → Yes: `loot.zip` (DF-52) and Entra app-secret creation (DF-53).

## Decisions Made

| Decision | Rationale |
|----------|-----------|
| Decompress/analyse one host at a time and delete the decompressed VHD after extraction | Zipped 198 GB; decompressed size uncertain and disk is finite |
| Prioritise lnx01, k8s01, k8s02, web01, dc01, ca01 first, then fs01 | Attack-critical hosts for the known chain |
| Read VHDs in place with `guestfish --ro` (no raw conversion, kernel `nbd` absent) | Saves ~127 GB scratch per host and keeps evidence read-only |
| Delete each decompressed VHD immediately after extraction | 136 GB per Windows host vs ~232 GB free after fs01 |
| **Do not stage the ws01–ws07 disks** | 7 × 136 GiB exceeds the budget; the same activity is evidenced from shipped workstation **memory** (MF-14/MF-19) and the fleet collection. Documented in `limitations.md`. |

## Errors Encountered

| Error | Attempt | Resolution |
|-------|---------|------------|
|       | 1       |            |

## Notes

- Read-only evidence; nothing in `Forensics Image/` is modified except decompression into scratch space.
- Downloaded zips are placed alongside the other evidence folders (not inside `investigation/`).
