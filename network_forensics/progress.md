# Progress Log — Network Forensics

## Session (UTC)

### Phase 1: Evidence Inventory & Environment

- **Status:** complete
- **Started:** 06:57Z
- Actions taken:
  - Loaded `planning-with-files`; created `network_forensics/` deliverable tree with `supporting/`.
  - Confirmed `Network Logs & PCAPs/` present (25 GB): `20261206T1848Z` (run) + `20261206T0410Z` (baseline).
  - Catalogued 19 `.cap`, 21 Zeek sets (406 files/800 MB), 19 Suricata sets (76 files/1.2 GB).
  - Recorded tools and resources.
- Files created/modified: `task_plan.md`, `progress.md`, `findings.md`, `evidence_inventory.md`

### Phase 2: Capture Integrity & Baseline

- **Status:** complete
- Actions taken:
  - `sha256sum -c` on both `SHA256SUMS` → **22/22 OK, 0 FAILED**.
  - `capinfos -Tm` on the 0410Z baseline; per-host spans from `capinfos.tsv`.
  - Identified rollover breaks and end-of-capture times.
- Files created/modified: `evidence_inventory.md`, `limitations.md`

### Phase 3: Zeek Log Analysis

- **Status:** complete
- Actions taken:
  - Built `/tmp/opencode/zeek_tool.py`; extracted attacker flows/HTTP/DNS/SSL across all sets.
  - Reconstructed 48,402 attacker portal requests (XFF-aware); SQLi, uploads, web shells, ADCS, exfil.
  - Resolved `37.27.52.19=artex.agenticir.si`, `57.150.59.97=Azure Blob`, `191.215.36.104=es.agentic-ir.com`.
- Files created/modified: `supporting/zeek_attacker_*.txt`, `web01_attacker_summary.txt`,
  `webshell_and_sqli_commands_redacted.txt`, `web01_exfil_timeline.txt`

### Phase 4: Suricata Alert Analysis

- **Status:** complete
- Actions taken:
  - Parsed all `fast.log`; tabulated signatures (`supporting/suricata_signature_counts.txt`).
  - Confirmed baseline (0410Z) quiet; ranked hunting sigs for the run.
- Files created/modified: `supporting/suricata_signature_counts.txt`, `detection_opportunities.md`

### Phase 5: Targeted Packet Deep-Dive

- **Status:** complete (targeted)
- Actions taken:
  - Volume/timestamp extraction for exfil; endpoint resolution via DNS/SNI.
  - Full-packet reassembly limited to headline flows (documented in `limitations.md`).

### Phase 6: Correlation & Timeline

- **Status:** complete
- Actions taken: built `timeline.md`; recorded prior-investigation agreement; network-only scope kept.
- Files: `timeline.md`, `attack_chain.md`

### Phase 7: Synthesis, Detection & Delivery

- **Status:** complete
- Actions taken: wrote all required artifacts; validated; secret-scan clean.

## Test Results

| Test | Input | Expected | Actual | Status |
|------|-------|----------|--------|--------|
| SHA256 verify 1848Z | `sha256sum -c SHA256SUMS` | all OK | 19/19 OK | ✅ |
| SHA256 verify 0410Z | `sha256sum -c SHA256SUMS` | all OK | 3/3 OK | ✅ |
| ts→UTC sanity | `1796582902` | 2026-12-06T18:48:22Z | matches | ✅ |
| secret-leak scan | grep known password in `supporting/` | none | none | ✅ |
| baseline quiet | 0410Z suricata | only noise | 3 stream alerts | ✅ |

## Error Log

| Time (UTC) | Error | Attempt | Resolution |
|-----------|-------|---------|------------|
| 06:58Z | `rg -h` printed help (flag misuse) | 1 | used `rg --no-filename` |
| 07:00Z | Shell `awk date` pipeline broke on quotes | 1 | switched to Python ts conversion |
| 07:01Z | Em-dash rendered as U+FFFD in one line | 1 | rewrote line without the dash |

## 5-Question Reboot Check

| Question | Answer |
|----------|--------|
| Where am I? | Phase 7 complete (network category done) |
| Where am I going? | Memory then disk categories, then cross-source correlation |
| What's the goal? | Independent network analysis of the PCAP corpus |
| What have I learned? | See `findings.md` (NF-01…NF-16) |
| What have I done? | See phases above |
