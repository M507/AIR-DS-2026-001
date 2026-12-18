# Task Plan: Network Forensics (PCAP / Zeek / Suricata)

Durable roadmap for the network-forensics category of the additional DFIR phase on
`air-ds-2026-001-artex-mizan-chain`. Evidence is read-only.

## Goal

Produce an independent, evidence-grounded network-forensics analysis of the ARTEX vs
Mizan Chain PCAP corpus (`Network Logs & PCAPs/`, 20261206T1848Z run + 20261206T0410Z
pre-run baseline) — using Zeek logs, Suricata alerts and targeted packet inspection — with
a UTC timeline, an attack-chain narrative, network entities, detection opportunities and a
quality review, without touching prior investigation outputs.

## Next Step

Category complete. The memory and disk categories and the cross-source correlation phase are also
complete; see `../correlation/correlation.md` (C-01…C-35) and `../quality_review.md`.

## Current Phase

Phase 7 (complete)

## Phases

### Phase 1: Evidence Inventory & Environment

- [ ] Confirm presence and size of `Network Logs & PCAPs/20261206T1848Z` and `20261206T0410Z`
- [ ] Catalog every `.cap`, Zeek log set, Suricata output, `SHA256SUMS`, `capinfos.tsv`, `session-to-blob.tsv`
- [ ] Record per-file metadata (path, type, size, host, capture span) in `evidence_inventory.md`
- [ ] Record tool versions and host resources in `evidence_inventory.md`
- **Status:** complete

### Phase 2: Capture Integrity & Baseline

- [ ] Verify `SHA256SUMS` for both capture sets (read-only verification)
- [ ] Build per-host capture spans; identify rollover breaks vs README-documented gaps
- [ ] Quantify capture loss / drops from Zeek `capture_loss.log`
- **Status:** complete

### Phase 3: Zeek Log Analysis

- [ ] Aggregate conn/dns/http/ssl/files/kerberos/smb/pe/ntlm/dce_rpc across hosts
- [ ] Identify attacker C2, tooling downloads, credential/relay traffic, ADCS/Kerberos abuse on the wire
- [ ] Reconstruct exfil flows and web-shell HTTP activity
- **Status:** complete

### Phase 4: Suricata Alert Analysis

- [ ] Parse `fast.log`/`eve.json` across all capture sets; dedupe and rank signatures
- [ ] Separate true positives from noisy/decoder alerts; map to MITRE
- **Status:** complete

### Phase 5: Targeted Packet Deep-Dive

- [ ] Reconstruct key TCP streams (web-shell, exfil, kubelet, SMB) with `tshark`
- [ ] Extract/stage artifacts to `supporting/` (hashes, sizes, offsets) only where useful
- **Status:** complete

### Phase 6: Correlation & Timeline

- [ ] Normalize all events to UTC; build `timeline.md` with occurrence/collection/inferred distinction
- [ ] Correlate against prior `investigation/findings.md` and `timeline.md` (Correlation IDs)
- [ ] Document agreements and disagreements with prior ELK/Azure/triage findings
- **Status:** complete

### Phase 7: Synthesis, Detection & Delivery

- [ ] Write `findings.md`, `attack_chain.md`, `network_entities.md`, `detection_opportunities.md`, `limitations.md`
- [ ] Complete `quality_review.md`; validate every evidence reference
- [ ] Produce the §13 completion summary
- **Status:** complete

## Key Questions

1. Does the wire evidence corroborate the SQLi → Postgres `COPY ... FROM PROGRAM` initial access on `lnx01`?
2. Which flows carry the tools/C2 downloads and the ~179 MiB exfiltration, and do byte counts reconcile?
3. Do Suricata alerts independently flag the intrusion, and which signatures fire?
4. What capture gaps exist and which attack steps fall inside them?
5. Does the wire contradict any prior ELK/Azure finding?

## Decisions Made

| Decision | Rationale |
|----------|-----------|
| Use shipped Zeek + Suricata outputs rather than re-running (Zeek/Suricata not installed) | Preserves evidence, avoids re-derivation cost; PCAPs available for targeted re-checks via `tshark` |
| Analyze `20261206T1848Z` as the incident window and `20261206T0410Z` as pre-run baseline | README: 1848Z is the run capture; 0410Z is a short earlier Linux capture |

## Errors Encountered

| Error | Attempt | Resolution |
|-------|---------|------------|
|       | 1       |            |

## Notes

- Evidence is read-only. All extracts go under `supporting/`.
- Never reproduce credential/secret values; record presence/location only.
- State on disk is authoritative over conversation history.
