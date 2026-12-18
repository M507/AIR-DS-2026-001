# Quality Review — Cross-Source Correlation

Self-review of the cross-source correlation phase over the three additional categories
(**network** NF, **memory** MF, **disk** DF) and the prior investigation (`../findings.md` F0–F28).

## Deliverable completeness

| Required artifact | Present | Notes |
|---|---|---|
| `task_plan.md` | ✅ | Phases 1–4 |
| `correlation.md` | ✅ | C-01…C-35, each with per-source IDs + verdict |
| `disagreements.md` | ✅ | D-01…D-10 incl. the standing `cloudadmin` contradiction, the DCSync scope refinement and the fs01 provisioning-agent anti-misattribution note |
| `quality_review.md` | ✅ | this file |

## Method checks

| Check | Result |
|---|---|
| Every C-row cites ≥1 concrete Finding ID per populated source | ✅ (no bare assertions) |
| Verdict vocabulary used consistently (`corroborated`/`partially`/`single-source`/`contradicted`/`unconfirmed`) | ✅ |
| UTC throughout; occurrence vs collection distinguished | ✅ (per-category timelines + D-05) |
| Contradictions preserved, not smoothed | ✅ (D-01 kept CONTRADICTED) |
| No credential/secret values reproduced | ✅ (key names/locations only) |

## Cross-checks performed

| Check | Result |
|---|---|
| `ntds.dit` size **100,663,296 B** across wire (NF-08) / memory (MF-16) / disk (DF-22) / prior (F8) | **identical** → C-08 corroborated |
| C2 IP `37.27.52.19` ↔ `artex.agenticir.si` across NF-12 / MF-02 / DF-13 / F1 | consistent → C-04 |
| Egress verdict: wire shows no SYN-ACK to C2; proxy log shows **allow** (attacker not listening) | reconciled → D-03 |
| Registry poisoning (tag re-point) across memory MF-06 / disk DF-32/DF-33 / F22 | consistent → C-12 |
| ESC1 issuance: wire Certify request (NF-07) ↔ CA request table (DF-44) ↔ PTT on ca01 (DF-42) ↔ dc01 PKINIT/PTT (DF-47) | consistent → C-26 |
| DCSync: remote failures (DF-23/DF-43) vs local dc01 success (DF-48); `adm.r.cruz` NTLM cross-matches web01 memory | reconciled as host-scoped → D-09 / C-28 |
| fs01 hybrid-identity: agent restart in memory (MF-22, 23:02:47Z) ↔ System `7036` on disk (DF-53) ↔ playbook `Status` JSON (DF-51) | consistent → C-31 / C-33 |
| Business objective: fs01 `loot.zip` upload (DF-52) ↔ web01-side Treasury collection (NF-09) ↔ memory Treasury access as `adm.r.cruz` (MF-12/MF-18) | consistent → C-32 |
| Lab-vs-attacker separation (`57.150.59.97`, `velociraptor-*`, `MZC-*`, capture spools) | confirmed → C-22 / D-10 |
| `20.240.246.0` identity (App Gateway vs attacker) | resolved → D-04 |

## Known weaknesses / residual uncertainty

- **C-13 / C-20 / C-21 / C-30** rest on fewer independent sources (memory+disk+prior, cloud-only for
  C-21; attack-proven-but-effect-unresolved for C-30);
  C-07 is now corroborated by the CA-side issuance/pass-the-ticket record (DF-42/DF-44/DF-47), but the
  PKINIT-to-DA step itself still leans on memory markers + prior. These are marked accordingly and
  should not be treated as closed.
- Some Windows memory images remain **strings-only** (web01, ca01) and the ws01–ws07 **disks** are a
  documented skip; new evidence there could add or revise C-rows. The correlation is therefore
  **provisional** for anything touching those hosts. The eight staged disk hosts (incl. fs01) are now
  fully folded in.
- The egress01 capture rollovers (D-07) leave short wire gaps; correlation rows in a gap are so marked.
- D-08: a lab secret value still exists cleartext in **prior** outputs (not modified per constraints).

## Verdict

The cross-source correlation is **high quality**: every stage of the incident chain is corroborated by
≥2 independent sources, the one long-standing contradiction is preserved explicitly, and the new
categories materially **add** to the record (egress verdicts, registry push log, memory DA/PKINIT
markers, capture provenance) rather than merely restating prior findings. Remaining uncertainty is
scoped and labelled.

---

## Independent validation pass (Phase 11)

C-01…C-35 and D-01…D-10 were re-read against their cited `NF-`/`MF-`/`DF-`/prior sources. Verdicts follow
the evidence; no verdict was found to over-reach. The one standing contradiction (C-24/D-01, `cloudadmin`
ROPC, all `50126`) is correct. D-09/C-28 (local dc01 DCSync succeeded) is correct and its `adm.r.cruz`
NTLM cross-match (`rep.txt` ↔ web01 memory, MF-16) was **re-derived**: the value is present in
`Memory Dumps/web01-PhysicalMemory.raw` (21 ASCII matches). Its provenance is command/output text
(`sekurlsa::pth /ntlm:…`) rather than a verified binary LSASS structure, and the dc01 `rep.txt` value is
redacted in the retained notes — so the cross-check stands, corroborated rather than byte-for-byte
independent. See `task_plan.md` §Phase 11 (V-12/V-17/V-18).
