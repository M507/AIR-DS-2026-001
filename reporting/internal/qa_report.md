# Independent QA Review — `IR_Report.md` v1.1 (AIR-DS-2026-001)

**Reviewer role:** independent, skeptical QA of the client-ready deliverable.
**Artifact under review:** `investigation/IR_Report.md` (v1.1, 2,159 lines).
**Scope of this review:** read-only. Only this file (`research/qa_report.md`) was created. No source, report, evidence or phase file was modified.
**Method:** full read of `IR_Report.md`; cross-check against `findings.md`, `timeline.md`, `entity_inventory.md`, `attack_mapping.md`, `data_sources.md`, the four additional-phase deliverables (`network_forensics/`, `memory_forensics/`, `disk_forensics/`, `correlation/`), the reconciliation notes, and a filesystem secret scan of the report + all four phase trees.
**Credential handling:** per instruction, no credential *value* is reproduced anywhere in this QA file — only presence, file and line.

---

## 1. Verdicts by task area

| # | Task area | Verdict | One-line rationale |
|---|---|---|---|
| 1 | Internal numeric / factual consistency | **PASS (with one minor defect)** | All headline figures reconcile (NTDS.dit 100,663,296/100,663,523; lsass.dmp 181,334,899; loot.zip 2,462,555; RunCommand 1,646; WAF 112,185/112,380; `$MFT` hive sizes; exfil ~179 MiB vs 148,482,215 B). One ambiguous breakdown (F24, line 549). |
| 2 | EVID-nnn traceability to Appendix A | **PASS** | No dangling `[EVID-nnn]` (118 cited IDs all resolve); no duplicate Appendix-A rows. 6 defined rows are never cited (reverse gap — minor). |
| 3 | Report vs supporting docs | **PASS** | Correlation verdicts in Appendix F.4 (§F4, lines 2107–2121) match `correlation/correlation.md` row-for-row (29 corroborated / 4 partial / 1 single-source / 1 contradicted); D-01…D-10 match `disagreements.md`; NF/MF/DF registers align. |
| 4 | Placeholders / stale v1.0 content | **PASS** | No TODO/TBD/XXX/"three planes"/"not downloaded"; the only `<…>` tokens are legitimate command templates and redaction placeholders. "6 evidence planes" is consistent throughout (lines 14, 153, 185, 1675). |
| 5 | Overreach / higher confidence than evidence | **PASS** | Confidence labels track source strength; the single-source claim (C-21) is explicitly labelled single-source; the `cloudadmin` ROPC contradiction is preserved, not smoothed over. Exec summary correctly frames ARTEX as a simulated operator under ROE. |
| 6 | Secret-value leakage (report + phase dirs) | **FAIL** | The report body is clean, **but** the four phase trees still contain cleartext credential/secret values and the report + quality reviews assert the opposite ("scrubbed"). See QA-01. |
| 7 | Client-readiness (structure / TOC / appendices / internal commentary) | **PASS (minor notes)** | Complete H2 structure + TOC; anchors correct; Appendices A–F present; no internal QA/planning/agent commentary in the report body. |

**Overall:** a strong, well-calibrated, internally consistent report. The single material defect is the **false scrubbing assurance** (QA-01): the report tells the client the additional-phase outputs are redacted while live secret values remain in them and three phase quality reviews claim a "clean" scan that did not cover those value classes.

---

## 2. Issue table

Severity key: **Critical** = must fix before client delivery; **High** = should fix; **Medium** = clarity/traceability; **Low** = polish.

| ID | Severity | Location (file:line / section) | Issue | Suggested fix |
|---|---|---|---|---|
| QA-01a | **Critical** | `IR_Report.md:1589–1590` (§12.2 note 17); `network_forensics/quality_review.md:27–38, 51–52` | Report states "*the additional-phase outputs are scrubbed*" and the network review states the supporting file was "re-scanned clean". Both are **false**. `network_forensics/supporting/webshell_and_sqli_commands_redacted.txt` still holds **20 lines carrying a live `mzp_live_*` API-key value**, **2 carrying a `kyc_*` API-key value**, and **2 carrying a cleartext portal password candidate** (values withheld). The sweep only covered JWTs + one portal password, never the API-key classes. | Run a verification-driven scrub (extract-candidate → redact → assert-zero-survivors) over **all** phase trees including API-key/webhook/SAS/password patterns; then correct §12.2 note 17 and the network quality review. Until then, remove the scrubbing assurance. |
| QA-01b | **Critical** | `disk_forensics/quality_review.md:55–88` (esp. "clean ✔"); `disk_forensics/supporting/lnx01_tmp_scripts_redacted.txt:1739` | File carries a **cleartext password-spray list including a recovered domain account password** (line 1739), plus **3 raw JWTs** (`eyJ…`) elsewhere in the file. The disk review asserts `disk_forensics/` is "clean" for credentials/JWTs. | Redact the password-candidate list line and the raw JWTs; re-scan; correct the "clean" claim. |
| QA-01c | **High** | `memory_forensics/quality_review.md:40–68` (esp. "re-scans clean"); `memory_forensics/supporting/ws04_mem_strings_utf16.txt` (27 lines), `ws04_mem_strings_ascii.txt`, `ws07_mem_strings_utf16.txt`, `web01_mem_strings_utf16.txt`, `dc01_mem_strings_utf16.txt`; `lnx01_memory_attacker_cmds.txt` | Memory strings files still contain the **`adm.r.cruz` cleartext domain password** (many lines) and, in `dc01_mem_strings_utf16.txt`, a second cleartext password (5 lines); `lnx01_memory_attacker_cmds.txt` still contains a cleartext password. The review states these exact value classes were replaced and the tree re-scans clean. | Complete the strings-sweep redaction (these files are produced by an automated sweep — the redactor missed the values), re-scan, correct the review. |
| QA-02 | Medium | `IR_Report.md:549` (§F24) | Numeric mislabel: "*3,229 RunCommand-family records, 3,125 `runCommand/action` — 1,652 by SP `782c556c` and 1,577 by `cloudadmin`*". The breakdown `1,652 + 1,577 = 3,229` is the **family** split, but the em-dash attaches it to the **3,125** action figure, which cannot sum to it. | Reword to attribute the breakdown to the family total, e.g. "3,229 family records (1,652 SP / 1,577 cloudadmin), of which 3,125 are `runCommand/action`". |
| QA-03 | Low | `IR_Report.md:1519` (§11 Objective 8 table) vs `IR_Report.md:770, 752, 64` | Objective table quotes `NTDS.dit 100,663,523 B` (IIS-framing vantage) while the headline/exec summary use `100,663,296 B` (wire/on-disk). Both vantages are correctly reconciled at lines 750–751 and 765–770, but using the alternate figure in the objective table invites confusion. | Use the canonical `100,663,296 B` in the objective table, or annotate "(IIS framing; wire 100,663,296 B)". |
| QA-04 | Low | Appendix A (lines ~1689–1826) | 6 evidence rows are **defined but never cited** in the body: `EVID-063`, `EVID-092`, `EVID-106`, `EVID-162`, `EVID-420`, `EVID-421`. This is a reverse-traceability gap (index entries with no in-text anchor). | Either cite them at the relevant statements or mark them as "supporting only" in the index. |
| QA-05 | Low | `IR_Report.md:19–25` (self-containment note) vs body | The report claims to be "self-contained" yet repeatedly cites internal working paths (`investigation/findings.md`, `derived/…`, `evidence/*`, `Qs_answers.md`). This is a deliberate design choice, but a client-facing "self-contained" claim is slightly overstated. | Soften to "self-contained for findings; per-claim provenance preserved in the investigation tree" (already partly stated). |

---

## 3. Evidence for the verdicts (file:line citations)

**Task 1 — numeric consistency (spot checks performed):**
- `ntds.dit`: 100,663,296 B (transferred) vs 100,663,523 B (IIS response framing) — explicitly reconciled at `IR_Report.md:750–752, 765–770`; secondary use at 1519 (see QA-03).
- `lsass.dmp` 181,334,899 B — consistent: report 503, 1082; `disk_forensics/findings.md:999`, `host_artifacts.md:217`, `timeline.md:156`.
- `loot.zip` 2,462,555 B — consistent (9 occurrences).
- RunCommand: 1,646 attack-window (report 555, 64); family 3,229 / action 3,125 (report 549 — see QA-02).
- Exfil: edge ~179 MiB (AppGW 187,528,687 / IIS 186,922,321) vs wire 148,482,215 B `f.ASHX` subset — reconciled at `IR_Report.md:765–772`.
- Detection figures: 965 alerts / 16 rules / 239 MDE detections — consistent with `findings.md:240, 244, 326`.

**Task 2 — traceability:**
- Every `[EVID-nnn]` in the body resolves to an Appendix A row (automated set-difference empty).
- No duplicate Appendix-A IDs (the apparent `EVID-213` duplicate is the substring match of `EVID-213a`).
- 118 distinct cited IDs vs 124 defined rows → 6 uncited (QA-04).
- Appendix-A-referenced `evidence/*` and `derived/*` files all exist on disk (no MISSING paths; the earlier `security_tgt_4768_4771.txt` "miss" was a `.jsonl` extension mismatch — the report cites `.jsonl` correctly at line 439).

**Task 3 — report vs supporting docs:**
- Appendix F.4 (report 2107–2121) matches `correlation/correlation.md` verdicts exactly: 29 corroborated, 4 partially-corroborated (C-13, C-20, C-30, C-34), 1 single-source (C-21), 1 contradicted (C-24); report 947–949 states the same.
- D-01…D-10 table (report 2123–2134) matches `correlation/disagreements.md` (D-08 handling note mirrored at report 1589–1590; D-09 host-scoped DCSync at report 1596–1597).

**Task 5 — overreach:**
- C-21 explicitly labelled **single-source (cloud only)** at report 948, 2111; `correlation/quality_review.md:42` flags C-13/C-20/C-21/C-30 as low-source.
- `cloudadmin` ROPC handled as **CONTRADICTED** consistently at report 949, 1596, 2114 (and exec summary 122); no elevation to a confirmed theft.
- Local-vs-remote DCSync (D-09) presented as host-scoped refinement, both claims preserved (report 1596–1597).

**Task 7 — client-readiness:**
- TOC (report 29–53) enumerates sections 1–15 + Appendices A–F; anchors verified for §6.1 and Appendix F.
- Appendix headers present at 1689 (A), 1827 (B), 1857 (C), 1906 (D), 1936 (E), 1973 (F).
- No internal QA/planning/agent commentary: the only "QA" strings (lines 336–337) are the webshell filename `qa-probe.aspx`, not reviewer commentary.

---

## 4. What could NOT be verified

The following are explicitly **out of reach** of this read-only review and were **not** asserted either way:

1. **Leaf content of the 124 Appendix-A target files.** Existence of every cited `evidence/*` / `derived/*` path was confirmed, but I did not open each file to confirm the cited line/`_id` actually contains the stated datum.
2. **Cryptographic integrity of source evidence.** The `.cap` `sha256sum -c` results, VHD hashes and manifest comparisons reported in the phase quality reviews were **not re-run**; they are accepted as documented.
3. **Binary evidence content.** Memory images, full-disk VHDs and PCAPs were not parsed; all memory/disk/network statements were assessed at the level of the phase `.md` deliverables and the report, not the raw captures.
4. **The "downloaded but not staged" claim for ws01–ws07 disk images** (report §2.4) — the download event itself was not independently confirmable from the material reviewed.
5. **Whether the cleartext values leaking in the phase trees are the same value as the "known cleartext lab secret" named in D-08.** Adjudicating this would require reproducing the values, which is prohibited; the finding is therefore stated as "credential/secret *values* are present", not "the specific SMB secret is present".
6. **Content of the superseded v1.0 archive** beyond the reconciliation notes; stale-content checks were run against the v1.1 text only.
7. **Correctness of upstream findings/timeline assertions** (e.g. exact byte counts, ATT&CK technique assignments) — this review checks *internal consistency and traceability*, not re-derivation of every forensic claim from raw data.

---

## 5. Summary for the report owner

- **Blocking fix (do before delivery):** QA-01a/b/c — the scrubbing claims in `IR_Report.md` §12.2 and in the network/disk/memory quality reviews are not true; live API keys and cleartext passwords remain in `network_forensics/supporting/`, `disk_forensics/supporting/` and several `memory_forensics/supporting/*_mem_strings_*.txt` files. Either complete the scrub across all four trees (including API-key/webhook/SAS/password classes the sweep missed) or withdraw the assurance.
- **Recommended:** QA-02 (reword the F24 breakdown), QA-03 (canonical NTDS figure in the objective table), QA-04 (annotate or cite the 6 unused evidence rows), QA-05 (soften the "self-contained" wording).
- **No integrity or overreach defects found** in the report body; the report faithfully preserves the correlation verdicts and the single known contradiction.
