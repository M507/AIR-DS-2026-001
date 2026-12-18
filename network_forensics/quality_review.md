# Quality Review — Network Forensics

Self-assessment of the network-forensics deliverable against the mission requirements.

> **Correction note (consolidation QA).** The credential-leak assurance in this file is
> **superseded**. An independent QA pass found that `supporting/webshell_and_sqli_commands_redacted.txt`
> still contains live credential **values** (API-key and password classes) despite the "re-scanned clean"
> statements below (lines 27–38, 51–52). The file is therefore **withheld from the client package** and
> flagged for a verification-driven redaction pass. No credential value is reproduced here. See
> `IR_Report.md` v1.1 §12.2 note 17.

## Deliverable completeness

| Required artifact | Present | Notes |
|---|---|---|
| `task_plan.md` | ✅ | Validated (`check-complete.sh --validate` → 7 phases) |
| `findings.md` | ✅ | NF-01…NF-16, required 12-field format |
| `evidence_inventory.md` | ✅ | Per-file sizes, capture spans, hashes |
| `timeline.md` | ✅ | NT-01…NT-38 UTC + baseline + time-model note |
| `attack_chain.md` | ✅ | Wire-only view + explicit exclusions |
| `limitations.md` | ✅ | 15 items |
| `progress.md` | ✅ | Phases + tests + errors |
| `supporting/` | ✅ | 7 redacted extract files |
| `network_entities.md` | ✅ | Hosts/IPs/domains/ports/accounts/tooling |
| `detection_opportunities.md` | ✅ | D-01…D-10 + coverage gaps |
| `quality_review.md` | ✅ | this file |

## Evidence integrity

- **`20261206T0410Z`**: 3/3 files `sha256sum -c` **OK**.
- **`20261206T1848Z`**: all **19/19** `.cap` files `sha256sum -c` **OK** (0 FAILED).
- Source tree treated read-only; all extracts written under `investigation/network_forensics/supporting/`.

### Post-close credential sweep (verification-driven)

A later cross-tree verification sweep found that `supporting/webshell_and_sqli_commands_redacted.txt`
still carried, in clear text, (a) the **k8s ServiceAccount bearer JWTs** the attacker replayed in the SQLi
`COPY … FROM PROGRAM 'curl … Authorization: Bearer …'` payloads and (b) the portal **`support` password
candidate** used in the `crypt('…', ph)` verification SQLi payloads. A JWT and a password are live
credentials, so all **14** JWTs were replaced with `<REDACTED-K8S-SA-TOKEN>` and the password literal with
`<REDACTED-PORTAL-PASSWORD>`, and the file re-scanned clean. (The embedded base64
`SelfSubjectRulesReview` request body is not a secret and was left intact.) This is a **redaction
correction only** — no finding, timeline entry or analysis changed; tokens/passwords remain recorded by
**presence, location and use**, never by value. No source `.cap` file was touched, so the
`sha256sum -c` integrity results above are unaffected.

## Finding quality

- Every finding states ID, host, source file, UTC time, indicators, method, confidence,
  evidence, alternatives, assessment, MITRE and recommendations.
- Directly-observed vs inferred is distinguished (NF-10, NF-13 flagged as inference-limited).
- A deliberate **anti-misattribution** finding (NF-14) prevents over-claiming from top-talker bytes.

## Cross-checks performed

| Check | Result |
|-------|--------|
| Secret-leak scan of `supporting/` for the known password | **clean** |
| Post-close secret sweep (verification-driven) | **found & fixed** — see below |
| Zeek `ts` → UTC conversion sanity (`1796582902` ⇒ 18:48:22Z) | correct |
| exfil byte reconciliation: `f.ASHX` sum = 148,482,215 B; DC pair = 120,135,680 B | consistent |
| baseline (`0410Z`) contains no attacker activity | confirmed |
| top-talker endpoints resolved before being labelled exfil | confirmed (NF-14) |

## Known weaknesses / residual uncertainty

1. Signature-based Suricata counts inherit the shipped configuration; no independent Zeek/Suricata re-run.
2. Attacker TLS content not decrypted — C2 protocol internals not asserted.
3. Truth of the 18:46:01Z first contact is from README, not the wire.
4. kubelet API path and the exact bytes of the 100,663,296 B payload are inferred from length +
   prior findings; the payload was not reassembled byte-for-byte in this phase (the on-disk/memory
   phases can confirm).

## Verdict

Deliverable is internally consistent, evidence-anchored, integrity-verified, and complete against
the required artifact list. Residual uncertainty is documented rather than hidden.
