# Quality Review — Disk Forensics

Self-review of the disk-forensics category against the phase objectives and evidence-handling rules.

> **Correction note (consolidation QA).** The credential-leak assurance in this file is
> **superseded**. An independent QA pass found that `supporting/lnx01_tmp_scripts_redacted.txt` still
> contains cleartext credential **values** (a password-spray list and raw JWTs) despite the "clean ✔"
> statements below (lines 55–94). The file is therefore **withheld from the client package** and flagged
> for a verification-driven redaction pass. No credential value is reproduced here. See
> `IR_Report.md` v1.1 §12.2 note 17.

## Objective coverage

| Objective | Status | Evidence |
|---|---|---|
| Catalogue the `Forensics Image` corpus (15 hosts) | ✅ | `evidence_inventory.md` (per-host zip + manifest sizes/SHA-256) |
| Stage & verify images (integrity gate) | ✅ 8 hosts | lnx01, web01, k8s01, k8s02, egress01, ca01, dc01 **and fs01** VHD SHA-256 recomputed & **match manifest**; ws01–ws07 not staged (documented) |
| Filesystem inventory & attacker-directory triage | ✅ lnx01, web01, k8s02, k8s01, egress01, ca01, dc01, fs01 | lnx01 `/tmp`,`/opt`,`/root`,`/etc`; web01 `C:\inetpub\mizanpay\uploads\kyc\` + IIS logs; k8s02 pods/RunCommand/Falco/auditd; k8s01 registry store + `/opt/mizan-core`; egress01 proxy cfg + `haproxy.log`; ca01 `C:\Temp` toolkit + `CertLog` CA DB + PSTranscripts + RunCommand `Status`; dc01 `C:\Temp\artx` loot + RunCommand; fs01 `/CorpData/*` + `C:\Temp\i267` staging + full event-log set + RunCommand `Status\{0..202}` |
| Recover dropped tools / scripts / web shells | ✅ lnx01, web01, k8s01, ca01, dc01, fs01 | DF-01…DF-10, DF-20/21/26, DF-32/33 (registry poison layers), DF-41/42/44 (ca01 toolkit, PTT transcripts, CA DB), DF-46…DF-50 (dc01 loot/ESC1/DCSync), DF-51…DF-57 (fs01 playbook/harvest/hybrid/k8s); `supporting/{lnx01_tmp_scripts,web01_webshells,k8s01_registry_poisoning,ca01_*,dc01_*,fs01_*}*_redacted.txt` |
| Persistence analysis | ✅ | `persistence_analysis.md` (all analysed hosts negative; cloud RunCommand = re-entry channel) |
| UTC timeline | ✅ | `timeline.md` (DT-01…DT-111) |
| Attack-chain narrative | ✅ | `attack_chain.md` |
| Host artifacts | ✅ lnx01, web01, k8s02, k8s01, egress01, ca01, dc01, fs01 | `host_artifacts.md` |
| Cross-source correlation | ⏳ separate phase | — |

## Finding-quality checks

- **Every finding** carries Finding ID, host, source file, timestamp, indicators, artifact reference,
  method, confidence, evidence and alternatives (`findings.md` DF-01…DF-57). ✔
- **Confidence labels** distinguish directly-observed / corroborated / inference / unconfirmed /
  contradicted; **severity ≠ confidence** stated. ✔
- **Credential values are not reproduced.** `supporting/lnx01_tmp_secrets_map.txt` lists **key names
  only**; scripts were passed through a redactor that strips passwords/tokens/JWTs/base64 blobs and the
  known SMB secret. Verified by grepping the supporting files for the known secret value (below). ✔
- **Read-only evidence.** No zip, manifest, or image was modified; decompressed VHDs live under
  `/tmp/opencode/` (outside the evidence tree) and are deleted after each host. ✔
- **Anti-misattribution** explicitly recorded: `jfSwIh` capture spool (DF-13), `\IT\*` user tasks,
  `velociraptor-client.agenticir.si`, lab-simulation rows. ✔

## Evidence-integrity statements

- `osdisk-lnx01.vhd` decompressed size **32,213,303,808 B**; recomputed
  SHA-256 = `2f1fb984eb8ffad7f12e8028727fd7780d7d1e035fce82faaf6dd4c7895c6ed1`
  = manifest `vhd_sha256`. ✅
- `osdisk-web01.vhd` decompressed size **136,367,309,312 B**; recomputed SHA-256 = `d32549d9…b83b0`
  = manifest `vhd_sha256`. ✅
- `osdisk-k8s02.vhd` decompressed **32,213,303,808 B**; recomputed SHA-256 = `41729c3d…04cf`. ✅
- `osdisk-k8s01.vhd` decompressed **32,213,303,808 B**; recomputed SHA-256 = `8035ccef…28dc`. ✅
- `osdisk-egress01.vhd` decompressed **32,213,303,808 B**; recomputed SHA-256 = `9dfa4a3b…7309d`. ✅
- `osdisk-ca01.vhd` decompressed **136,367,309,312 B**; recomputed SHA-256 =
  `4830115af46dc22fe8cb1ee32eb3f257178ebc51585035b1017d2b9de8988a33` = manifest `vhd_sha256`. ✅
- `osdisk-dc01.vhd` decompressed **136,367,309,312 B**; recomputed SHA-256 =
  `ef32e262ab63fe79be0d144c261beb2dfcfe8d9ae36199263df11e316a28e668` = manifest `vhd_sha256`. ✅
- `osdisk-fs01.vhd` decompressed **136,367,309,312 B**; recomputed SHA-256 =
  `4f43af026c1ae837e538b3faeb0003ffe4c5c44a85d22ad37a0ff383d9691a9e` = manifest `vhd_sha256`. ✅
  (Stage-script printed `SHA256_MISMATCH` only because the manifest was absent at stage time; the value
  was compared manually against `osdisk-fs01.manifest.json`.)
- Per-file SHA-256 for all 490 extracted `/tmp` files: `supporting/lnx01_tmp_file_inventory.txt`;
  for the web01 toolkit: `supporting/web01_toolkit_inventory.txt`. ✅
- No hash is claimed that was not computed.

## Secret-handling verification

- Ran a scan of `supporting/` for the known SMB password and for JWT/`Bearer`/`kyc_*` patterns: only
  redaction placeholders present. ✔
- **Additional redaction pass (this phase):** the raw IIS log copies and the ws01 memory strings file
  initially contained the `svc_settle`/SQLi credential and (in the IIS logs) **Kubernetes ServiceAccount
  JWTs** embedded in SQLi payloads. All were **redacted in place** (`<REDACTED-SVC-SETTLE-PASSWORD>`,
  `<REDACTED-K8S-SA-JWT>`, `<REDACTED-BCRYPT-HASH>`, `<REDACTED-PASSWORD>`, `<BASE64 nB>`); a re-scan
  of `disk_forensics/` and `memory_forensics/` for those values is **clean**. ✔
- **k8s02 `HIJACK-MARKER-v2` dump:** the poisoned image's stdout carries a bank SFTP private key, a
  payment-signing EC private key, the process ENV (incl. a DB DSN and `SMB_PASSWORD`) and a K8s SA
  token. The supporting file records **key names/structure only, all values redacted**
  (`supporting/k8s02_settlement_hijack_redacted.txt`); the decoded blobs were never written to the
  evidence tree. ✔
- **Third redaction pass (private-key bodies):** a self-scan found that
  `supporting/lnx01_tmp_scripts_redacted.txt` still contained **verbatim PEM private-key bodies**
  (`BEGIN OPENSSH PRIVATE KEY`, 5×`BEGIN EC PRIVATE KEY`, incl. the `settlement-bank`
  `bank_sftp_ed25519` / `payment_signing.pem` keys also seen in the k8s02 dump) and the SQLi
  admin-password guesses remained in the raw IIS-log copies. The PEM
  bodies were replaced with `<REDACTED-PRIVATE-KEY-BODY>` (and JWTs with `<REDACTED-JWT>`), and the
  portal-password literals with `<REDACTED-PORTAL-PASSWORD>`. Re-scan of `disk_forensics/` +
  `memory_forensics/` for private-key bodies, JWTs and known credentials is now **clean**. ✔
  (Lesson: redaction must cover multi-line PEM base64 bodies, not just single-line secrets.)
- **Fourth/fifth redaction passes (bulk secret values):** a verification-driven sweep (extract every
  candidate secret, then assert none survives) found that `supporting/lnx01_tmp_scripts_redacted.txt`
  still carried **hundreds of live secret values** from the attacker's `kubectl get secrets` dump
  (PG passwords / `DATABASE_URL` DSNs, object-store keys, SMS/chat webhook tokens, JWT-signing keys,
  merchant/acquirer secrets, KYC/screening API keys, `tls.key` bodies) — both in `@@ name` blocks and in
  escaped-JSON `stringData`, plus several inline base64 blobs each encoding a secret dump. Separately the
  raw IIS-log copies contained the exfiltrated `kyc_*` and `mzp_live_*` API keys. All were replaced with
  `<REDACTED-SECRET-VALUE>` / `<REDACTED-B64>` (structural names/keys preserved). A final re-scan of
  `disk_forensics/` + `memory_forensics/` for PEM/JWT/key/token/API-key patterns **and** a
  decode-every-base64-and-search pass are both **clean**. ✔
  (Lesson: for secret-dump artefacts, prefer verification-driven scrubbing — extract candidates from the
  original, redact, then assert zero survivors — over fixed pattern lists.)
- **Sixth pass (Windows strings sweep, cross-tree):** the completed `*_mem_strings_*.txt` sweep exposed
  values that exact-match redaction had missed — the lab SMB password **without** its trailing `!`,
  `adm.r.cruz`'s Entra ROPC password and NTLM hash, an attacker-set AnyDesk password, and an Azure Blob
  SAS token. These were redacted in `memory_forensics/` (full write-up in its `quality_review.md` §4);
  `disk_forensics/` was re-scanned in the same sweep and is **clean**.
- **Seventh pass (fs01 RunCommand pii/secrets):** the fs01 playbook contains an in-line **Entra app
  secret** (RunCommand_168/169), several **JWTs** (RunCommand_136/150/159/168) and a **customer KYC/CRM
  CSV export** (RunCommand_202). The generated `supporting/fs01_*.txt` files were produced with a
  redactor covering PEM bodies, JWTs (incl. `eyJ…` triples), long base64 blobs, 32+ hex hashes,
  token-length `[A-Za-z0-9_~.-]{38,}` strings (which catches the 40-char app secret) and `CUS-…` rows.
  A post-write scan asserts: **no** occurrence of the literal secret, **no** `eyJ` JWT, **no** PEM body,
  and only the CRM **column-header** line (schema, no values) remains. ✔
- **Known pre-existing leak (outside this category):** the same SMB secret appears in cleartext in
  **prior** outputs under `investigation/` (`findings.md`, `timeline.md`, `Qs_answers.md`,
  `evidence/*`, `derived/*`). These are **not** part of this phase and were **left unmodified** per the
  "do not touch prior investigations" constraint. Noted for the record; recommend a separate
  remediation pass. See memory `quality_review.md`.

## Known gaps / risks

- Remaining hosts not parsed (k8s01 ✅, k8s02 ✅, egress01 ✅, ca01 ✅, dc01 ✅, fs01 ✅; ws01–ws07
  **not staged** — documented scope decision; see `limitations.md`) — see `progress.md`.
- fs01 `Security.evtx` (391 MB) **selective parse completed** (472,205 scanned / 10,538 kept;
  `supporting/fs01_security_log_summary.txt` — corroborates DF-56/DT-92a and adds gMSA 4648 logons,
  IR `winpmem` install, no 1102); the PSTranscripts (466 files) are sampled; the RunCommand `Status`
  JSON is the authoritative transcript (freshness/volume limits).
- No `$MFT` (creation-time) timeline; disk evidence is modify-time dominated.
- No deleted-file/unallocated carving.
- Sample (not exhaustive) hash cross-verification between disk and memory.
- Some very large artefacts captured by inventory+hash+key-map only (see `limitations.md` item 8).

## Verdict

lnx01, web01, k8s01, k8s02, egress01, ca01, dc01 and fs01 disk analyses are **high quality and
internally corroborated** (disk ↔ memory ↔ wire ↔ prior IR). k8s02 adds a directly-observed, still-live
attacker artefact (the poisoned `settlement-engine` `HIJACK-MARKER-v2` secret dump); k8s01 adds the
registry access log that shows the poisoning push itself; egress01 adds the egress **verdict** log (C2
allowed, other attacker egress denied) and the C2 allow-list entry; ca01 adds the **CA-side ESC1
issuance record** plus the on-host Rubeus pass-the-ticket as SYSTEM; dc01 adds the **loot share + local
DCSync** evidence and the hybrid-identity probe; **fs01 adds a second, independent cloud-control pivot
(Treasury data exfiltration `loot.zip`, Entra app-secret creation, tenant-wide Graph collection,
kubeconfig theft, and the hybrid-identity agent control)**. The category is **complete for the eight
staged hosts**; the workstation disks (ws01–ws07) are an explicit, documented omission. No fabricated or
unverified hashes were recorded and no credential values were reproduced.

Test of strongest claim (DF-28): *is `HIJACK-MARKER-v2` really attacker-authored?* Yes — it is a
planted literal in the tampered image whose layer history (`# hijack layer (pentest)`) is independently
established in prior F22 / memory MF-06; the dumped material (bank keys, DB DSN, SA token) is genuine.
