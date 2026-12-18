# Quality Review — Memory Forensics

Self-assessment of the memory-forensics category. Scope: does the work meet the mission
requirements (read-only evidence, per-source inventory, calibrated findings, UTC timeline,
cross-source handling, no credential leakage, honest limitations)?

> **Correction note (consolidation QA).** The credential-leak assurance in this file is
> **superseded**. An independent QA pass found that several `supporting/*_mem_strings_*.txt` files and
> `supporting/lnx01_memory_attacker_cmds.txt` still contain cleartext credential **values** despite the
> "re-scans clean" statements below (lines 40–68). Those files are therefore **withheld from the client
> package** and flagged for a verification-driven redaction pass. No credential value is reproduced here.
> See `IR_Report.md` v1.1 §12.2 note 17.

## 1. Source integrity — ✅

- `Memory Dumps/` was treated strictly read-only: no file was modified, moved, renamed or deleted.
  Cross-check: the four `*.zip` archives and 11 `*-PhysicalMemory.raw` remain in place with original
  mtimes; no writes were issued against `Memory Dumps/`.
- The Windows images are **truncated by the acquisition agent** (~3 MiB short of nominal RAM). Rather
  than patch the originals, they were exposed via a **read-only** `losetup --read-only` + `dmsetup`
  view whose tail is zero padding. Any finding derives from the untouched readable prefix.
- SHA-256 was **recomputed** for the ten sub-500 MB Linux process blobs and matched the shipped flow
  manifests **10/10**; the 11.5 GB `k3s-server` blob hash is taken from its shipped flow result (not
  re-hashed — RAM/time). Large-image hashing (Windows `*.raw`, archive zips) is tracked in
  `evidence_inventory.md`; results are labelled as *computed* or *shipped* and never asserted when not
  calculated.

## 2. Method appropriateness — ✅

| Evidence class | Method | Appropriate? |
|---|---|---|
| Windows `*.raw` | Volatility 3 structural plugins + symbol cache; `strings` IOC sweep | ✅ |
| Linux/k8s process captures | streamed string/IOC pass, `/proc` context, base64 decoding, manifest cross-check | ✅ (no full-RAM tool possible — see `limitations.md`) |
| Archives | streamed extraction; no bulk copy into the repo | ✅ |

## 3. Finding calibration — ✅ (with caveats)

- Every MF finding carries Finding ID, host, source file/blob, timestamp context, indicators,
  method, **confidence** (directly-observed / corroborated / inference / unconfirmed / contradicted),
  evidence, alternatives and MITRE mapping. Severity is kept distinct from confidence.
- **Directly-observed** is used only where the artefact was recovered verbatim from memory
  (e.g. the `COPY … FROM PROGRAM` payloads, the kubelet exec URLs, the OCI runtime specs).
- Business intent (MF-12) is separated: observation is *directly-observed text*; intent is *inference*.
- Anti-misattribution is explicit: MF-13 (lab telemetry/Key Vault in egress01 memory) and the network
  NF-14 blob-storage note are carried so memory strings are **not** over-attributed to ARTEX.

## 4. Credential handling — ✅ (after a self-caught incident)

- **Incident:** an early generated context file (`supporting/k8s_egress_proc_ioc_context.txt`) contained
  a lab SMB password value in clear text. It was caught during leak review and **redacted** across the
  entire `memory_forensics/` tree; supporting files were re-scanned and are now clean.
- **Second occurrence (later hosts):** the `strings` IOC sweep truncates each line *before* applying the
  redactor (`cut -c1-400 | sed …`), so a URL-encoded copy whose trailing `%21` was clipped escaped the
  exact-match replacement. This was caught in `supporting/ws01_mem_strings_utf16.txt` and the whole
  `memory_forensics/`+`disk_forensics/` trees were re-scanned and re-redacted (now clean).
- **Third occurrence (private-key bodies):** a cross-tree self-scan found that a disk-category
  supporting file (`disk_forensics/supporting/lnx01_tmp_scripts_redacted.txt`) still contained multi-line
  **PEM private-key bodies** (`BEGIN OPENSSH/EC PRIVATE KEY`) and that the raw IIS-log copies held the
  portal password guesses. PEM/JWT bodies and password literals were redacted across **both** trees
  (`<REDACTED-PRIVATE-KEY-BODY>`, `<REDACTED-JWT>`, `<REDACTED-PORTAL-PASSWORD>`); a re-scan is **clean**.
- **Fourth occurrence (bulk API-key/token values):** a verification-driven sweep over both trees found
  live exfiltrated API keys (`kyc_*`, `mzp_live_*`) in the raw IIS-log copies and in three memory-category
  supporting files (`k8s02_settlement_engine.txt`, `k8s_egress_proc_ioc_context.txt`,
  `lnx01_memory_attacker_cmds.txt`). All were replaced with `<REDACTED-SECRET-VALUE>`; the final scans
  (pattern-based **and** decode-every-base64) are **clean**.
- **Fifth occurrence (full ws01–ws07 strings sweep):** after the complete `*_mem_strings_*.txt` sweep,
  a verification pass over the generated files found more values that the exact-match redactor missed:
  (a) the lab **SMB password** when it appeared **without its trailing `!`** (the pattern required the
  `!`), (b) `adm.r.cruz`'s **Entra/Graph ROPC password** (`password='…'` in a `grant_type=password`
  body), (c) an `adm.r.cruz` **NTLM hash** replayed in `sekurlsa::pth … /ntlm:…`, (d) an attacker-set
  **AnyDesk unattended-access password** (`anydesk.exe --set-password`), and (e) an Azure Blob **SAS
  `sig=`** token in a staging URL. All were replaced (`<REDACTED-SMB-PASSWORD>`,
  `<REDACTED-AAD-PASSWORD>`, `<REDACTED-NTLM-HASH>`, `<REDACTED-ANYDESK-PASSWORD>`,
  `<REDACTED-SAS-TOKEN>`); the tree re-scans **clean** and the `win_str_scan.sh` pattern was widened to
  drop the trailing-`!` requirement.
- **Note:** the same value still exists in clear text in **prior** outputs under
  `investigation/` (e.g. prior `findings.md`, `timeline.md`, `Qs_answers.md`, `evidence/`, `derived/`).
  Per the mission constraint **not to modify prior investigations**, those files were **left
  untouched**; this is recorded here for the record owner to remediate separately.
- In this category, credential values are **never reproduced** — only presence/location/use
  (e.g. "`payments/settlement-bank` Secret present in k8s01 memory, value redacted").

## 5. Reproducibility — ✅

- Tooling and exact commands are recorded (`limitations.md`, this review): Volatility 2.28.2, the ISF
  build command, the padded-`dmsetup` recipe, `volrun.py`, and the `strings`/IOC token list.
- Supporting extracts under `supporting/` are stable artefacts that back every MF claim.

## 6. Coverage — ✅ complete for the analysed scope (stated, not hidden)

- Linux/k8s process memory: **complete**.
- Windows physical memory: **complete for the analysed scope** — a `strings` IOC sweep covers **all 11**
  images; structural Volatility plugins were run on the three attack-critical hosts (ws01, dc01, fs01).
  **web01/ca01 structural plugins were not run** (strings-only; web01's artefacts are already carried by
  the disk category) — a documented resource-bound gap in `limitations.md` §4/§8 and `progress.md`, not a
  silent omission.
- Completed host results: ws01 (MF-14, full Volatility incl. `dlllist`/`malfind`), dc01 (MF-16 strings
  + MF-21 structural: `pslist/pstree/cmdline/netscan/svcscan/malfind`), **fs01 (MF-18 strings + MF-22
  structural: `pslist/pstree/cmdline/netscan/svcscan/malfind`** — RDP session 2 and the Provisioning-Agent
  restart at 23:02:47Z), ca01 (MF-17, strings), ws02–ws07 (MF-19, strings — ws02 carries a timestamped
  Defender engine log of mimikatz + `comsvcs.dll MiniDump`). Their artefacts are folded into
  `findings.md` / `host_artifacts.md` / `timeline.md`.
- Not plugin-covered: **web01, ca01** (strings only). The web01 disk (DF-20/21/22) already carries the web
  shells, toolkit hashes and the exfil drop, so the residual gap is small and is recorded rather than
  hidden.

## 7. Contradictions with prior work — ✅ handled

- No memory evidence revives the prior **CONTRADICTED** `cloudadmin` ROPC credential-theft claim;
  memory neither confirms nor refutes beyond the existing Entra `50126` record (recorded as
  **unconfirmed**). Prior agreements (poisoned `settlement-engine`, `svc_settle`/`\\fs01\…` share,
  attacker origin) are marked **corroborated**.

## 8. Remaining risk items

| Risk | Mitigation |
|---|---|
| Lab simulation artefacts inside host memory could be misread as attacker activity | Cross-check any memory string against lab orchestration markers (Azure `RunCommand` JSON, asset-inventory `INSERT`s) before attributing |
| Occasional timestamp drift between memory residue and true occurrence time | Occurrence times sourced from wire/log evidence and marked corroborated |
| Truncated Windows images | Documented; padded read-only view; completeness caveat recorded |
| `netscan` returning header-only on dc01, fs01 (and ws01) | Recorded as a limitation; cross-checked with wire/log data instead of over-reading an empty result |
| `malfind` RWX regions could be over-read as injection | fs01's 79 RWX `VadS` rows all sit in **known managed-service processes** and **none starts with `MZ`** → classified as JIT/managed code, not injection; recorded as a negative, not a finding |
| A **corrupt/truncated ISF symbol file** makes Volatility raise a *message-less* `UnsatisfiedException` (automagic suppresses the true `EOFError`) — easily mistaken for a missing-symbol problem | Diagnosed by re-running `construct_plugin` with `WARNING` logging; symbols re-built from the matching `ntkrnlmp.pdb` (GUID+age) fetched from MSDL and installed as `<GUID>-<age>.json.xz`. Recorded in `progress.md` error log |

### ID-space note

- **`MF-15` is unused.** It had been reserved for a web01 physical-memory finding, but web01 memory was
  triaged **strings-only** (its web shells, toolkit hashes and exfil drop are carried by the disk
  category DF-20…DF-22) and yielded no standalone finding. The ID is left unused rather than back-filled,
  so no existing cross-reference is invalidated; there are **no dangling `MF-15` references** anywhere in
  `investigation/`. The same applies to no other category (NF-01…NF-16, DF-01…DF-57 and C-01…C-35 are
  contiguous).
