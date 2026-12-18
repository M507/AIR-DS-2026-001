# Limitations — Disk / Forensics Image

Constraints that bound the confidence and completeness of the disk-forensics category. Evidence was
treated **read-only** throughout: no image, zip or manifest was modified.

## Method limitations

1. **Snapshots are delayed, not live.** Each disk image is an Azure **post-run snapshot** created
   2026-12-06T…–2026-12-07T… (see `timeline.md` DT-01…DT-07), i.e. **after** the incident window and
   after the lab produced its captures. Files created and deleted **during** the intrusion that were
   not left resident (unlinked tooling, in-memory-only stages, wiped logs) are therefore **not
   recoverable** from allocated files. This is not a memory-image substitute.
2. **No raw-image unallocated carving performed (yet).** Analysis is filesystem-level (`guestfish`/
   `virt-*`) over allocated files. Deleted-file recovery / slack-space carving requires full-image
   tooling; given the 127 GiB Windows logical size and time budget, only allocated-file triage was
   done. This means deleted artefacts are likely under-represented.
3. **Windows VHDs fully parsed for 8 hosts; workstations skipped.** All staged Windows disks (ca01,
   dc01, fs01) were analysed with `guestfish` + targeted registry-hive/event-log/RunCommand extraction.
   The **ws01–ws07 disks (~136 GiB each) were not staged**: the same evidence was available from the
   shipped workstation **memory** images (MF-14/MF-19) and the fleet collection, and staging seven more
   127 GiB disks exceeded the disk/time budget. This is an explicit scope decision; see item 10a.
4. **No NTFS MFT (`$MFT`) timeline** was produced for any host, so **file-creation** timestamps are not
   available — disk evidence here is dominated by **modify (mtime)** times, which can be altered by
   the attacker or by normal writes.
5. **`jfSwIh` (lab capture spool) excluded** from content extraction; its size (~5.4 GB) would have
   dominated the copy budget, and it is not attacker data (see `findings.md` DF-13).

## Evidence limitations

6. **Credential values are deliberately not recorded.** Only key names / locations are captured
   (`supporting/lnx01_tmp_secrets_map.txt`). Verifying a credential's *actual* value or usefulness
   would require handling secrets, which is out of scope; assess only presence and provenance.
7. **Untrusted data.** All recovered scripts, JSON and YAML are attacker-controlled (or lab-simulated)
   content. They were inspected as **data**, never executed. Decoded base64 payloads in
   `supporting/lnx01_tmp_scripts_redacted.txt` are shown **after redaction** and may be truncated.
8. **Truncation in supporting files.** `lnx01_tmp_scripts_redacted.txt` caps each file at 6 KB (plus a
   4 KB decode view); very large artefacts (`artx_all.txt` 202 KB, `i267/allsec.yaml` 918 KB,
   `i267/allcm.yaml` 370 KB, `i270/sec.json` 926 KB) are captured by **inventory + hashes + key map**,
   not full content.
9. **Hash coverage.** SHA-256 is recorded for every extracted `lnx01` `/tmp` and `/etc` file and for
   the decompressed `lnx01.vhd` (matches manifest). Not every host's VHD has been hashed yet.

## Scope / coverage limitations

10. **Host coverage.** lnx01, web01, k8s01, k8s02, egress01, ca01, dc01 and fs01 are analysed in depth.
    10a. **ws01–ws07 disks not staged** (see item 3). Their attacker activity is evidenced from **memory**
    (MF-14/MF-19), the wire (NF) and the web01 exfil drop (DF-22) instead; any workstation-only artefact
    (e.g. a deleted local file, prefetch) is therefore not covered by disk forensics.
11. **Attribution guard.** Several artefacts look like attacker tooling but are benign/lab-owned
    (`\IT\*` user tasks, the root-owned `jfSwIh` capture spool, `velociraptor-client.agenticir.si`,
    underlined lab-simulation rows). These are called out explicitly to avoid false attribution; they
    are **not** counted as attacker activity.

## Tooling limitations

12. **Kernel `nbd` module absent** → `qemu-nbd` unavailable; analysis used libguestfs (`guestfish`,
    `virt-filesystems`, `virt-ls`, `virt-copy-out`) under **TCG** (no KVM), which is slower.
13. **`virt-tar-out -x`** is interpreted as *trace*, not exclude — abandoned in favour of
    `guestfish find` + per-file `download` with error-tolerant (`-`-prefixed) commands.
14. **libguestfs loop/`download` errors** on some pseudo-paths (`.ICE-unix`, sockets) were tolerated;
    such entries are directories/sockets, not evidence.

15. **dc01 AD database volume not in the image.** The live `ntds.dit`/SYSVOL volume (`F:` in the share
    table) is a **separate data disk** not present in `osdisk-dc01.vhd`; only the attacker's IFM copy in
    `C:\Temp\artx` was available. Live-DB page-level integrity could therefore not be checked.
16. **dc01 Volatility `netscan` returned no rows** (header only) and `malfind` produced no hits
    (header only). `netscan` is a known weak spot when the tcpip pool is partially paged; the empty
    `malfind` result is recorded as **no injected-VAD hits under this plugin**, not proof of a clean
    system.
17. **Hybrid-identity attempt is unresolved.** `script51.ps1` was still executing at memory capture
    (04:24Z); whether `Install-Module AADInternals` completed and whether `AZUREADSSOACC$` exists could
    not be determined from the captured state.
18. **fs01 `Security.evtx` parsed selectively (now completed).** The 391 MB Security log was filtered to
    the relevant EIDs and window (4624/4625/4634/4647/4648/4672/4688/4697/4698/4720/4722/4724/4728/4732/
    4756/4768/4769/4776/5140/5142/5143/5145/1100/1102); 472,205 records scanned, 10,538 kept
    (`supporting/fs01_security_log_summary.txt`). This **confirmed** the RDP source/account in DF-56 and
    added the gMSA 4648 logons, the IR `winpmem` service install and the absence of any log-cleared
    (1102) event. It remains a *selective* (EID-filtered) parse rather than a full record-level dump;
    the RunCommand `Status` JSON is still the authoritative playbook transcript.
19. **fs01 PSTranscripts sampled.** 466 PowerShell transcripts (`C:\ProgramData\MizanChain\PSTranscripts`)
    were inventoried but not individually decoded; they duplicate the `Status` stdout already parsed.
20. **Entra app-secret value deliberately not verified.** The added credential (DF-53) is recorded by
    **presence, location and creation time only**; its value and real-world usability were **not**
    extracted or tested (mission constraint).
21. **fs01 (and dc01) Volatility `netscan` returned no rows** and `malfind` produced only legitimate
    managed-service RWX VADs (`Microsoft.ECMA`, `WaAppAgent`, `WindowsAzureGu`, `MsMpEng`); the empty
    socket result is a plugin/pool limitation, not proof of no network activity.

## Not attempted (explicitly out of scope or blocked)

- Full registry-hive / event-log parsing on Windows disks (tooling + budget).
- Memory/disk cross-verification of every hash (sample verification only).
- Any modification, movement, renaming or deletion of source evidence (prohibited).
- Restoration/recovery of the pre-snapshot disk state (snapshots are the only artefact supplied).
