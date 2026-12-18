# Limitations — Memory Forensics

Constraints, gaps and their impact on confidence. Nothing here silently omits an objective; each
gap states what was done instead.

## 1. Windows physical-memory images are truncated

Every Windows `*-PhysicalMemory.raw` is the nominal guest RAM **minus ~3 MiB** (the trailing region
the acquisition agent could not read). Volatility's `DTB` bounds check therefore rejected the images
until the file was padded.

- **Workaround (non-destructive):** expose the image **read-only** via
  `losetup --read-only` + `dmsetup` over an appended zero block, giving a device whose last 3 MiB are
  zeros. The source `.raw` files were **never** modified, moved or renamed. Recorded per host in
  `evidence_inventory.md`.
- **Impact:** the final ~3 MiB of each image (highest physical pages) is unreadable; in practice this
  rarely holds kernel/process structures, but it is a hard boundary on completeness.
- Because the pad only *adds* a trailing zero region, the readable prefix is byte-identical to the
  source; all findings come from the original bytes.

## 2. Volatility symbol acquisition

The in-plugin symbol fetch path fails on this host (`InvalidAddressException` during the online PDB
lookup). Resolved by **manually downloading `ntkrnlmp.pdb`** from the Microsoft symbol server and
converting it locally with `pdbconv` into an ISF cache at
`/root/.cache/volatility3/symbols/windows/ntkrnlmp.pdb/CE884F70F5A9025D53DB35D8BE8BFF791-1.json.xz`.
- All Windows hosts in this corpus are the same build (26100), so one ISF suffices.
- If a host differed in build, its `windows.info` would fail to resolve symbols; that is recorded per
  host rather than guessed.

## 3. Missing Volatility plugins (dependencies absent)

`hashdump`, `lsadump`, `cachedump` and `yarascan` are **unavailable** because the optional Python
packages `Crypto`/`Cryptodome` and `yara`/`yara_x` are not installed in the Volatility venv and could
not be installed in this environment.
- **Substitute:** (a) the standard `windows.*` structural plugins that do work
  (`pslist/pstree/cmdline/netscan/svcscan/dlllist/malfind`); (b) a `strings`-based IOC sweep of each
  raw image (`supporting/<host>_mem_strings_ascii.txt` / `_utf16.txt`, token list
  `ioc_tokens.txt`), which needs no symbols and works on every image.
- **Impact:** no in-memory NTLM/LSA hash extraction and no YARA rule matching. Credential-value
  recovery from Windows memory is therefore **not** claimed; presence of dumping tools/behaviour is.

## 4. Host resource limits (RAM/CPU)

The analysis host has ~7.8 GB RAM / 12 vCPU and is simultaneously downloading ~400 GB of evidence.
Windows images (8–20 GB) and the 11.5 GB k8s `k3s-server` blob cannot be fully cached.
- **Mitigation:** stream/selective processing; run one image at a time; a single-process plugin driver
  (`volrun.py`) so the expensive kernel scan happens once per image; `strings` sweeps run once per host.
- **Impact:** some heavy plugins (`windows.registry.*`, `windows.filescan`, deep `malfind` scans) are
  run selectively on priority hosts, not exhaustively on all 11. Coverage per host is stated in
  `host_artifacts.md` / `progress.md`.

## 5. Linux process memory is address-space, not full RAM

`k8s01`/`k8s02` archives and `lnx01`/`egress01` process uploads are **per-process address-space
captures** (Velociraptor `… upload(accessor="process")`), not full physical memory. Full physical
memory would have required kernel-access (`/dev/mem`/LiME) which was blocked by Linux kernel
`lockdown=integrity`.
- **Impact:** only data mapped into the captured processes is visible (heap/stack/mapped files). Kernel
  structures, other processes' private pages, and page cache are out of scope. Findings are limited to
  the processes captured (postgres, mizanpay-api, nginx, haproxy, k3s server/agent, containerd).
- The `lnx01-tmp-up.py` blob is only ~24 MB of that process's address space; the full script image may
  be larger than what was captured.

## 6. Acquisition timing vs. occurrence timing

All captures are **post-run / delayed** (Linux process captures 2026-12-07 ~12:25–13:05Z; Windows
`windows.info` SystemTime e.g. ws01 2026-12-07T04:24Z). Memory therefore shows **residual/cached**
state, which may omit artefacts from earlier in the window and may include post-attack activity.
- Each finding separates **collection** from **occurrence** time; occurrence times are taken from
  cross-source evidence and marked **corroborated**, not asserted from memory alone.

## 7. Untrusted content handling

Recovered scripts, SQL and command strings are attacker-controlled. They are treated as **data**,
never executed, and are stored only under `supporting/`. **No credential value is reproduced** in this
category; only presence/location/use are recorded.

## 8. Known gap — Windows memory findings are host-ranked, not exhaustive

Windows memory triage (Phases 2–3) is prioritised by attack-criticality. Structural plugins were
completed for **ws01, dc01 and fs01**; **web01 and ca01** are **strings-only** (a documented residual
gap — the web01 disk already carries the web shells, toolkit hashes and the exfil drop, so the marginal
value of web01 plugins is low). The `strings` IOC sweep covers every image.
