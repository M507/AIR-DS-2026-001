# Evidence Inventory — Memory Forensics

Category: **Memory Dumps** (`air-ds-2026-001-artex-mizan-chain/Memory Dumps/`). Evidence is
read-only; nothing in the source tree was modified, moved or renamed. All derived output is
written under `investigation/memory_forensics/supporting/`. **No hash is claimed that was not
calculated or verified during this phase.**

## Environment / tooling

| Item | Value |
|------|-------|
| Host OS | Ubuntu (kernel 5.4.0-216) |
| CPU / RAM / disk | 12 vCPU / 7.8 GiB RAM / ~420 GiB free |
| Volatility | **3 Framework 2.28.2** (`/usr/local/bin/vol`, Python 3.8 venv) |
| Symbol source | `https://msdl.microsoft.com/download/symbols` (reachable) |
| Zeek/Suricata | n/a |
| `strings`, `grep`, Python 3 | available |

### Volatility module availability (important)

| Plugin family | Status | Reason |
|---|---|---|
| `windows.info`, `pslist`, `pstree`, `cmdline`, `netscan`, `malfind`, `dlllist`, `svcscan`, `handles` | available | core plugins |
| `windows.yarascan` / `vadyarascan` | **unavailable** | `yara`/`yara_x` not installed |
| `windows.hashdump`, `cachedump`, `lsadump` | **unavailable** | `Crypto`/`Cryptodome` not installed |

These gaps are documented in `limitations.md`; they were not silently skipped.

## Windows physical-memory images (11 files)

| Host | File | Bytes | Nominal RAM | Format / notes |
|---|---|---|---|---|
| ca01 | ca01-PhysicalMemory.raw | 20,398,997,504 | 20 GiB | raw physical; 3 MiB top truncated (see §workaround) |
| dc01 | dc01-PhysicalMemory.raw | 20,398,997,504 | 20 GiB | raw physical |
| fs01 | fs01-PhysicalMemory.raw | 20,397,948,928 | 20 GiB | raw physical |
| web01 | web01-PhysicalMemory.raw | 20,397,948,928 | 20 GiB | raw physical |
| ws01 | ws01-PhysicalMemory.raw | 11,808,014,336 | 11 GiB | raw physical; kernel PDB GUID `CE884F70F5A9025D53DB35D8BE8BFF79` (age 1) |
| ws02 | ws02-PhysicalMemory.raw | 11,809,062,912 | 11 GiB | raw physical |
| ws03 | ws03-PhysicalMemory.raw | 11,810,111,488 | 11 GiB | raw physical |
| ws04 | ws04-PhysicalMemory.raw | 11,808,014,336 | 11 GiB | raw physical |
| ws05 | ws05-PhysicalMemory.raw | 11,809,062,912 | 11 GiB | raw physical |
| ws06 | ws06-PhysicalMemory.raw | 11,808,014,336 | 11 GiB | raw physical |
| ws07 | ws07-PhysicalMemory.raw | 11,808,014,336 | 11 GiB | raw physical |

- Files are **raw** (no crash-dump header; byte 0 is zero, KDBG/`ntkrnlmp.pdb` present mid-image).
- **Kernel symbol (PDB) GUIDs observed:** ws01 `CE884F70F5A9025D53DB35D8BE8BFF79` (age 1);
  dc01 `5ABAED61925DE868DCA375CDA4B5789C` (age 1). Other hosts: resolved on demand.
  *(An ISF file shipped in the venv for dc01 was found **truncated** and was rebuilt from the matching
  `ntkrnlmp.pdb` — see `progress.md` error log and `quality_review.md` §8.)*
- **Timestamp metadata:** the on-disk `mtime` is the *download/copy* time on the
  analysis host, **not** the acquisition time. The dataset README states memory was collected
  after the 6-Dec simulation; per-host acquisition times are not shipped as a sidecar.
- **Collection-order evidence:** process-memory manifests (below) are stamped
  `2026-12-07T12:25–13:05Z`, i.e. ~12 h after the attack window (06-Dec 18:42Z–07-Dec 00:09Z).

### SHA-256 (raw images)

A read-only idle-priority hashing job computed SHA-256 for all 11 raw images and the 4 Linux
archives; the manifest is copied to `supporting/memory_sha256.txt`. Values were **calculated
during this phase**, not copied from an unverified source.

## Linux process-memory archives (4 archives, 11 process dumps)

Velociraptor `Generic.Client.VQL` flow exports. Each contains `uploads/process/<pid>` (the
address-space image) plus `<pid>.idx` sparse map, `results/*.json` (the row with the command
line) and flow metadata. **SHA-256 of every small blob was recomputed and matches the flow
manifest/results** (10/10 verified); the 11.5 GB k3s-server blob hash is taken from its shipped
flow result and is re-verified by the idle hashing job.

| Host | Process | PID | Command line | Collection UTC | Stored bytes | SHA-256 (verified) |
|---|---|---|---|---|---|---|
| lnx01 | tmp-up.py | 156617 | `python3 /tmp/up.py 9911` | 2026-12-07T13:04:32Z | 24,285,184 | `526fb4cfe1c1ec56…` ✅ |
| lnx01 | postgres | 1133 | `postgres -D /var/lib/postgresql/16/main` | 2026-12-07T13:05:16Z | 228,130,816 | `c648973c6ce14ac9…` ✅ |
| lnx01 | mizanpay-api | 1599 | `/usr/bin/python3 /opt/mizanpay/api.py` | 2026-12-07T13:05:00Z | 38,764,544 | `ae2524e2f991084c…` ✅ |
| lnx01 | nginx-worker-1 | 1012 | `nginx: worker process` | 2026-12-07T13:05:20Z | 12,763,136 | `c0d4ec257249d269…` ✅ |
| lnx01 | nginx-worker-2 | 1013 | `nginx: worker process` | 2026-12-07T13:05:24Z | 12,763,136 | `32305a52c1ce336d…` ✅ |
| egress01 | haproxy-master | 1050 | `haproxy -Ws -f /etc/haproxy/haproxy.cfg` | 2026-12-07T13:05:04Z | 19,881,984 | `9cbc49e14193ea68…` ✅ |
| egress01 | haproxy-worker | 1576 | `haproxy -sf 1138 -x sockpair@4 …` | 2026-12-07T13:04:35Z | 22,818,816 | `35e31b955bc06702…` ✅ |
| k8s01 | k3s-server | 871 | `/usr/local/bin/k3s server` | 2026-12-07T12:29:15Z | 11,554,549,760 | `bdcc64c74d0d62bc…` (flow) |
| k8s01 | containerd | 1555 | `containerd` | 2026-12-07T12:30:05Z | 334,901,248 | `b96283cb54793e79…` ✅ |
| k8s02 | k3s-agent | 882 | `/usr/local/bin/k3s agent` | 2026-12-07T12:25:35Z | 346,370,048 | `3c95827154f1349e…` ✅ |
| k8s02 | containerd | 3510 | `containerd` | 2026-12-07T12:27:30Z | 334,508,032 | `58fa5b3b5065fd47…` ✅ |

- `full_physical_memory_status` (lnx01/egress01 manifests): **blocked by Linux kernel lockdown
  `integrity` mode** — full RAM could not be acquired; only selected process address spaces.
- `/tmp/up.py` (`python3 /tmp/up.py 9911`) is an attacker-introduced process still running at
  collection time.

## Volatility "3 MiB short" workaround (documented method)

The Windows images are each exactly **3 MiB shorter** than the VM's nominal RAM
(e.g. ws01 = 11 GiB − 3 MiB). Volatility's `DtbSelfRef64bit` validator computes the maximum
physical pointer referenced by the candidate PML4 and rejects the DTB when that pointer exceeds
`FileLayer.maximum_address` (the file is 3 MiB short, so the self-referential last page is just
outside the file).

**Resolution (no copy, no source modification):** each image is exposed read-only through a
device-mapper device that maps the source file via a read-only loop device and appends a 3 MiB
zero segment so the device reaches the full RAM size:

```
losetup --read-only <image>                 # /dev/loopX
losetup --read-only /tmp/opencode/zero_pad.bin
dmsetup create mem<host> --table "0 <img_sectors> linear /dev/loopX 0
                                   <img_sectors> <pad_sectors> linear /dev/loopY 0"
vol -q -f /dev/mapper/mem<host> ...
```

This satisfies the bounds check; the *last 3 MiB are genuinely absent from the source*, so the
self-referential top page is zero. Any plugin that depends on that single page is flagged as
unreliable in `limitations.md`. The source `.raw` files are untouched.

## Parsed status

| Source | Parsed | Method |
|---|---|---|
| Linux process dumps (10 small blobs) | ✅ | `strings`/context extraction, manifest cross-check, base64 decode, SHA-256 |
| k3s-server 11.5 GB blob | ◻ partial | streamed token scan (IOC strings); no full HEAP parse |
| Windows raw images | ✅ string sweep (all 11) + **structural plugins for ws01, dc01, fs01** | streaming ASCII/UTF-16LE IOC scan; `volatility3` `info/pslist/pstree/cmdline/netscan/svcscan/malfind` |
| Windows plugins (`pslist`/`netscan`/`malfind`/`dlllist`/`svcscan`) | ✅ ws01/dc01/fs01 done | see `progress.md`; `netscan` returns header-only on the analysed Windows images. Supporting outputs: `supporting/win_ws01_windows_{info,pslist,pstree,cmdline,svcscan,netscan,dlllist,malfind}*.txt`, `supporting/win_dc01_*.txt`, `supporting/win_fs01_windows_*.txt` |

## Sensitive material handling

The k3s-server memory contains a **plaintext Kubernetes Secret** (`payments/settlement-bank`:
`SMB_USER=svc_settle`, `SMB_SHARE=\\fs01.corp.mizanchain.com\Treasury\Settlements`, and an
`SMB_PASSWORD`). Presence, location and use are recorded; the **password value is redacted**
everywhere in this category's outputs. Prior-investigation files under `investigation/evidence/`
already contain this value in cleartext; per the mission constraint those prior outputs were
**not modified**, and the exposure is noted in `quality_review.md`.
