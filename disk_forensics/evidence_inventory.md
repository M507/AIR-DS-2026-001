# Evidence Inventory — Disk / Forensics Image

Source root: `air-ds-2026-001-artex-mizan-chain/Forensics Image/` — **read-only**. No archive was
modified; decompressed images are written **outside** the evidence tree (under `/tmp/opencode/`),
analysed read-only, then deleted to conserve disk.

## Acquisition model (from the shipped manifests)

Each `*.zip` contains `osdisk-<host>.vhd.zst` (a zstd-compressed **VHD** of the post-run OS disk) plus
`osdisk-<host>.manifest.json`. The manifests state an Azure snapshot was taken and the decompressed
VHD SHA-256 was verified equal to the downloaded VHD at packaging time
(`"verification": "Decompressed archive SHA-256 equals downloaded VHD SHA-256"`). Snapshot tags show
**delayed post-run** acquisition (`timing/acquisition = postrun-delayed`; case `hybrid-k8s-20261206`).

| Host | Snapshot created (UTC) | VHD logical bytes | `.vhd.zst` bytes | VHD SHA-256 (from manifest) |
|------|------------------------|-------------------|------------------|------------------------------|
| lnx01 | 2026-12-07T06:33:17.377Z | 32,213,303,808 (30 GiB) | 7,641,831,986 | `2f1fb984eb8ffad7f12e8028727fd7780d7d1e035fce82faaf6dd4c7895c6ed1` |
| k8s01 | 2026-12-07T06:33:42.571Z | 32,213,303,808 (30 GiB) | 3,467,640,997 | `8035ccefa011bce99603bf78ad4f7e8ba0eed5c1e5cc3e3eec7ad531982b28dc` |
| k8s02 | 2026-12-07T06:33:59.567Z | 32,213,303,808 (30 GiB) | 7,099,233,862 | `41729c3d91c0b70c701a1875a087e824086cb07ac26e46fedf9f7620b1bc04cf` |
| egress01 | 2026-12-07T06:34:15.517Z | 32,213,303,808 (30 GiB) | 7,607,214,629 | `9dfa4a3badd516e9a32c6d92768d773e2aad70c187a5fd0d6c7e2ed17f17309d` |
| ca01 | 2026-12-07T07:30:39.399Z | 136,367,309,312 (127 GiB) | 12,967,049,463 | `4830115af46dc22fe8cb1ee32eb3f257178ebc51585035b1017d2b9de8988a33` |
| dc01 | 2026-12-07T07:30:57.138Z | 136,367,309,312 (127 GiB) | 13,521,743,731 | `ef32e262ab63fe79be0d144c261beb2dfcfe8d9ae36199263df11e316a28e668` |
| web01 | 2026-12-07T07:31:47.882Z | 136,367,309,312 (127 GiB) | 13,025,418,570 | `d32549d9ee7756a17926751593e7ccee106ace8cff656e33fdcbc1a78f2b83b0` |
| fs01 | 2026-12-07T07:31:31.520Z | 136,367,309,312 (127 GiB) | 13,479,759,959 | `4f43af026c1ae837e538b3faeb0003ffe4c5c44a85d22ad37a0ff383d9691a9e` |

The remaining workstations (`ws01`–`ws07`) were downloaded but **not staged** (each ~136 GiB); this is
a documented scope decision (see `limitations.md` and the phase `quality_review.md`).

## Processing pipeline (read-only, one host at a time)

1. `unzip -p <host>.zip <host>/osdisk-<host>.vhd.zst | zstd -dc > /tmp/opencode/disk/<host>.vhd`
   (streamed — the intermediate `.zst` is never written to the evidence tree).
2. `sha256sum <host>.vhd` and compare against the manifest `vhd_sha256` (integrity gate).
3. Analyse the VHD **in place with libguestfs** (`guestfish --ro -a <host>.vhd -m <fs>`), reading only
   the blocks touched. This avoids a full raw conversion (no 127 GiB expansion for the Windows hosts).
4. Extract only targeted artefacts to `investigation/disk_forensics/supporting/`; **redact secrets**;
   delete the decompressed VHD afterwards to release disk.

Tools available: `qemu-img`, `qemu-nbd` (nbd kernel module absent → libguestfs path used), `guestfish`,
`virt-ls`, `virt-filesystems`, `virt-tar-out`, `virt-copy-out`, `fls`/`icat`/`mmls`/`fsstat` (TSK),
`zstd`, `unzip`.

## Per-host parsed status

| Host | Decompressed | Integrity (sha vs manifest) | Filesystem(s) | Analysis status |
|------|--------------|------------------------------|----------------|-----------------|
| lnx01 | ✅ 32,213,303,808 B | ✅ recomputed SHA-256 = `2f1fb984eb8ffad7f12e8028727fd7780d7d1e035fce82faaf6dd4c7895c6ed1` (matches manifest) | `/dev/sda1` ext4 `cloudimg-rootfs` (29 G) + `/dev/sda16` ext4 `BOOT` + `/dev/sda15` vfat UEFI | ✅ analysed (see `findings.md` DF-01…) |
| k8s01 | ✅ 32,213,303,808 B | ✅ recomputed SHA-256 = `8035ccefa011bce99603bf78ad4f7e8ba0eed5c1e5cc3e3eec7ad531982b28dc` (matches manifest) | GPT: `sda1` ext4 rootfs 31.1 GB, `sda14` bios-grub, `sda15` vfat UEFI, `sda16` ext4 BOOT | ✅ analysed (DF-32…DF-35) |
| k8s02 | ✅ 32,213,303,808 B | ✅ recomputed SHA-256 = `41729c3d91c0b70c701a1875a087e824086cb07ac26e46fedf9f7620b1bc04cf` (matches manifest) | GPT: `sda1` ext4 rootfs 31.1 GB, `sda14` bios-grub, `sda15` vfat UEFI, `sda16` ext4 BOOT | ✅ analysed (DF-28…DF-31) |
| egress01 | ✅ 32,213,303,808 B | ✅ recomputed SHA-256 = `9dfa4a3badd516e9a32c6d92768d773e2aad70c187a5fd0d6c7e2ed17f17309d` (matches manifest) | GPT: `sda1` ext4 rootfs 31.1 GB, `sda14` bios-grub, `sda15` vfat UEFI, `sda16` ext4 BOOT | ✅ analysed (DF-36…DF-40) |
| ca01 | ✅ 136,367,309,312 B | ✅ recomputed SHA-256 = `4830115af46dc22fe8cb1ee32eb3f257178ebc51585035b1017d2b9de8988a33` (matches manifest) | GPT: `sda1` EFI 16 MB, `sda2` vfat 103 MB, `sda3` NTFS `Windows` 136,243,525,120 B | ✅ analysed (DF-41…DF-45) |
| dc01 | ✅ 136,367,309,312 B | ✅ recomputed SHA-256 = `ef32e262ab63fe79be0d144c261beb2dfcfe8d9ae36199263df11e316a28e668` (matches manifest) | GPT: `sda1` EFI 16 MB, `sda2` vfat 103,809,024 B, `sda3` NTFS `Windows` 136,243,525,120 B | ✅ analysed (DF-46…DF-50) |
| web01 | ✅ 136,367,309,312 B | ✅ recomputed SHA-256 = `d32549d9ee7756a17926751593e7ccee106ace8cff656e33fdcbc1a78f2b83b0` (matches manifest) | GPT: `sda1` EFI 16 MB, `sda2` vfat 103 MB, `sda3` NTFS `Windows` 136,243,525,120 B | ✅ analysed (DF-20…DF-27) |
| fs01 | ✅ 136,367,309,312 B | ✅ recomputed SHA-256 = `4f43af026c1ae837e538b3faeb0003ffe4c5c44a85d22ad37a0ff383d9691a9e` (matches manifest) | GPT: `sda1` EFI, `sda2` vfat, `sda3` NTFS `Windows` (filesystem `/dev/sda3`) | ✅ analysed (DF-51…DF-57) |

## Notes / caveats

- Windows-node VHDs are 127 GiB **logical**; the `.vhd.zst` is ~13 GB, i.e. the disk is mostly empty
  (sparse). libguestfs reads only used blocks, so analysis does not require 127 GiB of scratch space.
- The manifests assert the decompressed-VHD hash; we independently recompute it after decompression
  and record pass/fail here. Where an archive's inner `.vhd.zst` SHA-256 is quoted it is the shipped
  `archive_sha256`, not a value we computed for the outer `.zip`.
- Snapshot times are **acquisition** times (delayed post-run), not occurrence times.

## Supporting artefacts (extracted, redacted)

| Host | File | Content |
|------|------|---------|
| lnx01 | `supporting/lnx01_tmp_{listing,file_inventory,secrets_map}.txt` | `/tmp` inventory; secret key-name map (values redacted) |
| lnx01 | `supporting/lnx01_tmp_scripts_redacted.txt` | recovered attacker scripts/data (all secret values redacted) |
| web01 | `supporting/web01_webshells_redacted.txt`, `web01_toolkit_inventory.txt`, `web01_collection_index.txt`, `web01_recon_notes_redacted.txt`, `web01_azure_customdata_notes.txt`, `web01_iis_access_analysis.txt`, `web01_sqli_payloads_redacted.txt`, `web01_iis_logs/` | web shells, toolkit hashes, collection/exfil drop, IIS access log |
| k8s02 | `supporting/k8s02_settlement_hijack_redacted.txt`, `k8s02_pod_access_analysis.txt`, `k8s02_host_summary.txt`, `k8s02_runcommand_falco_notes.txt` | hijacked workload output, pod access, anti-misattribution |
| k8s01 | `supporting/k8s01_registry_poisoning_notes.txt`, `k8s01_host_summary.txt` | registry push log + layer dissection; host summary |
| egress01 | `supporting/egress01_haproxy_egress_analysis.txt`, `egress01_host_summary.txt` | egress decision log (attacker C2/recon with allow/deny verdicts); host summary |
| ca01 | `supporting/ca01_host_summary.txt`, `ca01_runcommand_playbook_redacted.txt`, `ca01_ca_esc1_notes.txt` | CA host summary; RunCommand playbook stdout/stderr (creds redacted); CA request-table / ESC1 issuance notes |
| dc01 | `supporting/dc01_host_summary.txt`, `dc01_runcommand_playbook_redacted.txt`, `dc01_esc1_pkinit_notes_redacted.txt`, `dc01_hybrid_identity_notes_redacted.txt` | DC host summary; RunCommand Status 119–151 (hashes/blobs redacted); ESC1 request IDs + PKINIT/PTT; hybrid-identity probing |
| fs01 | `supporting/fs01_host_summary.txt`, `fs01_runcommand_playbook_redacted.txt`, `fs01_hybrid_identity_notes_redacted.txt`, `fs01_security_log_summary.txt` | FS host summary; RunCommand Status 65–202 (tokens/secrets/PII redacted); hybrid-identity / Entra / RDP / settlement notes; selective `Security.evtx` summary (accounts/IPs/paths only) |
