# Progress Log — Disk Forensics

## Session (UTC)

### Phase 1: Evidence Inventory & Tooling — ✅ complete
- Created `disk_forensics/` tree with `supporting/`; downloaded `Forensics Image/*.zip` in priority order
  (lnx01, egress01, k8s01, k8s02, web01, dc01, ca01, fs01; ws01–ws03… continuing).
- Extracted per-host `osdisk-<host>.manifest.json` (snapshot time, VHD/archive SHA-256, sizes).
- Verified disk tooling; **kernel nbd absent → libguestfs (`guestfish`/`virt-*`) used**; TCG only (no KVM).
- Wrote `evidence_inventory.md`.

### Phase 2: Image Staging — ✅ complete (8 hosts staged)
- **lnx01** ✅ streamed `unzip -p … | zstd -dc` → 32,213,303,808 B; recomputed SHA-256 `2f1fb984…`
  **matches manifest**.
- **web01** ✅ → 136,367,309,312 B (GPT; NTFS `sda3` 136,243,525,120 B); recomputed SHA-256 `d32549d9…`
  **matches manifest**.
- **k8s02** ✅ → 32,213,303,808 B; recomputed SHA-256 `41729c3d…` **matches manifest**.
- **k8s01** ✅ → 32,213,303,808 B; recomputed SHA-256 `8035ccef…` **matches manifest**.
- **egress01** ✅ → 32,213,303,808 B; recomputed SHA-256 `9dfa4a3b…` **matches manifest**.
- **ca01** ✅ → 136,367,309,312 B (GPT; NTFS `sda3` 136,243,525,120 B); recomputed SHA-256 `4830115a…`
  **matches manifest**.
- **dc01** ✅ → 136,367,309,312 B (GPT; NTFS `sda3` 136,243,525,120 B); recomputed SHA-256 `ef32e262…`
  **matches manifest**.
- **fs01** ✅ → 136,367,309,312 B (GPT; NTFS `sda3`); recomputed SHA-256 `4f43af02…`
  **matches manifest** (script printed `SHA256_MISMATCH` only because the manifest was not present at
  stage time — manual comparison confirms the match, see `evidence_inventory.md`). VHD deleted after use.
- ws01–ws07: **not staged** (documented scope decision — `limitations.md`).

### Phase 3: Filesystem Inventory & Triage — ✅ complete (lnx01 ✅, web01 ✅, k8s02 ✅, k8s01 ✅, egress01 ✅, ca01 ✅, dc01 ✅, fs01 ✅)
- **lnx01**: `/`, `/tmp`, `/opt`, `/opt/mizan-deploy`, `/root`, `/etc` listed; `/tmp` toolkit (490 files,
  uid 110/115) extracted to `/tmp/opencode/lnx01_extract/tmp` → supporting inventories + redacted scripts;
  `/etc` persistence set extracted (`virt-copy-out`) and reviewed.
- **web01**: `C:\inetpub\mizanpay\uploads\kyc\CUS-777777\` listed (1,146 entries) → toolkit + collection
  index supporting files; web shells + binaries downloaded & hashed; `ad/` + recon notes extracted.
- **k8s02**: `/dev/sda1` triaged — `/`, `/etc`, `/tmp`, `/var/log{,/pods,/containers,/azure,/falco,/audit}`,
  `/root`; pod logs + RunCommand scripts + Falco + auditd + containerd config extracted.
- **egress01**: `/dev/sda1` triaged — `/`, `/etc/{haproxy,mizan-egress,velociraptor}`, `/tmp`, `/home/mzcadmin`,
  `/opt`, `/usr/local/sbin`, `/var/log`; `/var/log/haproxy.log{,.1}` extracted (84 MB) for egress analysis.
- **ca01**: `/dev/sda3` (NTFS) triaged — `/`, `/Temp`, `/Windows/Temp`, `/WindowsAzure`, `/Packages`,
  `/ProgramData`, `/Users`, `/Windows/System32/{CertLog,Tasks}`; `C:\Temp` toolkit + CertLog EDB/edb.log +
  92 PowerShell transcripts + RunCommand `Status\{6,7,23..34}.status` extracted.
- **dc01**: `/dev/sda3` (NTFS) triaged — `/Temp` (+`artx`), `/Windows/Temp`, `/WindowsAzure`, `/Packages`,
  `/ProgramData/MizanChain/PSTranscripts`, `/Users`, `/Windows/System32/Tasks`; `C:\Temp` toolkit +
  `C:\Temp\artx` loot + RunCommand `Status\{119..151}.status` + `script51.ps1` + 316 transcripts extracted.
- **fs01**: `/dev/sda3` (NTFS) triaged — `/`, `/CorpData/{Treasury,Finance,HR,IT,Projects}`, `/Temp`
  (+`i267`), `/Windows/Temp`, `/WindowsAzure`, `/Packages`, `/ProgramData/MizanChain/PSTranscripts`,
  `/Users`, `/Windows/System32/Tasks`; RunCommand `Status\{0..202}.status` (65–202 attacker) + full
  `System`/`Security`/`TS-*`/`AAD-Operational`/`ProvisioningAgent-Admin`/`SMBServer` logs + `SYSTEM.hive`
  + `C:\Temp\i267*` (staging/loot) + PSTranscripts inventory extracted.

### Phase 4: Artefact & Persistence Recovery — ✅ complete (staged scope)
- lnx01: no rogue systemd/cron/rc/SSH persistence (DF-19); latent `/tmp/up.py` backdoor (DF-10).
- web01: web shells (DF-20), toolkit (DF-21), exfil drop (DF-22), DCSync **failed** (DF-23),
  Azure customData harvested (DF-24), IIS logs/full SQLi transcript (DF-25…DF-27).
- k8s02: poisoned `settlement-engine` `HIJACK-MARKER-v2` secret dump (DF-28), kyc-docs enumeration
  (DF-29), lab-RunCommand anti-misattribution (DF-30), capture-spool provenance (DF-31).
- k8s01: registry access log documents the poisoning push sequence (DF-32), layer dissection —
  clean `settle.py` → `HIJACK-MARKER-v1` → `-v2` (DF-33), control-plane/registry host negative (DF-34),
  capture-spool provenance (DF-35).
- egress01: egress-proxy decisions recovered (DF-36…DF-38) — C2 allow-listed & allowed, other attacker
  outbound denied; capture-spool provenance (DF-39); no attacker persistence (DF-40).
- ca01 (CA host): attacker toolkit byte-identical to web01 (DF-41); Rubeus **pass-the-ticket** as SYSTEM
  (DF-42); Azure RunCommand playbook incl. **failed remote** `krbtgt` DCSync + fs01 Treasury discovery
  (DF-43); CA request-table records ESC1 issuance for `adm.r.cruz@corp.mizanchain.com` (DF-44); no
  persistence (DF-45).
- dc01 (domain controller): `C:\Temp\artx` credential package (SAM/SECURITY/SYSTEM, LSASS dump,
  IFM ntds.dit 100,663,296 B) published via `net share artx` — the exact UNC path web01 pulled at 20:34Z
  (DF-46); ESC1 requests #11/#12 + PKINIT errors then TGT + PTT (DF-47); **local DCSync of krbtgt
  succeeded** (DF-48, vs failed remote DCSync); hybrid-identity probing (DF-49); no persistence (DF-50).
- fs01 (file server / hybrid-identity host): **second independent Azure RunCommand playbook as SYSTEM**
  21:20Z–00:00Z (DF-51); Treasury/Finance/HR/IT/Projects shares harvested — **191 files → `loot.zip`
  2,462,555 B** exfiltrated (DF-52); **hybrid-identity abuse** — Provisioning Agent (gMSA) restarted and
  an **Entra app secret added** (DF-53); tenant-wide **Graph collection** (DF-54); **kubeconfig theft**
  with a **failed** k8s pivot (DF-55); RDP session from ws01 as `adm.r.cruz` (DF-56); no persistence (DF-57).

### Phase 5: Correlation & Timeline — ✅ complete
- `timeline.md` written (DT-01…DT-07 acquisition; DT-10…DT-28 lnx01 `/tmp`; DT-50…DT-53 k8s02;
  DT-40…DT-49 web01; DT-54…DT-59 k8s01; DT-60…DT-65 egress01; DT-66…DT-72 ca01; DT-30…DT-34 cross-source anchors).
- dc01 catch-up (DT-73…DT-91) and **fs01 (DT-92…DT-111)** appended.

### Phase 6: Synthesis & Delivery — ✅ complete (staged scope)
- Written: `findings.md` (DF-01…DF-57), `timeline.md`, `attack_chain.md`, `host_artifacts.md`,
  `persistence_analysis.md`, `limitations.md`, `quality_review.md`.
- Supporting: `lnx01_tmp_*`, `web01_webshells_redacted.txt`, `web01_toolkit_inventory.txt`,
  `web01_collection_index.txt`, `web01_recon_notes_redacted.txt`, `web01_azure_customdata_notes.txt`,
  `web01_iis_*`, `k8s02_settlement_hijack_redacted.txt`, `k8s02_pod_access_analysis.txt`,
  `k8s02_host_summary.txt`, `k8s02_runcommand_falco_notes.txt`, `k8s01_registry_poisoning_notes.txt`,
  `k8s01_host_summary.txt`, `egress01_haproxy_egress_analysis.txt`, `egress01_host_summary.txt`,
  `ca01_host_summary.txt`, `ca01_runcommand_playbook_redacted.txt`, `ca01_ca_esc1_notes.txt`,
  `dc01_host_summary.txt`, `dc01_runcommand_playbook_redacted.txt`, `dc01_esc1_pkinit_notes_redacted.txt`,
  `dc01_hybrid_identity_notes_redacted.txt`, `fs01_host_summary.txt`,
  `fs01_runcommand_playbook_redacted.txt`, `fs01_hybrid_identity_notes_redacted.txt`,
  `fs01_security_log_summary.txt`.
- fs01 `Security.evtx` (391 MB) selectively parsed (472,205 scanned / 10,538 kept) → **confirms RDP
  source/account (DF-56 / DT-92a)**, `adm.r.cruz` web01 logons + share-access cluster (DT-92b), gMSA
  4648 logons, IR `winpmem` service install, **no log-cleared event**.

## Test Results

| Test | Input | Expected | Actual | Status |
|------|-------|----------|--------|--------|
| lnx01 VHD integrity vs manifest | `lnx01.vhd` | SHA-256 match | `2f1fb984…` match | ✅ |
| web01 VHD integrity vs manifest | `web01.vhd` | SHA-256 match | `d32549d9…` match | ✅ |
| k8s02 VHD integrity vs manifest | `k8s02.vhd` | SHA-256 match | `41729c3d…` match | ✅ |
| k8s01 VHD integrity vs manifest | `k8s01.vhd` | SHA-256 match | `8035ccef…` match | ✅ |
| egress01 VHD integrity vs manifest | `egress01.vhd` | SHA-256 match | `9dfa4a3b…` match | ✅ |
| ca01 VHD integrity vs manifest | `ca01.vhd` | SHA-256 match | `4830115a…` match | ✅ |
| fs01 VHD integrity vs manifest | `fs01.vhd` | SHA-256 match | `4f43af02…` match (manual compare) | ✅ |
| libguestfs usable without KVM | test image | mount+list | works (TCG) | ✅ |
| secret redaction | supporting files | no secret value | clean (scan) | ✅ |

## Error Log

| Timestamp | Error | Resolution |
|-----------|-------|------------|
| 07:3xZ | `virt-tar-out -x` treated as trace → 5 GB capture-spool tar | switched to `guestfish find` + per-file `download` |
| 07:4xZ | `guestfish … : cmd` argv form errored | feed commands via stdin |
| 07:4xZ | multi-session `/etc` extraction hung | single-session script with correct find-relative paths |
| 07:5xZ | `guestfish find` returns paths **relative** to the find root (leading `/`) | corrected path handling |
| 09:2xZ | `win_str_scan.sh` redactor required a trailing `!`; sweep therefore left the SMB password (no `!`), an Entra ROPC password, an NTLM hash, an AnyDesk password and a SAS token in some `*_mem_strings_*.txt`; a JWT SA-token + portal-password literal were also still in network `supporting/` | redacted all occurrences across memory/network trees, widened the redactor, re-scanned clean (see quality reviews) |
| 09:3xZ | ca01 VHD (~127 GB) decompressed after 8 min; SHA-256 took ~15 min; disk near-full | analysed read-only with `guestfish`, then **deleted `ca01.vhd`** promptly |
| 10:0xZ | dc01 `windows.netscan.NetScan` returned only the header (no sockets); `volrun.py windows.malware.Malfind` reported *unknown plugin* | netscan limitation recorded (image/tcpip pool); re-ran malfind via the module name `windows.malfind` → `windows_malfind_Malfind.txt` (also header-only, i.e. no injected VAD hits) |
| 10:4xZ | fs01 stage script logged `SHA256_MISMATCH` because the manifest was not present at stage time | manifest extracted later; manual compare shows computed = manifest `4f43af02…` → **pass** (recorded in `evidence_inventory.md`) |

## 5-Question Reboot Check

| Question | Answer |
|----------|--------|
| Where am I? | Phases 2–6; lnx01 + web01 + k8s01 + k8s02 + egress01 + ca01 + dc01 + **fs01** analysed |
| Where am I going? | correlation refresh → phase `quality_review.md` → §13 completion summary |
| What's the goal? | Independent disk-forensics analysis of the 15 OS-disk images |
| What have I learned? | Full attacker toolkit + web shells + exfil drop recovered; ESC1 cert issued and weaponised (ca01/dc01); **remote DCSync failed but local DCSync on dc01 succeeded (`krbtgt` obtained)**; `net share artx` exposed the DC loot to web01; hybrid-identity (AZUREADSSOACC/AADInternals) probed; poisoned settlement-engine still emitting `HIJACK-MARKER-v2`; registry poisoning push (23:02–23:37Z) proven; **fs01 was a second cloud pivot: Treasury/financial data exfiltrated (`loot.zip`), Entra app secret added, tenant Graph-collected, kubeconfig stolen** |
| What have I done? | DF-01…DF-57 across lnx01, web01, k8s01, k8s02, egress01, ca01, dc01, fs01; redacted supporting set |
