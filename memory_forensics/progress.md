# Progress Log — Memory Forensics

## Session (UTC)

### Phase 1: Evidence Inventory & Environment — ✅ complete
- **Started:** 06:57Z · **Completed:** 07:2xZ
- Actions:
  - Loaded `planning-with-files`; created `memory_forensics/` tree with `supporting/`.
  - Catalogued `Memory Dumps/`: 11 Windows `*-PhysicalMemory.raw` + 4 process-memory archives
    (`egress01`, `k8s01`, `k8s02`, `lnx01`) with `extracted/lnx01-process-memory/`.
  - Recorded `volatility3` 2.28.2 (`/opt/volatility3-venv`, `/usr/local/bin/vol`); missing optional
    `Crypto`/`yara`. Documented the truncated-image workaround (read-only padded `dmsetup` view) and
    the manual PDB→ISF symbol build.
  - Wrote `evidence_inventory.md` (per-file type/size/host/hash/capture-time/parsed status).
- Files: `memory_forensics/evidence_inventory.md`, `task_plan.md`, `progress.md`.

### Phase 4: Linux Process Memory — ✅ complete (analysis)
- **Started:** 07:0xZ · **Completed:** 07:3xZ
- Actions:
  - Extracted/streamed the 11 small process blobs + the 11.5 GB `k3s-server` blob; SHA-256 recomputed
    for the 10 sub-500 MB blobs and **verified 10/10 ✅** against the flow manifests.
  - Selective string/IOC passes and targeted carving; base64-decoded attacker scripts.
  - Recovered (see `findings.md` MF-01…MF-13) and wrote supporting extracts:
    `postgres_memory_attacker_cmds.txt`, `lnx01_memory_attacker_cmds.txt`, `linux_proc_context.txt`,
    `linux_proc_ioc_hits.txt`, `kubelet_exec_recovered.txt`, `k8s_egress_proc_ioc_context.txt`,
    `k8s02_kubelet_exec.txt`, `attacker_k8s_recon_reconstructed.txt`,
    `k8s02_pod_exec_payloads.txt`, `k8s02_pods_containerd.txt`.

### Phase 2/3: Windows Memory — Host Overview & Targeted Artifacts — ✅ complete (ws01, dc01, fs01 structural; ca01/ws02–ws07 strings; web01/ca01 structural not run — documented gap)
- **Image SHA-256 (all 11 physical-memory images) computed** → `/tmp/opencode/mem_sha256.txt`
  (ca01, dc01, fs01, web01 ~20.4 GB; ws01–ws07 ~11.8 GB; plus the 4 process archives). Recorded in
  `evidence_inventory.md`.
- Volatility symbol cache built; **ws01 fully analysed** (build 26100, 2 CPU, SystemTime
  2026-12-07T04:24:05Z). Plugins run in one kernel scan (`/tmp/opencode/volrun.py`):
  `windows.info` ✅, `pslist` ✅, `pstree` ✅, `cmdline` ✅, `netscan` ✅, `svcscan` ✅, `dlllist` ✅, `malfind` ✅.
  Outputs copied to `supporting/win_ws01_*.txt`.
- ws01 results: **MF-14a** PowerShell exfil script → `put.ASHX`; **MF-14b** Azure RunCommand JSON;
  **MF-14c** credential-theft/tunnel tooling strings; **MF-14d** `adm.r.cruz` RDP log line + benign
  `\IT\*` tasks + lab `velociraptor-client.agenticir.si`; **MF-14e** kubeconfig checklist;
  **MF-14f** process timeline (no live attacker binary); **MF-14g** hidden-PowerShell autostart
  `C:\ProgramData\MizanChain\workday\workday.ps1 -Role admin` (flagged for disk confirmation).
- `strings` IOC sweep → `supporting/<host>_mem_strings_ascii.txt` / `_utf16.txt`
  (**all 11 Windows images ✅** — `win_str_all.sh` finished: ca01, web01, fs01, ws02…ws07).
- **ws02–ws07 analysed (MF-19, MT-30…MT-32):** the collector uploader (`put.ASHX` to web01) and
  mimikatz/LSASS-dump activity. **ws02** carries a Defender engine log with exact times —
  `C:\Temp\mk2.exe … privilege::debug sekurlsa::logonpasswords` (22:09:19Z) and `sekurlsa::tickets /export`
  (22:11:19Z), and `rundll32 … comsvcs.dll MiniDump 968 C:\Temp\loot\ws02\mimi\lsass.dmp full`
  (22:13:36Z / 22:28Z / 23:16–23:25Z). ws04/ws05 memory holds the resident `CommandLine= … $wc.UploadFile(…
  put.ASHX …)`; ws03–ws06 hold `sekurlsa::*` strings. **Generic malware/AV-signature strings with
  non-ARTEX endpoints were excluded** (anti-misattribution).
- **fs01 structural plugins run (MF-22, MT-35…MT-38):** `info` ✅ `pslist` ✅ `pstree` ✅ `cmdline` ✅
  `svcscan` ✅ `netscan` ✅(header only) `malfind` ✅. Found the **RDP session 2** cluster (ws01→fs01,
  `adm.r.cruz`, winlogon 20:39:17Z, lock 20:49:40Z) and the **`AADConnectProvisioningAgent.exe` PID 9984
  re-spawn at 23:02:47Z** (matches the playbook restart). `svcscan` = no attacker service; `malfind` RWX
  only in managed services (`Microsoft.ECMA`, `WaAppAgent`, `WindowsAzureGu`); `netscan` no rows.
  Outputs → `supporting/win_fs01_*.txt`. **`malfind` completed:** 79 RWX `VadS` regions in 8 known
  managed-service processes, **none starting with `MZ`** → negative for injection.
- **Memory staging cleanup:** after the fs01 run finished, the read-only provisional devices were removed
  (`dmsetup remove memdc01/memfs01/memws01`; `losetup -d` of the `*-PhysicalMemory.raw` and `zero_pad.bin`
  loops). The four Linux process-memory archives were never copied out of `Memory Dumps/`.
- **dc01 structural plugins run (MF-21, MT-33/MT-34):** `info` ✅ `pslist` ✅ `pstree` ✅ `cmdline` ✅
  `svcscan` ✅ `malfind` ✅ `netscan` ✅(header only). Found the **live**
  `RunCommandExtension → cmd → powershell -File script51.ps1` chain as SYSTEM (created 22:26:47Z, still
  resident at the 04:24Z capture) and the `VSSVC.exe` lifetime 20:25:03–20:34:16Z matching the IFM
  collection. `svcscan` = no attacker service; `malfind` RWX regions only in known processes
  (`MicrosoftDnsAg` JIT, `powershell`, `RunCommandExte`); `netscan` returned no rows (limitation).
- **dc01 analysed (MF-16, MT-23…MT-26):** ADCS **ESC1** (Certify → `MizanVPNUser`, run as `svc_settle`),
  `ARTEX-ESC1-DA/PKINIT/PKINIT-PROOF` markers (20:54:56Z / 20:55:44Z / 20:56:59Z), **`ntdsutil` IFM**
  producing `ntds.dit` **100,663,296 B** (== NF-08 exfil size) via a VSS shadow copy, `Certify.exe`
  pulled from the **web01 web shell** (`http://10.10.1.20/…`), and Azure **RunCommand** JSON on the DC.
  Defensive EDR regex text in memory was explicitly excluded from the IOC set.
- ws01 **`svcscan`/`netscan`** done (MF-14h): no attacker service, **no live connections** at capture;
  only Velociraptor (lab) + Elastic Agent + Azure Guest/RdAgent. ws01 `dlllist` shows **no DLL** loaded
  from a non-standard path; `malfind` running.
- Per-host plugin results copied to `supporting/win_<host>_*.txt` and summarised in `host_artifacts.md`.

### Phase 5: Correlation & Timeline — ✅ complete
- `timeline.md` written (collection vs. occurrence times; MT-01…MT-38).
- `attack_chain.md` written; cross-source correlation completed in `../correlation/`.

### Phase 6: Synthesis & Delivery — ✅ complete
- Written: `findings.md` (MF-01…MF-22), `host_artifacts.md`, `process_analysis.md`, `timeline.md`,
  `attack_chain.md`, `limitations.md`, `quality_review.md`, `evidence_inventory.md`.
- Correlation refresh (C-31…C-35) and the phase-level `../quality_review.md` delivered.

## Test Results

| Test | Input | Expected | Actual | Status |
|------|-------|----------|--------|--------|
| SHA-256 of 10 small process blobs vs manifests | `Memory Dumps/*` | match | 10/10 match | ✅ |
| `vol windows.info` on padded ws01 image | `/dev/mapper/memws01` | resolve kernel | build 26100, DTB 0xa25000 | ✅ |
| `vol` plugins on ws01 | one kernel scan, all plugins | outputs | info/pslist/pstree/cmdline/netscan/svcscan/dlllist/malfind all done | ✅ |
| Image SHA-256 for all 11 physical-memory images | `Memory Dumps/*` | computed | `/tmp/opencode/mem_sha256.txt` | ✅ |
| leak scan of `memory_forensics/supporting/` | redaction | no secret value | clean (after redaction fix) | ✅ |

## Error Log

| Time (UTC) | Error | Attempt | Resolution |
|-----------|-------|---------|------------|
| 07:0xZ | Volatility DTB bounds check failed on `*.raw` | 1 | Read-only `losetup`+`dmsetup` padded view (append zero tail) |
| 07:1xZ | In-plugin MSDL symbol download raised `InvalidAddressException` | 1 | Manual `ntkrnlmp.pdb` fetch + local `pdbconv` → ISF |
| 07:2xZ | `volrun.py` "unknown plugin windows.pslist" | 1 | `framework.import_files(volatility3.plugins, ignore_errors=True)` + short-name→module resolution |
| 07:2xZ | `import volatility3` failed under bare `python3` | 1 | Invoke with `/opt/volatility3-venv/bin/python` |
| 07:2xZ | Lab SMB password written into a generated context file | 1 | Redacted across category; leak scan clean; note in `quality_review.md` |
| 10:0xZ | dc01 `windows.netscan` returned header-only; `windows.malfind` initially skipped as *unknown plugin* | 1 | `malfind` re-run as `windows.malfind` (module `windows.malware.malfind`); netscan emptiness recorded in `limitations.md`/`quality_review.md` |
| 09:1xZ | dc01 Volatility failed silently — `windows.info.Info: ` with empty message | 1 | Root cause: **truncated** dc01 ISF `5ABAED61…-1.json.xz` (`xz` EOFError surfaced as `UnsatisfiedException` once automagic logging enabled). Re-fetched the matching `ntkrnlmp.pdb` (MSDL `<GUID><age>`) and rebuilt the ISF via `pdbconv`; re-ran plugins. |

## 5-Question Reboot Check

| Question | Answer |
|----------|--------|
| Where am I? | Windows memory (Phases 2/3): ws01 + dc01 + fs01 structural; ca01/ws02–ws07 strings; Linux complete |
| Where am I going? | Correlation refresh → phase `quality_review.md` → §13 completion summary |
| What's the goal? | Independent memory-forensics analysis of the 15-host corpus |
| What have I learned? | MF-01…MF-22 (`findings.md`) — incl. fs01 RDP session + Provisioning-Agent restart |
| What have I done? | Inventory + Linux process memory + ws01/dc01/fs01 structural + fleet strings (all 11 images) + deliverables |
