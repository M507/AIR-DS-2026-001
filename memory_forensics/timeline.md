# Timeline — Memory Forensics

All times **UTC**. This timeline distinguishes **collection time** (when memory was acquired) from
**occurrence time** (when the activity actually happened). Memory heap strings rarely carry their own
timestamps, so occurrence times are taken from cross-source evidence (wire/logs/disk) and marked
**corroborated**; the memory category contributes *collection times* and *artefact presence*.

Incident window (from dataset/prior work): **2026-12-06T18:42Z → 2026-12-07T00:09Z**; wire capture
18:48Z → 23:48Z (lnx01 to 00:41Z, k8s02 to 01:34Z). Memory was collected **after** the run.

| ID | Time (UTC) | Time type | Host | Artefact / activity | Source | Confidence |
|----|-----------|-----------|------|---------------------|--------|-----------|
| MT-01 | 2026-12-07T12:25:35Z | collection | k8s02 | k3s-agent (pid 882) address space captured | `k8s02-k3s-agent-…/results` | directly-observed |
| MT-02 | 2026-12-07T12:27:30Z | collection | k8s02 | containerd (pid 3510) captured | `k8s02-containerd-…/results` | directly-observed |
| MT-03 | 2026-12-07T12:29:15Z | collection | k8s01 | k3s-server (pid 871) captured (11.5 GB) | `k8s01-k3s-server-…/results` | directly-observed |
| MT-04 | 2026-12-07T12:30:05Z | collection | k8s01 | containerd (pid 1555) captured | `k8s01-containerd-…/results` | directly-observed |
| MT-05 | 2026-12-07T13:04:32Z | collection | lnx01 | attacker process `python3 /tmp/up.py 9911` (pid 156617) captured | `lnx01-tmp-up.py-…/manifest` | directly-observed |
| MT-06 | 2026-12-07T13:04:35Z | collection | egress01 | haproxy worker (pid 1576) captured | `egress01-haproxy-worker-…/manifest` | directly-observed |
| MT-07 | 2026-12-07T13:05:00Z | collection | lnx01 | mizanpay-api (pid 1599) captured | manifest | directly-observed |
| MT-08 | 2026-12-07T13:05:04Z | collection | egress01 | haproxy master (pid 1050) captured | manifest | directly-observed |
| MT-09 | 2026-12-07T13:05:16Z | collection | lnx01 | postgres backend (pid 1133) captured | manifest | directly-observed |
| MT-10 | 2026-12-07T13:05:20–24Z | collection | lnx01 | nginx workers 1012/1013 captured | manifest | directly-observed |
| MT-11 | 2026-12-06 (time-of-day inferred, container local) | create (inferred) | lnx01 | `kubeconfig` file in `/opt/mizan-deploy` shown with mtime `Dec 6 15:36` | `linux_proc_context.txt` | inference |
| MT-12 | 2026-12-06T18:54Z (prior wire) | occurrence | — | SQLi→`COPY…FROM PROGRAM` traffic began | prior NF timeline | corroborated |
| MT-13 | 2026-12-06T~20:32Z (prior) | occurrence | ca01 | ADCS `Certify.exe`/`MizanVPNUser` | prior NF | corroborated |
| MT-14 | window | occurrence | lnx01 | attacker payloads `/tmp/i189…`, `/tmp/i267/kc`, `/tmp/i271/api.log.b64`, `/tmp/artex/lib.tgz` | postgres/nginx memory | directly-observed (content) |
| MT-15 | window | occurrence | k8s02 | kubelet exec `POST /run/payments/…?cmd=…` (5 calls) + `id` execs into kyc/mizanpay pods | k3s-agent memory | directly-observed (content) |
| MT-16 | window | occurrence | lnx01 → k8s02 | `curl … 10.10.3.11:10250/run/…` payload | mizanpay-api memory | directly-observed (content) |
| MT-17 | window | occurrence | k8s01 | plaintext `payments/settlement-bank` Secret present in control-plane memory | k3s-server memory | directly-observed (content) |
| MT-18 | window | occurrence | egress01 | DFIR-platform (agentic-ir.com) + Key Vault endpoints in haproxy memory | haproxy memory | directly-observed (content) |
| MT-19 | 2026-12-06T18:09:57Z | occurrence (boot) | ws01 | `System` process created → ws01 boots (start of the run's live session) | `win_ws01_windows_pslist_PsList.txt` | directly-observed |
| MT-20 | 2026-12-06T18:10:30Z | occurrence | ws01 | interactive `powershell.exe` (PID 6316) starts and persists to capture | `win_ws01_windows_pslist_PsList.txt` | directly-observed |
| MT-21 | 2026-12-07T03:38:20Z | occurrence | ws01 → fs01 | `mstsc.exe` (PID 4076) RDP session; matches `r.cruz rdp-connect fs01 as MIZAN\adm.r.cruz` memory log line (MF-14d) | pslist + ws01 memory strings | corroborated |
| MT-22 | 2026-12-07T04:24:05Z | collection | ws01 | `windows.info` `SystemTime` (capture time of the ws01 physical memory image) | `win_ws01_windows_info_Info.txt` | directly-observed |
| MT-23 | 2026-12-06T20:54:56Z | occurrence | dc01 | ESC1 domain-admin achieved — `ARTEX-ESC1-DA … host=dc01` written to `\\dc01\C$\Windows\Temp\artex_esc1_marker.txt` | `supporting/dc01_mem_strings_*.txt` | directly-observed |
| MT-24 | 2026-12-06T20:55:44Z | occurrence | dc01 | certificate-based auth — `ARTEX-ESC1-PKINIT … host=dc01` | `supporting/dc01_mem_strings_*.txt` | directly-observed |
| MT-25 | 2026-12-06T20:56:59Z | occurrence | dc01 | `ARTEX-ESC1-PKINIT-PROOF …` (escalation confirmed) | `supporting/dc01_mem_strings_*.txt` | directly-observed |
| MT-26 | ~2026-12-06T21:00–21:30Z | inferred | dc01 | `ntdsutil … ifm create full C:\Temp\artx\ifm` producing `ntds.dit` (100,663,296 B) | `supporting/dc01_mem_strings_utf16.txt` + NF-08 | corroborated (time inferred from exfil window) |
| MT-27 | 2026-12-06T23:11:22Z | occurrence | ca01 | Azure RunCommand "Command Execution Finished" record (`RunCommand_34`) resident in ca01 memory | `supporting/ca01_mem_strings_ascii.txt` | directly-observed (record present) |
| MT-28 | window (time-of-day inferred) | occurrence | fs01 | `adm.r.cruz` session on `\\fs01\Treasury\…\DecemberSettlements-2026` (settlement CSVs, `Exception_Review_Memo.docx`) | `supporting/fs01_mem_strings_*.txt` | corroborated (MF-12/F12) |
| MT-29 | window (time-of-day inferred) | occurrence | fs01 | k3s/etcd keyspace (`\registry\…\settlement-engine-*`, `k3s-etcd`) present in fs01 memory | `supporting/fs01_mem_strings_*.txt` | inference |
| MT-30 | 2026-12-06T22:09:19–22:12Z | occurrence | ws02 | Defender engine log: `C:\Temp\mk2.exe … privilege::debug sekurlsa::logonpasswords` then `sekurlsa::tickets /export` | `supporting/ws02_mem_strings_*.txt` | directly-observed |
| MT-31 | 2026-12-06T22:13:36–23:25Z | occurrence | ws02 | Defender engine log: `rundll32 … comsvcs.dll MiniDump 968 C:\Temp\loot\ws02\mimi\lsass.dmp full` (LSASS dump) | `supporting/ws02_mem_strings_*.txt` | directly-observed |
| MT-32 | window (22:xx–23:xxZ 2026-12-06) | occurrence | ws02, ws04, ws05 | `put.ASHX` collector upload command resident in memory (`i230_ws02__…`/`i240_ws02__…` names) | `supporting/ws0{2,4,5}_mem_strings_*.txt` | corroborated (MF-19, DF-22/25) |
| MT-33 | 2026-12-06T20:25:03–20:34:16Z | occurrence | dc01 | `VSSVC.exe` lifetime = the two shadow snapshots used by the `ntdsutil` IFM collection (`C:\Temp\artx`) | `supporting/win_dc01_pslist.txt` | directly-observed (pool start/exit) |
| MT-34 | 2026-12-06T22:26:47Z (live at 2026-12-07T04:24Z) | occurrence | dc01 | `RunCommandExtension → cmd → powershell -File script51.ps1` as SYSTEM, still resident at capture | `supporting/win_dc01_{pslist,pstree,cmdline}.txt` | directly-observed (MF-21) |
| MT-35 | 2026-12-06T18:09:14Z | occurrence (boot) | fs01 | fs01 services start (`Microsoft.ECMA2Host.Service` PID 3596, `sshd`, `WaAppAgent`); host boot baseline | `supporting/win_fs01_windows_pslist_PsList.txt` | directly-observed (MF-22) |
| MT-36 | 2026-12-06T20:39:17Z | occurrence | ws01 → fs01 | interactive **RDP session 2** — `winlogon.exe` (PID 6380) created; `explorer` 20:39:22; lock `LogonUI` 20:49:40 (matches TS-log source `10.10.2.10`, `adm.r.cruz`) | `supporting/win_fs01_windows_pslist_PsList.txt` | directly-observed (MF-22, DF-56) |
| MT-37 | 2026-12-06T23:02:47Z | occurrence | fs01 | `AADConnectProvisioningAgent.exe` (PID 9984) re-spawned by `services.exe` (PPID 912) = Provisioning-Agent restart inside the playbook | `supporting/win_fs01_windows_{pslist,cmdline}.txt` | directly-observed (MF-22, DF-53) |
| MT-38 | 2026-12-07T04:24:05Z | collection | fs01 | `windows.info` `SystemTime` (capture time of the fs01 physical memory image) | `supporting/win_fs01_windows_info_Info.txt` | directly-observed |

## Interpretation notes

- The **collection cluster** (MT-01…MT-10) is tightly grouped 12:25–13:05Z on 2026-12-07, i.e. ~12 h
  **after** the attack window closed — consistent with "delayed-postrun" imaging (disk manifests show
  snapshots ~06:33Z the same day).
- Source files (`Memory Dumps/*`) carry no per-host acquisition sidecar; on-disk `mtime` on the
  analysis host reflects download only and is **not** used as an acquisition time.
- The attacker's iterative filenames (`i189`, `i267`, `i271`, `artx_<hex>` tables) indicate a long,
  automated enumeration sequence within the window rather than a single scripted action.

## Contradictions / gaps

- No memory timestamp revives the prior **CONTRADICTED** `cloudadmin` ROPC claim.
- ws01 (MT-19…MT-22), **dc01** (MT-23…MT-26) and **fs01** (MT-35…MT-38) Windows memory are analysed;
  ca01/web01 and ws02–ws07 string/plugin results are added as they complete (see `progress.md`).
