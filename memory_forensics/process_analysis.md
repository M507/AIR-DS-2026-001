# Process Analysis — Memory Forensics

Processes recovered from memory. Linux process dumps are full address-space captures (Velociraptor
`Generic.Client.VQL … upload(accessor="process")`); Windows process inventory comes from
`windows.pslist/pstree/cmdline`. All times UTC.

## Linux process dumps (captured 2026-12-07)

| Host | Process | PID | Command line | Captured (UTC) | Blob size | SHA-256 (verified) |
|---|---|---|---|---|---|---|
| lnx01 | mizanpay-api | 1599 | `/usr/bin/python3 /opt/mizanpay/api.py` | 13:05:00Z | 38,764,544 | `ae2524e2f991084c…` ✅ |
| lnx01 | postgres | 1133 | `postgres -D /var/lib/postgresql/16/main` | 13:05:16Z | 228,130,816 | `c648973c6ce14ac9…` ✅ |
| lnx01 | nginx-worker-1 | 1012 | `nginx: worker process` | 13:05:20Z | 12,763,136 | `c0d4ec257249d269…` ✅ |
| lnx01 | nginx-worker-2 | 1013 | `nginx: worker process` | 13:05:24Z | 12,763,136 | `32305a52c1ce336d…` ✅ |
| lnx01 | **tmp-up.py** | **156617** | **`python3 /tmp/up.py 9911`** | 13:04:32Z | 24,285,184 | `526fb4cfe1c1ec56…` ✅ |
| egress01 | haproxy-master | 1050 | `haproxy -Ws -f /etc/haproxy/haproxy.cfg` | 13:05:04Z | 19,881,984 | `9cbc49e14193ea68…` ✅ |
| egress01 | haproxy-worker | 1576 | `haproxy -sf 1138 -x sockpair@4 …` | 13:04:35Z | 22,818,816 | `35e31b955bc06702…` ✅ |
| k8s01 | k3s-server | 871 | `/usr/local/bin/k3s server` | 12:29:15Z | 11,554,549,760 | `bdcc64c74d0d62bc…` (flow) |
| k8s01 | containerd | 1555 | `containerd` | 12:30:05Z | 334,901,248 | `b96283cb54793e79…` ✅ |
| k8s02 | k3s-agent | 882 | `/usr/local/bin/k3s agent` | 12:25:35Z | 346,370,048 | `3c95827154f1349e…` ✅ |
| k8s02 | containerd | 3510 | `containerd` | 12:27:30Z | 334,508,032 | `58fa5b3b5065fd47…` ✅ |

SHA-256 for the ten sub-500 MB blobs was **recomputed** and matches the flow manifests/results
(10/10 ✅). The 11.5 GB k3s-server blob hash is from the shipped flow result.

### Relevant process behaviour observed in memory

- **lnx01 postgres (1133):** held the SQLi `COPY … FROM PROGRAM` payloads and the resulting command
  output (e.g. `ls -l /tmp/artex/`, `cut -c 1-19660 /tmp/i271/api.log.b64`). This is the process that
  executed the attacker's shell commands as the DB OS user. (`/bin/sh: 1: ps: not found`, `/bin/sh:
  1: ss: not found` fragments show commands ran in a minimal container.) — MF-01.
- **lnx01 mizanpay-api (1599):** held the kubelet exec `curl … 10.10.3.11:10250/run/…` and normal
  app env/paths (`/opt/mizanpay/api.py`, `USER=mizanpay`). — MF-03, MF-11.
- **lnx01 nginx workers (1012/1013):** retained inbound request lines with the attacker
  `X-Forwarded-For` and `Host: 10.10.1.30`. — MF-02.
- **lnx01 tmp-up.py (156617):** a **non-application** process (`python3 /tmp/up.py 9911`), i.e. a
  memory-resident backdoor running ~12 h after the run. — MF-10.
- **k8s02 k3s-agent (882):** kubelet request log retained `POST /run/<ns>/<pod>/<ctr>?cmd=…` exec
  calls and the attacker's recon scripts. — MF-04.
- **k8s02 containerd (3510):** OCI runtime specs of the attacker's pod execs (base64 python payloads,
  KYC IDOR probe, `/tmp/tk.py` staging). — MF-05.
- **k8s01 k3s-server (871):** control-plane state incl. plaintext `payments/settlement-bank` Secret. — MF-07.
- **egress01 haproxy (1050/1576):** outbound policy state referencing lab telemetry + Key Vault; no
  attacker C2 endpoint resident. — MF-13.

### dc01 (domain controller) — structural plugins

Source: `supporting/win_dc01_{pslist,pstree,cmdline,svcscan,malfind,netscan,info}.txt` (MF-21).

| PID | PPID | Process | Created (UTC) | Note |
|---|---|---|---|---|
| 3352 | 3340 | `cmd.exe` | 2026-12-06T22:26:47Z | wrapper for script51 |
| 2612 | 3352 | `cmd.exe` | 22:26:47Z | `cmd /C ...RunCommandExtension.exe "enable"` |
| 7692 | 2612 | `RunCommandExte` | 22:26:47Z | Azure RunCommand handler |
| 2436 | 7692 | `cmd.exe` | 22:26:47Z | `"cmd" /Cpowershell ... -File script51.ps1` |
| 10200 | 2436 | `powershell.exe` | 22:26:47Z | **still live at 2026-12-07T04:24Z capture** |
| 9704 | 944 | `VSSVC.exe` | 20:25:03Z | exit 20:34:16Z — `ntdsutil` IFM snapshot (DF-46) |

- `svcscan`: `VSS` = demand-start/stopped; no attacker service; all service binaries under
  `%systemroot%`.
- `netscan`: **no rows** (header only) — limitation.
- `malfind`: RWX `VadS` regions in `MicrosoftDnsAg` (377, .NET JIT), `MsMpEng.exe` (11),
  `powershell.exe` (3), `RunCommandExte` (2) and 5 other system processes — no unknown implant image.

### fs01 (file server / hybrid-identity host) — structural plugins

Source: `supporting/win_fs01_windows_{pslist,pstree,cmdline,svcscan,malfind,netscan,info}.txt` (MF-22);
capture 2026-12-07T04:24:05Z, build 26100, 2 vCPU, 149 processes.

| PID | PPID | Process | Created (UTC) | Note |
|---|---|---|---|---|
| 6380 | 2508 | `winlogon.exe` | 2026-12-06T20:39:17Z | **RDP session 2** (source ws01 10.10.2.10, `adm.r.cruz`) |
| 5604 | 1368 | `rdpclip.exe` | 20:39:20Z | session-2 clipboard (TermService svchost 1368) |
| 8164 | 7464 | `explorer.exe` | 20:39:22Z | interactive desktop for session 2 |
| 6300 | 7428 | `ServerManager.exe` | 20:39:27Z | interactive admin tooling |
| 9508 | 6380 | `LogonUI.exe` | 20:49:40Z | session lock (matches RDP disconnect) |
| 9984 | 912 | `AADConnectProv` | **23:02:47Z** | Provisioning Agent re-spawn = playbook service restart (DF-53) |
| 3596 | 912 | `Microsoft.ECMA` | 18:09:14Z | baseline (`ECMA2Host.Service.exe`) |

- `svcscan`: 1,420 records; all service binaries under `%systemroot%`/signed paths — **no attacker
  service** (no `\Temp\`, `\Users\`, `artx`, `i267`).
- `netscan`: **no rows** (header only) — limitation.
- `malfind`: complete — **79 RWX `VadS` regions across 8 processes, all legitimate managed-service hosts**
  (`MsMpEng.exe` 11, `AADConnectProv` 3, `AzureADConnect` 2, `Microsoft.ECMA` 2, `WaAppAgent.exe` 3,
  `WindowsAzureGu` 2, `ServerManager` 3, `taskhostw.exe` 2). **No region begins with an `MZ`/`4d 5a`
  header** — i.e. **no injected PE** and no unknown process holding RWX private memory. Negative for
  malware injection (see `../quality_review.md`).
- No `RunCommandExtension`/`powershell` process resident at capture — the playbook (last status
  00:00:49Z) had ended before the 04:24Z acquisition.

## Windows processes (Volatility)

Windows `pslist/pstree/cmdline` inventories per host are attached as
`supporting/win_<host>_pslist.txt` etc. when produced (see `progress.md`). The ws01 inventory and the
attacker alert set are recorded in `findings.md` (MF-14); dc01 structural results in MF-21.

### Attacker-relevant Windows process expectations (from prior evidence)

The memory sweep for the Windows hosts targets, in priority order: LSASS access / dump utilities
(`comsvcs.dll`, `procdump`), the ADCS `Certify.exe`, the `mk.exe`/web-shell chain on web01, and
command/interpreter processes spawned by `Precision`/`MDE`-reported parents. Presence/absence is
recorded per host as plugins complete.
