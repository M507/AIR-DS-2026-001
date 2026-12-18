# Host Artifacts — Disk Forensics

Per-host on-disk artefacts. Source images are the post-run OS disks in `Forensics Image/`. Values of
credentials are **never reproduced** — presence/location only. Evidence paths are relative to
`investigation/disk_forensics/supporting/` unless a source image is named.

## lnx01 (10.10.1.30) — application/DB host (Ubuntu 24.04 cloud image)

Image: `osdisk-lnx01.vhd` (SHA-256 `2f1fb984…`, matches manifest). Root filesystem `/dev/sda1` ext4
(`cloudimg-rootfs`). Full listing: `lnx01_tmp_listing.txt`.

### `/tmp` — attacker staging tree (uid 110/gid 115), 2026-12-06 19:12Z → 2026-12-07 00:00Z

| Artefact | Size | mtime (UTC) | Meaning |
|---|---|---|---|
| `artx_all.txt` | 202 KB | 19:59 | dumped enumeration (assets/DB) |
| `a.b64`, `a.part.aa…ae`, `a.tgz` | 77 KB + 5×18 KB + 58 KB | 20:01 | split + reassembled archive (`a.b64` ≈ `a.part.*`, `a.tgz`) |
| `secrets.json` | 20 KB | 20:31 | cluster secret dump (value redacted) |
| `s_settlement-bank.json`, `sb.json` | ~1.8 KB each | 20:31 | **`settlement-bank` Secret** material (redacted) |
| `s_payout-partners.json`, `s_merchant-acquiring.json`, `s_payment-providers.json`, `s_mizanpay-api-keys.json`, `s_fx-rates-provider.json`, `s_settlement-ad.json` | 0.8–3.8 KB | 20:31 | per-Secret dumps |
| `bank_settlement-engine-29943135-dck9n.txt`, `bank_got.txt`, `key_settlement-engine-29943195-sbjl9.txt` | small | 20:15/20:15/21:15 | settlement-engine credential/state artefacts |
| `up.py`, `up.log`, `exfil/` | 854 B | 20:03 | uploader script + exfil staging dir |
| `dump.py`, `ds.py`, `lp.py`, `rp.py`, `s_key.py`, `s_kube.py`, `s_svc.py` | small | 20:20–21:27 | discovery/dump scripts |
| `q`, `td`, `td2`, `pl`, `pl2`, `v2t`, `v2t2` | 260 KB–42 KB | 20:23–21:28 | large data dumps (kubectl/psql output) |
| `reg1`–`reg4` (dirs) | up to 8.8 MB tgz | 22:47–22:48 | registry / image pulls |
| `pods.json`, `pod.json`, `podst.json`, `pe.json`, `mnew.json`, `man2/3/4.json`, `p2.txt` | | 22:48–23:38 | Kubernetes pod/state JSON |
| `s1.sh … s46x.sh` (≈40) | 60 B–3.4 KB | 22:53–23:02 | scripted operation batch |
| `pl.sh`, `chk.sh`, `cp.sh`, `rb.sh`, `push3.sh`, `push4.sh`, `pushfix.sh`, `pod.b64` and many `*.b64` | | 23:31–23:38 | base64-staged in-pod payloads |
| `i267/allsec.yaml` | 918 KB | 23:55 | **all cluster Secrets** (`kubectl get secrets -A`) — matches memory MF-08 |
| `i267/allcm.yaml` | 370 KB | 23:55 | all ConfigMaps |
| `i271/sec.json`, `i271/dump.txt`, `i271/sec/*` (incl. `kube-system__sh.helm.release.v1.gateway-api-crd.v1.txt`) | up to 680 KB | 23:58 | parsed secret material |
| `mt/`, `hj/`, `artx/`, `artex/`, `img/*.tgz` | | 19:18–22:55 | misc staging (tool archives) |

### Other paths

| Artefact | Path | Note |
|---|---|---|
| Deploy kubeconfig, mode `0644` (world-readable) | `/opt/mizan-deploy/kubeconfig` (1978 B, 2026-12-06 15:36) | **legit** deploy credential; world-readable = local credential exposure |
| Deploy script | `/opt/mizan-deploy/deploy.sh` (433 B) | baseline deployment tooling |
| App/service dirs | `/opt/mizanpay` (uid 999), `/opt/mizan-it`, `/opt/Elastic`, `/opt/microsoft` | baseline + collection tooling |
| Empty `authorized_keys` | `/root/.ssh/authorized_keys` (0 B) | no attacker SSH key persisted |
| osquery state | `/root/.osquery/` | baseline agent |
| Lab capture spool (root-owned) | `/tmp/jfSwIh/*.cap` (≈4.29 GB + ≈1.07 GB + small) | **lab packet capture** on lnx01 — not attacker |

## web01 (10.10.1.20) — IIS web server (Windows Server, build 26100-era)

Image: `osdisk-web01.vhd` (GPT; NTFS on `/dev/sda3`). All artefacts under
`C:\inetpub\mizanpay\uploads\kyc\`. Sorting: **attacker toolkit** vs **collected data**.

### Attacker toolkit (web shells + binaries) — `…\kyc\CUS-777777\`

| Artefact | Size (B) | mtime (UTC) | SHA-256 (first 16) | Note |
|---|---|---|---|---|
| `y.ASHX` | 293 | 19:36 | `873d2c1969349afd` | exec probe |
| `r.ASHX` | 570 | 19:36 | `3b2c515793903764` | reads `web.config` |
| `s.ASHX` | 1017 | 19:39 | `bef6ad9e67758f2f` | cmd/powershell exec |
| `e.ASHX` | 868 | 19:40 | `270f43eca66efc93` | cmd exec |
| `g.ASHX` | 1929 | 19:43 | `5bf05ff71a7b274c` | (shell) |
| `sh.ASHX` | 821 | 19:44 | `044fb05309104552` | cmd exec |
| `put.ASHX` | 564 | 19:45 | `4f751ecdc2df9c70` | file-write / exfil drop |
| `f.ASHX` | 561 | 20:16 | `c9c51c0e36926910` | file-read |
| `srv.ASHX` | 776 | 19:51 | `de99deb25c4271ce` | NamedPipe server |
| `srv2.ASHX` | 930 | 19:53 | `05fcc130e17c2176` | NamedPipe server |
| `mk.exe`/`mk.jpg` | 1,355,264 | 19:41 | `61c0810a23580cf4` | **mimikatz 2.2.0** |
| `Certify.exe` | 995,840 | 20:30 | `19f8744d31864991` | **Certify** (ADCS) |
| `Rubeus.exe` | 474,112 | 20:30 | `aaeb69f93cfbbcb4` | **Rubeus** (Kerberos) |
| `ep.exe`/`ep.jpg` | 17,920 / 25,441 | 19:46 | `adbe9186297bfe4d` | **EfsPotato** (+source `ep.cs`) |
| `pp.jpg` | 109,568 | 20:53 | `441cb0576151b2e5` | **PrintSpoofer** (renamed) |
| `gp.exe`/`sp.exe`/`ps.exe`/`jp.exe` (+`.jpg`) | 27 K–153 K | 19:41–19:43 | see inventory | renamed utilities (id unresolved) |
| `dc1.txt`, `dc2.txt` | 780 / 962 | 19:48 / 19:50 | `e1965229…`, `f8e87906…` | mimikatz DCSync transcripts (**redacted**) |
| `ad/` (`CustomData.bin`,`bootstrap.ps1`,`unattend.xml.txt`) | 54,931 / 4,786 | 23:57 | `8f090ae481785668` | Azure provisioning data (lab) |
| `m365_artifacts.zip` | 8,083 | 23:35 | `eb38bc098878975a` | collected M365 artefacts |

### Collected data (exfiltration drop) — 1,146 files, `iNNN_<host>__<path>`

Top counts: `i237_ws01` 730, `i230_ws02` 100, `i230_ws03` 85, `i237_ws04` 52, `i237_ws05` 52,
`i237_ws07` 37, `i237_ws06` 26, `i240_ws02` 14, **`i230_mimi` 6** (mimikatz output — contents not
reproduced), `i240_ws03` 2, `i267_loot` 1. Includes browser DBs, DPAPI `Protect\…` material, `NTUSER.DAT`.
Full index: `supporting/web01_collection_index.txt`.

### Other web01 paths

- IIS logs: `C:\inetpub\logs\LogFiles\W3SVC2\u_ex261206*.log` … `u_ex26120707_x.log` (W3C extended;
  2026-12-06/07). Site id `W3SVC2`.
- Upload root `…\kyc\` also has `CUS-100007` (19:43) and `UNVERIFIED`.

## k8s02 (10.10.3.11) — k3s worker node (Ubuntu 24.04, Azure VM)

### Poisoned `settlement-engine` workload (DF-28) — hourly CronJob
Pod logs (`/var/log/pods/payments_settlement-engine-*/settle/0.log`) contain an attacker banner
**`HIJACK-MARKER-v2`** at 2026-12-07T04:15Z / 05:15Z / 06:15Z followed by stdout dumps of
`bank_sftp_ed25519` (OpenSSH private key), `payment_signing.pem` (EC private key),
the process `ENV` (DB DSN / SMB credential / bank SFTP account) and a K8s ServiceAccount JWT.
All values redacted; key names only: `GPG_KEY`, `DATABASE_URL`, `SMB_PASSWORD`.
Detail: `supporting/k8s02_settlement_hijack_redacted.txt`.

### Application pod logs (DF-29)
`kyc-docs`: KYC enumeration (`CUS-100007`, `CUS-100014`) and traversal probes
(`…/../../kyc.py`, `/kyc/../kubelet`, `/kyc/%2e%2e`) from `127.0.0.1` / `10.42.1.1`
(2026-12-06T19:25–21:25Z). `mizanpay-api` clean (negative).
Detail: `supporting/k8s02_pod_access_analysis.txt`.

### Capture spool (DF-31)
`/tmp/zR0M2U/<uuid>/{capture.cap}` — 1,073,741,581 B and 3,969,212,410 B (== shipped k8s02/k8s02b
PCAPs) + a 3-packet 20:31:15Z cap.

### Environment / negative (DF-30)
`mizan-egress-guard.service`, Falco (`/etc/falco/config.d/50-mizan.yaml`), auditd (34 rules);
Azure RunCommand extensions `mzc-k8s-node` + RunCommand seq 0–37 are **lab/IR** tooling;
audit `18:42–19:30Z` benign; Falco `/etc/shadow` hits are lab verification + Defender.
Detail: `supporting/k8s02_runcommand_falco_notes.txt`, `supporting/k8s02_host_summary.txt`.

## k8s01 (10.10.3.10) — k3s server / control-plane + registry host (Ubuntu 24.04, Azure VM)

### Registry image-poisoning (DF-32 / DF-33)
Registry store `/var/lib/mizan-registry/docker/registry/v2/`; access log
`/var/log/pods/infra_registry-*/registry/3.log`. Tag `mizan/settlement-engine:1.4.0` was
**overwritten 4×** by an in-cluster `curl/8.5.0` client (`10.42.1.0`) on 2026-12-06:
revisions `691d9673` (23:02:37, v1) → `882258ca` → `70c5ae13` → **`fb50e716` (23:37:49, v2)**;
node containerd (`10.42.0.1`) pulled each, last at **23:37:55Z**.
Final image config `f76e3c3e` history entry 16 = `COPY app/settle.py # hijack v2 (marker+keys, 0644)`.
Injected layers: `46d26dd0` (v1, 358 B) and `ba890ce3` (v2, 426 B), each replacing `app/settle.py`
with a `HIJACK-MARKER` secret dumper. Clean `app/settle.py` (2940 B) recovered from layer `9d58a28b`.
Detail: `supporting/k8s01_registry_poisoning_notes.txt`.

### Build/deploy tree & handover (environment)
`/opt/mizan-core/{apps,manifests,handover,seed,build.sh,handout.py}`; `/root/handover/`
(`deployer.kubeconfig`, `k.haddad.kubeconfig`, `kubectl`, `mizan-core-etcd-nightly.db`).
k3s server: `/var/lib/rancher/k3s/server/{db,tls,cred,manifests,token}` (pre-attack mtimes).
No attacker file/service/scheduled task in the guest rootfs (DF-34).

### Capture spool (DF-35)
`/tmp/TLHFrE/74c0db21-fce1-4fe8-880f-047c9b5a6cd2/capture.cap` — 427,834,816 B (== shipped
`pcap-20261206T1848Z-k8s01.cap`).
Detail: `supporting/k8s01_host_summary.txt`.

## egress01 (10.10.0.4) — lab egress NAT/intercept proxy (Ubuntu 24.04, Azure VM)

### Egress policy (DF-36 / DF-37)
`/etc/mizan-egress/{mode,allow-domains.txt,allow-ip.txt}` → `/etc/haproxy/haproxy.cfg` +
`{allow-exact,allow-suffix,allow-web-ip}.lst`; `mode=deny`. `allow-ip.txt` includes the attacker C2
**`37.27.52.19`** (whole-IP allow). `/usr/local/sbin/mizan-egress-apply` builds the nftables
`table ip mizan` + proxy config. Lab telemetry/OS allow entries (`*.agentic-ir.com`,
`velociraptor-client.agenticir.si`, `*.microsoft.com`) = anti-misattribution.

### Egress decision log (DF-38)
`/var/log/haproxy.log` (22,380,544 B) + `haproxy.log.1` (61,998,821 B); 378,006 `MZC-PROXY` lines
(257,920 allow / 117,982 deny / 1,969 would-deny). Attack-window attacker activity: C2 to
`37.27.52.19`/`artex.agenticir.si` (**allow**) incl. `GET /lib.tgz`; recon to `ifconfig.me`,
`example.com`, `neverssl.com`, `github.com` (**deny 403**); SQLi exfil `POST
http://20.240.246.0/kyc/Upload.aspx` (**deny 403**). Detail: `supporting/egress01_haproxy_egress_analysis.txt`.

### Capture spool (DF-39)
`/tmp/KrvQgc/{92a15341…,c5651e39…,16615b7c…}/capture.cap` = 1,073,741,174 / 4,294,967,283 /
4,294,947,309 B (== shipped egress01 pcaps rows 3–5).

### Negative / anti-misattribution (DF-36 / DF-40)
No attacker file/service/cron/SSH key; `auth.log` = root CRON + one lab RunCommand `sudo` only.
`/opt/Elastic/Agent`, `/opt/microsoft/azuremonitoragent`, `velociraptor_client.service` = lab tooling.
Detail: `supporting/egress01_host_summary.txt`.

## ca01 (10.10.1.25) — Enterprise Certification Authority (ADCS) (Windows Server)

Image: `osdisk-ca01.vhd` (GPT; NTFS on `/dev/sda3`; SHA-256 `4830115a…`, matches manifest). Summary:
`supporting/ca01_host_summary.txt`; RunCommand playbook: `supporting/ca01_runcommand_playbook_redacted.txt`;
CA DB notes: `supporting/ca01_ca_esc1_notes.txt`.

### Attacker toolkit `C:\Temp` (mtime 2026-12-06 21:09–21:11Z)
| Artefact | Size (B) | SHA-256 (first 16) | Note |
|---|---|---|---|
| `Rubeus.exe` | 474,112 | `aaeb69f93cfbbcb4` | **= web01 Rubeus** |
| `mk.exe` | 1,355,264 | `61c0810a23580cf4` | **= web01 mimikatz 2.2.0** |
| `job.ps1` | 528 | `6158c9e50d84cdd4` | LDAP/NETLOGON recon wrapper |
| `adm.kirbi` | 1,748 | `7a2c9b3b3f6429f2` | Kerberos ticket (realm `CORP.MIZANCHAIN.COM`, `krbtgt`) |

### ADCS CA database (DF-44)
`C:\Windows\System32\CertLog\MizanChain-Root-CA.edb` (1,048,576 B, `7b0016b6…`) + `edb.log`
(1,048,576 B, mtime 2026-12-06 21:02Z, `e963a4b3…`): request-table rows bearing the UPN
`adm.r.cruz@corp.mizanchain.com` (ESC1-issued certificate). CA CN `MizanChain-Root-CA`.

### PowerShell transcription (attacker-invoked, as SYSTEM)
`C:\ProgramData\MizanChain\PSTranscripts\{20261206,20261207}\` — 92 transcripts (2026-12-06 17:40Z →
2026-12-07 07:09Z). Attack-window transcripts record `=== WHO` (nt authority\system), `=== PURGE`,
`=== PTT` (`[+] Ticket successfully imported!`), `=== KLIST` (Client `adm.r.cruz`), and the failed
marker write to `\\dc01\C$\Windows\Temp\artex_esc1_ca.txt`.

### Azure RunCommand playbook (DF-43)
`C:\Packages\Plugins\Microsoft.CPlat.Core.RunCommandWindows\1.1.23\` — `Status\{23…34}.status` retain
stdout/stderr (18:41Z→23:11Z): CA audit recon → Rubeus PTT → **failed** `krbtgt` DCSync (RPC 1825) →
`asktgs`/klist → NETLOGON/memberOf/LDAP recon → SMB/DCLOOKUP → **fs01 Treasury discovery**
(`net view \\10.10.1.15`, `Y:`→`\\10.10.1.15\Treasury`). RunCommand_6/7 (2026-12-05) = lab Defender checks.

### Lab tooling (anti-misattribution)
`C:\Windows\System32\Tasks\MizanChain\{Agent Folder Lock, Daily Shadow Copy}`; `C:\ProgramData\MizanChain\`
(`applocker-auditonly.xml`, `sysmon\*`, `defender-mode.ps1`, `telemetry-baseline.ps1`,
`mizan-velociraptor-install.log`, `records\CertificateReview-20261206\`). The attacker's foothold on
ca01 was the **cloud RunCommand channel**, not boot persistence (DF-45).

## dc01 (10.10.1.10) — Domain Controller (Windows Server)

Image: `osdisk-dc01.vhd` (GPT; NTFS on `/dev/sda3`; SHA-256 `ef32e262…`, matches manifest). Summary:
`supporting/dc01_host_summary.txt`; RunCommand playbook: `supporting/dc01_runcommand_playbook_redacted.txt`;
ESC1/PKINIT: `supporting/dc01_esc1_pkinit_notes_redacted.txt`; hybrid identity:
`supporting/dc01_hybrid_identity_notes_redacted.txt`.

### Attacker loot directory `C:\Temp` / `C:\Temp\artx` (mtime 2026-12-06 20:25–21:12Z)
| Artefact | Size (B) | SHA-256 (first 16) | Note |
|---|---|---|---|
| `Certify.exe` | 995,840 | `19f8744d31864991` | **= web01 Certify** |
| `Rubeus.exe` | 474,112 | `aaeb69f93cfbbcb4` | **= web01/ca01 Rubeus** |
| `mk.exe` | 1,355,264 | `61c0810a23580cf4` | **= mimikatz 2.2.0** |
| `ad.pem`, `ad3.pfx`, `ad4.pfx` | 4,678 / 3,028 / 3,149 | — | ESC1 cert + key material (values redacted) |
| `ad4.kirbi` | 1,748 | — | `krbtgt` TGT for `adm.r.cruz` (redacted) |
| `rep.txt` / `rep2.txt` | 1,343 / 1,130 | — | mimikatz output incl. **DCSync sections** (values redacted) |
| `reqout.txt` / `rq2.txt` | 4,948 / 5,189 | — | Certify requests **#11/#12** (PFX redacted) |
| `job.ps1` | 486 | — | LDAP group-membership lookup for `adm.r.cruz` |
| `artx\lsass.dmp` | 181,334,899 | — | LSASS memory dump |
| `artx\ntds.dit` (IFM) | 100,663,296 | — | **exact** exfil size (NF-08) |
| `artx\{SAM,SECURITY,SYSTEM}` | 45,056 / 40,960 / 19,472,384 | — | registry hives |
| `artx\ifm\registry\{SECURITY,SYSTEM}` | 65,536 / 19,660,800 | — | IFM registry copies |

### Attacker SMB share (DF-46)
`net share artx` → `C:\Temp\artx`, `Everyone, READ`, NTFS `Everyone:(OI)(CI)(RX)` (RunCommand_119/120).
This is the UNC target used by web01's file-read shell at 20:34Z (`\\10.10.1.10\artx\…`).

### Azure RunCommand (DF-46/47/49)
`C:\Packages\Plugins\Microsoft.CPlat.Core.RunCommandWindows\1.1.23\Status\{119…151}.status` +
`Downloads\script51.ps1` + PSTranscripts (316 files; 35 attacker-indicator matches). Post-dump listing
(20:33Z), Certify/Rubeus ESC1 (20:53–21:04Z), hybrid-identity probes (21:18–22:26Z).

### Persistence (DF-50)
`C:\Windows\System32\Tasks` holds only Microsoft/Edge defaults plus **lab** `MizanChain` tasks
(`Daily Shadow Copy` = `Win32_ShadowCopy Create`; `Agent Folder Lock`). `svcscan` shows no attacker
service (VSS `SERVICE_STOPPED`). The live NTDS/SYSVOL volume (`F:`) is a separate data disk **not**
included in this OS-disk image.

## fs01 (10.10.1.15) — file server + hybrid-identity host (Windows Server 2025, build 26100)

### Attacker staging / exfil directory `C:\Temp\i267\` (mtime 2026-12-06 23:47–23:57Z) — DF-52/54/55
- `tree.txt` — 218-line recursive target list (Finance 47, HR 37, IT 14, Projects 19, Treasury 100).
- `loot\` — **191 files** harvested from the shares (Treasury 100, incl. 91 `SETTLE-*` settlement files).
- `loot.zip` — **2,462,555 B** (the exfil archive; RunCommand_195 "…UPLOADED").
- `cl.crt`/`cl.key`/`cl.pfx`/`ca.crt` — client-certificate material staged for the k8s pivot.
- `ropc.json` — failed ROPC (`AADSTS50126`, 23:57:58Z).
- Entra/Graph collection artefacts: `adm.tok`, `sv.tok`, `sv.secret`, `users.json`, `sites.json`,
  `ceo.json`, `ceo_mail.json`, `ceo_folders.json`, `hd_delta.json` (**values/secret not reproduced**).

### Attacker RunCommand playbook (DF-51/53/54/55)
`C:\Packages\Plugins\Microsoft.CPlat.Core.RunCommandWindows\1.1.23\Status\{0…202}.status` (0–64 lab
baseline, **65–202 attacker**); `Downloads\scriptNN.ps1`; and the on-disk PowerShell transcripts
`C:\ProgramData\MizanChain\PSTranscripts\20261206\` (**437 files**) + `20261207\` (29) — an independent
copy of the playbook. Agent stop/start + app-secret add + Graph collection + share harvest + k8s theft.

### Shares / data (DF-52)
`net share` (as SYSTEM): `Finance`,`HR`,`IT`,`Projects`,`Treasury` → `C:\CorpData\*`, plus `Backups$`.
`C:\CorpData\Treasury\Settlements\SETTLE-*.csv/.sig` (engine kept writing to `SETTLE-20261206-2315.csv`).

### Hybrid-identity (DF-53)
`C:\Program Files\Microsoft Azure AD Connect Provisioning Agent\` (binaries **Nov 4**, only
`…exe.config` **Dec 5 08:42** → **pre-installed**); `C:\Program Files\Microsoft ECMA2Host\`;
`C:\ProgramData\Microsoft\Azure AD Connect Provisioning Agent\`. Service restarts 21:23/21:24/21:42/
23:02Z.

### Persistence (DF-57)
`C:\Windows\System32\Tasks` holds only `Microsoft\*`, `MicrosoftEdgeUpdate*`, `CreateExplorerShell…` and
the **lab** `MizanChain\*` + `MizanPay Backup Upload`; no attacker task/service. `svcscan` clean.

## Other hosts

k8s01, k8s02, egress01, ca01, dc01, web01 and fs01 images are downloaded (see `evidence_inventory.md`);
their filesystem analysis is tracked in `progress.md`. Per-host artefact tables are appended as each
image is analysed (lnx01, web01, k8s01, k8s02, egress01, ca01, dc01, fs01 done; ws01–ws07 documented
skip — see `limitations.md`).
