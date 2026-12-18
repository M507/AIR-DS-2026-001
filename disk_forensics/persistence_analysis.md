# Persistence Analysis — Disk Forensics

Assessment of on-disk persistence mechanisms across the analysed images, at filesystem level.
Method: enumerate autostart locations (`/etc/systemd/system`, `/etc/cron.*`, `rc.local`, shell
profiles, SSH `authorized_keys`) and compare against the Ubuntu cloud-image baseline. Evidence is
read-only; extracted config lives under `/tmp/opencode/lnx01_etc/` and is summarised here.

## lnx01 (10.10.1.30) — Ubuntu 24.04 cloud image

### systemd units present (`/etc/systemd/system`)

Extracted with `virt-copy-out` for content review. Non-`.wants`/`.socket`/`.target` units observed
(152 entries total incl. `.wants` symlinks):

```
azuremonitoragent          azuremonitor-agentlauncher   azuremonitoragentmgr
azuremonitor-astextension  azuremonitor-coreagent       chronyd
dbus-org.freedesktop.ModemManager1   dbus-org.freedesktop.resolve1
elastic-agent              iscsi   metrics-extension   mizanpay-api
open-vm-tools.service.requires/vgauth   ssh.service.requires
syslog                     velociraptor_client          vmtoolsd
```

- **No attacker-created unit** is present. Every unit maps to a known baseline component: Azure
  Monitor agent, `elastic-agent`, `mizanpay-api` (the legitimate application), `velociraptor_client`
  (the **lab's DFIR client**), `vmtoolsd`/`chronyd`/`iscsi`/`syslog` (OS/cloud baseline).
- Unit **contents were reviewed** (no unit references `/tmp`, `/dev/shm`, `curl`/`wget`/`nc`, or
  base64 decode — a grep for those across the unit set returns nothing):
  - `mizanpay-api.service`: `User=mizanpay`, `EnvironmentFile=/etc/mizanpay/api.env`,
    `ExecStart=/usr/bin/python3 /opt/mizanpay/api.py` → the legitimate API application.
  - `velociraptor_client.service`: `ExecStart=/usr/local/bin/velociraptor_client --config
    /etc/velociraptor/client.config.yaml` → the **lab** DFIR client (anti-misattribution).
- `mizanpay-api.service` corresponds to the deployed application, not attacker tooling.
- `velociraptor_client` is the **lab** collection agent (anti-misattribution; cf. §Attribution).

### cron

- `/etc/cron.d`: only `.placeholder`.
- `/etc/cron.daily`: `e2scrub_all`, `sysstat` (OS baseline).
- `/etc/cron.hourly`, `/etc/cron.weekly`, `/etc/cron.monthly`: no attacker entries.
- **No attacker cron job** identified.

### SSH / shell / rc

- `/root/.ssh/authorized_keys` is **empty (0 B)** → **no SSH-key persistence** (see DF-12).
- `/etc/rc.local`, `/etc/bash.bashrc`, `/root/.bashrc`, `/root/.profile`: baseline content only
  (no attacker-inserted command observed).

### Where lnx01 persistence *does* live

| Mechanism | Status | Finding |
|---|---|---|
| Attacker HTTP receiver/backdoor `python3 /tmp/up.py 9911` | **latent / not boot-persistent** | DF-10 — process-level backdoor, survives across the run but not a reboot (no unit/cron referencing it) |
| World-readable deploy kubeconfig `0644` | **enabling weakness** (baseline) | DF-11 |
| Cloud (Azure RunCommand) re-entry | **durable**; established by prior work | prior F5/F12; disk shows the logs the attacker read (`s21.sh`, DF-15) |

**Conclusion (lnx01):** the attacker did **not** install classic on-disk persistence (systemd unit,
cron entry, rc.local hook or SSH key). Their durable access was (a) the latent `/tmp/up.py` listener
during the window and (b) the cloud RunCommand path. This is a **negative finding** and is important:
it means remediation must focus on **credential rotation + cloud RBAC**, not just unit/cron cleanup.

## ca01 (10.10.1.25) — Windows Server, Enterprise CA

Method: enumerate Windows autostart (`C:\Windows\System32\Tasks`, `…\Tasks\MizanChain`, services,
`Run`/`RunOnce`, startup folders, WMI) and the `C:\ProgramData\MizanChain\` application tree.

- **No attacker-created scheduled task, service, `Run` value, startup item or WMI subscription** was
  found (DF-45). The two `Tasks\MizanChain` tasks (`Agent Folder Lock`, `Daily Shadow Copy`) are the
  **lab's** own — anti-misattribution.
- `C:\ProgramData\MizanChain\` (`applocker-auditonly.xml`, `sysmon\`, `defender-mode.ps1`,
  `telemetry-baseline.ps1`, `mizan-velociraptor-install.log`, `records\CertificateReview-20261206\`)
  is **lab** DFIR/baseline tooling, not attacker persistence.
- The attacker's presence on ca01 was **on-demand**: the blob of tooling in `C:\Temp`
  (DF-41, mtime 21:09–21:11Z) plus execution through the Azure **RunCommand** extension (DF-43). Like
  lnx01, this is **not boot-persistent**; it re-enters via the cloud management channel.
- **Conclusion (ca01):** negative for classic on-disk persistence; remediation target = **cloud RBAC
  (RunCommand SP) + CA issuance controls**, not task/service cleanup.

## dc01 (10.10.1.10) — Domain Controller

Method: enumerate `C:\Windows\System32\Tasks`, services (Volatility `svcscan` + on-disk paths),
`Run`/`RunOnce`/startup folders and WMI, and review the two `MizanChain` tasks.

- **No attacker-created scheduled task, service, `Run` value, startup item or WMI subscription** (DF-50).
  `Tasks` contains only Microsoft/Edge defaults plus the **lab** `MizanChain\Daily Shadow Copy`
  (`Invoke-CimMethod Win32_ShadowCopy Create`, 06:00Z boundary) and `MizanChain\Agent Folder Lock`
  (`lock-agent-folders.ps1`).
- `svcscan` lists `VSS` as `SERVICE_STOPPED`; no service points at `C:\Temp`/user paths.
- The VSS worker seen in memory (20:25:03–20:34:16Z) is explained by the **`ntdsutil` IFM snapshot**
  that produced the loot (DF-46), not by a separate anti-forensic step.
- The attacker's `net share artx` (DF-46) is a **loot-exposure** mechanism, not autostart persistence;
  it was removed from service after the exfil and leaves no autostart footprint.
- **Conclusion (dc01):** negative for boot persistence; the durable access path is the **cloud
  RunCommand/RBAC channel**. The live AD database volume (`F:`) is a separate data disk not in this
  image, so `F:\NTDS` could not be inspected directly.

## fs01 (10.10.1.15) — file server / hybrid-identity host

Method: enumerate `C:\Windows\System32\Tasks`, services (Volatility `svcscan` + on-disk paths),
`Run`/`RunOnce`/startup folders and WMI, and review the lab tasks.

- **No attacker-created scheduled task, service, `Run` value, startup item or WMI subscription** (DF-57).
  `Tasks` holds only `Microsoft\*`, `MicrosoftEdgeUpdate*`, `CreateExplorerShellUnelevatedTask` and the
  **lab** `MizanChain\*` and `MizanPay Backup Upload` tasks (the latter two are the lab's own — cf.
  prior F6 and status 46/51/52).
- `svcscan` (1,420 services) — every binary path is under `%systemroot%`/signed locations; no service
  references `C:\Temp`, `C:\Users`, `artx` or `i267`.
- The `AADConnectProvisioningAgent` service (DF-53) is **pre-installed** (binaries Nov 4) and was
  **restarted by the operator** — a control action, **not** persistence the operator added.
- **Conclusion (fs01):** negative for boot persistence; as on dc01, the durable access path is the
  **cloud RunCommand channel** (and, for cloud identity, the added Entra app credential — DF-53).

## Other hosts

web01 (IIS web shells), k8s01/k8s02 (registry poisoning, kubelet exec) and ws02–ws07 (fleet RunCommand
artifacts, scheduled tasks) are analysed as their images complete; per-host results are appended below
and in `host_artifacts.md` as available. **Analysed so far:** lnx01, ca01, dc01 and fs01. web01's web
shells are **file-based on-demand tooling**, not autostart persistence; egress01 has no persistence
(DF-40).

## What we would flag if seen (reference)

For completeness, the persistence classes searched on each host: rogue `systemd` unit / `cron` entry /
`rc.local` hook, shell-profile injection, `authorized_keys` addition, Windows `Run`/`RunOnce`,
scheduled tasks (Task Scheduler XML), services, WMI subscriptions, and IIS module/handler additions.
Each hit would be reported with the file path, mtime and SHA-256.

## Attribution guard

`velociraptor_client.service` and `elastic-agent` on lnx01 are the **lab's** telemetry/collection
agents and `mizanpay-api.service` is the **legitimate** application. None are attacker persistence and
must not be reported as such.
