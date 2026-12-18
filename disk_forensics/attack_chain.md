# Attack Chain — Disk Forensics

How the on-disk evidence contributes to the reconstructed ARTEX/Mizan intrusion. Steps the **disk**
independently proves are marked **[disk]**; steps carried over from wire/log/memory evidence are
marked **[corroborated]**. Finding IDs refer to `findings.md` (DF-nn); timeline IDs to `timeline.md` (DT-nn).

```
[1] Initial access — internet-facing web portal
     attacker 37.27.52.19 (artex.agenticir.si) → App Gateway 10.10.4.4 → web01 (IIS)
     [corroborated: prior F1 / NF-01]
        └─ ASP.NET web shells dropped in the upload dir  C:\inetpub\mizanpay\uploads\kyc\CUS-777777\
           y/r/s/sh/e/f/put/srv/srv2.ASHX  (exec / file-read / file-write / NamedPipe)  [disk: DF-20]
        └─ post-exploitation toolkit staged alongside:
           mk.exe (mimikatz 2.2.0), Certify.exe, Rubeus.exe, EfsPotato (ep), PrintSpoofer (pp)
           [disk: DF-21]   (hashes are the primary detection artefacts)
        └─ Azure customData / unattend harvested into ad/  [disk: DF-24]

[2] SQL injection → OS command execution on lnx01 (PostgreSQL)
     COPY <tbl> FROM PROGRAM 'sh -c "sh /tmp/pl.sh …"'
     [corroborated: prior F1 / NF-03]
        └─ attacker working directory materialises as /tmp, uid 110/gid 115  [disk: DF-01]
        └─ /tmp/pl.sh, p.sh, i.sh, dump.py, ds.py … real bodies recovered   [disk: DF-02, DF-09]

[3] Database / asset enumeration and exfiltration
     p.sh: select * from every table like 'artx%' → tar+base64 → split 18 KB parts
       → a.tgz / a.b64 / a.part.aa…ae ; artx_all.txt (202 KB)                [disk: DF-02, DT-12/13]

[4] Credential & cluster discovery from lnx01
     - /opt/mizan-deploy/kubeconfig (mode 0644, world-readable) read for its token  [disk: DF-11]
       → s_kube.py / s_key.py / s_svc.py query the API :6443                    [disk: DF-04]
       → secrets.json, s_settlement-bank.json, s_settlement-ad.json, s_mizanpay-api-keys.json …
         [disk: DF-05]  (values redacted; key names recorded)
     - LDAP/AD clients ld.py / l2.py enumerate AD from lnx01                     [disk: DF-08]

[5] Kubernetes node/pod execution (unauthenticated kubelet :10250)
     w.sh polls https://10.10.3.11:10250/pods → POST /run/payments/<settlement-engine>/settle?cmd=…
       payload dump.py reads /keys/* inside the pod                              [disk: DF-03]
     kx.sh / pc.sh / ic.sh / c1.sh: generic kubelet-exec toolkit                [disk: DF-09]
     cp.sh / e.sh / d.sh / pl.sh: create/delete rogue pod 'pentest-hijack-check' [disk: DF-06]

[6] Cluster-wide secret theft (scale-up phase)
     kubectl --kubeconfig … get secrets -A → i267/allsec.yaml (918 KB)          [disk: DF-05, DT-24]
     get cm -A → i267/allcm.yaml (370 KB); parsed i271/sec.json + i271/sec/*    [disk: DF-05, DT-25]

[7] Supply-chain / registry poisoning (poison + deliver)
     chk.sh / f.sh pull the registry manifest for settlement-engine:1.4.0 on
       http://10.10.3.11:30500/v2/mizan/… , record Docker-Content-Digest, list layers/tags/_catalog
       (recon 19:16–19:25Z)                                                        [disk: DF-07]
     then PUSH poisoned tag 1.4.0 (attacker curl 10.42.1.0, 23:02→23:37Z; tag re-pointed 4×,
       final rev fb50e716; node containerd re-pulled at 23:37:55Z)                 [disk: DF-32]
       └─ injected layer replaces app/settle.py: clean 2940 B → HIJACK-MARKER-v1 (358 B)
          → HIJACK-MARKER-v2 (426 B); config history "# hijack v2 (marker+keys, 0644)"
          [disk: DF-33]   [corroborated: prior F22]
     the poisoned image *runs* on k8s02 → pod stdout emits HIJACK-MARKER-v2 +
       stolen bank keys / env / K8s SA token, hourly (04:15/05:15/06:15Z)          [disk: DF-28]
       └─ kubelet/pod-layer discovery: kyc-docs pod logs show KYC enumeration and
          ../kyc.py & /kyc/../kubelet traversal probes (21:24–21:25Z)               [disk: DF-29]

[8] Business-objective access (settlement / bank)
     settlement-bank Secret keys (bank SFTP keypair, payment-signing key), settlement-ad
       SMB creds, api keys — dumped to /tmp (values redacted)                    [disk: DF-05]
       [corroborated: memory MF-06/MF-07]

[9] Persistence / latent access on lnx01
     /tmp/up.py — attacker HTTP receiver/backdoor on :9911 (latent)              [disk: DF-10]
     /root/.ssh/authorized_keys empty → no SSH persistence                       [disk: DF-12]
     (cloud re-entry via Azure RunCommand is the durable path — prior F5/F12)
```

### Additional disk-forensic branches

```
[A] Domain credential extraction (dual path)                                     [disk: DF-23]
     - mimikatz lsadump::dcsync /user:krbtgt on dc01  → FAILED (0x20f7 / 8439), anon + as svc_settle
     - ntdsutil IFM (ntds.dit) copy from dc01          → SUCCEEDED   [corroborated: prior F6/NF-08]

[B] Fleet collection → web01 drop (exfiltration)                                  [disk: DF-22]
     workstation collector (names iNNN_<host>__<path>) → put.ASHX on web01
     → C:\inetpub\mizanpay\uploads\kyc\CUS-777777\  (1,146 files: ws01–ws07 profiles, DPAPI, mimi)

[C] Egress enforcement evidence (egress01 proxy)                                 [disk: DF-36..38]
     C2 to 37.27.52.19 / artex.agenticir.si  → verdict=ALLOW (IP allow-listed)   [disk: DF-37]
       incl. lnx01 `GET /lib.tgz` (payload fetch), web01/k8s02 `sni=artex.agenticir.si`
     outbound exfil/recon → verdict=DENY 403:
       20.240.246.0 `POST /kyc/Upload.aspx` (App-GW exfil), ifconfig.me, example.com/neverssl, github
```

### Additional disk-forensic branches

```
[D] CA-host takeover via Azure RunCommand → ESC1 weaponisation                     [disk: DF-41..44]
     ca01 (CA host) reached as NT AUTHORITY\SYSTEM through the RunCommand extension
       (Microsoft.CPlat.Core.RunCommandWindows 1.1.23; Status\{23..34}.status)  [disk: DF-43]
     toolkit staged C:\Temp: Rubeus.exe + mk.exe (byte-identical to web01) + adm.kirbi
       [disk: DF-41]
     ADCS ESC1 cert issued for UPN adm.r.cruz@corp.mizanchain.com
       (CA request table MizanChain-Root-CA.edb + edb.log 21:02Z)               [disk: DF-44]
     Rubeus PTT on ca01 → adm.r.cruz TGT imported (as SYSTEM)                    [disk: DF-42]
     DCSync(krbtgt) attempted from ca01 → FAILED (RPC 1825)                      [disk: DF-43]
     then net use / net view \\10.10.1.15 → fs01 Treasury share discovery        [disk: DF-43]
     no attacker persistence on ca01 (lab tasks only)                            [disk: DF-45]

[D] Domain-controller credential theft + ESC1-to-TGT + local DCSync             [disk: DF-46..49]
     dc01 reached as NT AUTHORITY\SYSTEM via RunCommand (Status 119..151)              [disk: DF-46]
       C:\Temp\artx: SAM/SECURITY/SYSTEM hives + lsass.dmp (181,334,899 B) +
       ntdsutil IFM ntds.dit (100,663,296 B)                                             [disk: DF-46]
       net share artx = C:\Temp\artx  (Everyone,READ)  ->  web01 f.ASHX pulls it 20:34Z [disk: DF-46 / NF-08]
     ESC1 certs #11/#12 for adm.r.cruz; PKINIT errors 66/14 then TGT ad4.kirbi;
       PURGE + PTT  [disk: DF-47]  (byte-identical Certify/Rubeus from web01/ca01)
     DCSync executed as SYSTEM on dc01: krbtgt + adm.r.cruz secrets obtained
       (remote DCSync from web01/ca01 still failed RPC 1825)                            [disk: DF-48]
     hybrid-identity pivot attempt: ADSync absent, AZUREADSSOACC + AADInternals
       probe/install; AD module SSPI failure -> outcome unconfirmed                     [disk: DF-49]
     no boot persistence (lab tasks only, VSS activity = IFM snapshot)                  [disk: DF-50]
```

### fs01 — second cloud-control pivot: financial-data theft + hybrid-identity abuse

```
[E] File-server takeover via Azure RunCommand (as SYSTEM, Status 65..202, 21:20Z–00:00Z)  [disk: DF-51]
     └─ interactive RDP side-session: ws01 (10.10.2.10) -> fs01 as MIZAN\adm.r.cruz, 20:39:17Z [disk: DF-56]
     └─ shares enumerated (Finance/HR/IT/Projects/Treasury + Backups$); Treasury ACL has svc_settle;
        settlement engine keeps writing (SETTLE-20261206-2315.csv)                          [disk: DF-52]
     └─ C:\Temp\i267: tree.txt (218 targets) + loot\ (191 files) + loot.zip (2,462,555 B)
        -> uploaded ("copied 191 zip: 2462555 UPLOADED", 23:55:46Z)                          [disk: DF-52]
     └─ hybrid identity: AADConnectProvisioningAgent (gMSA pGMSA_59e1fd0b$) restarted 21:23/21:24/
        21:42/23:02Z; a NEW Entra app credential created (23:24:43Z, lifetime to 2028)        [disk: DF-53]
     └─ Graph collection: 21 users, groups, sites/drives, CEO mail/OneDrive; app creds listed
        (artefacts written to C:\Temp\i267\{users,sites,ceo*,sv.*})                            [disk: DF-54]
     └─ k8s pivot attempt: C:\CorpData\IT\Runbooks\k8s\admin.kubeconfig read (user k.haddad);
        API 10.10.3.10:6443 -> code=000 (FAILED at the wire)                                  [disk: DF-55]
     └─ ropc.json: cloudadmin ROPC FAIL AADSTS50126 (23:57:58Z)                               [disk: DF-54]
     └─ no boot persistence (lab tasks only; runbook/kubeconfig are lab-provided content)     [disk: DF-57]
```

## What the disk adds over the wire/log/memory record

1. **The attacker's literal toolkit on disk.** For the first time the **bodies** of the scripts are
   recovered (not just their execution): `up.py`, `p.sh`, `i.sh`, `dump.py`, `ds.py`, `w.sh`, `cp.sh`,
   `e.sh`, `chk.sh`, `ld.py`, `l2.py`, `kx.sh`, `pc.sh`, `ic.sh`, `c1.sh`, `hs.sh`, plus ~40
   `s*.sh` batch scripts. Full SHA-256 inventory: `supporting/lnx01_tmp_file_inventory.txt`.
2. **Precise occurrence times.** File mtimes give a tight, attacker-attributable timeline
   (19:12Z→00:00Z on 2026-12-06/07) that brackets two phases — staging/enumeration then
   Kubernetes/registry (DT-11…DT-26).
3. **The enabling misconfiguration, visible at rest.** `/opt/mizan-deploy/kubeconfig` is `0644`
   (world-readable) on an internet-reachable host — the concrete design weakness behind the
   cluster compromise (DF-11).
4. **Negative evidence.** Empty `authorized_keys` (DF-12) and the absence of attacker-created systemd
   units/sudoers (see `persistence_analysis.md`) narrow the persistence hypothesis to the latent HTTP
   backdoor + cloud RunCommand.
5. **Anti-misattribution.** The root-owned `jfSwIh` capture spool (DF-13) is separated from attacker
   data, preventing a ~5.4 GB false-positive "exfil archive".
6. **Egress enforcement outcome (egress01).** The lab proxy log (DF-38) records the **verdict** for every
   attacker outbound attempt: C2 to `37.27.52.19` was **allowed** (IP allow-listed, DF-37) while the
   App-Gateway exfil POST and external IP/recon checks were **denied (403)** — resolving what the raw
   flows alone could not.
7. **DC-side collection + local DCSync (dc01).** `C:\Temp\artx` held the registry hives, LSASS dump
   and an IFM `ntds.dit`, published through a `net share artx` (Everyone, READ) — the exact UNC path
   web01's `f.ASHX` read at 20:34Z (DF-46). The same host shows successful **local DCSync of `krbtgt`**
   (DF-48), which is materially different from the failed *remote* DCSync attempts (DF-23/DF-43), plus
   a post-takeover **hybrid-identity probe** (AZUREADSSOACC/AADInternals, DF-49).
8. **CA-side proof of the ESC1 escalation (ca01).** The certification authority's own request database
   (DF-44) plus the on-host Rubeus pass-the-ticket transcripts (DF-42) show the ESC1 certificate was
   **issued and then weaponised on the CA host itself**, executed as SYSTEM through the Azure RunCommand
   channel (DF-43) — the first host-side record of the cert-to-TGT step, and a second independently
   **failed** `krbtgt` DCSync (consistent with the failed DCSync on web01, DF-23).
9. **Second cloud pivot + the financial objective (fs01).** fs01 disk shows a **separate** RunCommand
   playbook (Status 65–202) that turned the **file server** into the data-theft host: the
   Treasury/Finance/HR/IT/Projects shares were harvested into `C:\Temp\i267` and **`loot.zip`
   (2,462,555 B) was uploaded** (DF-52) — the on-disk proof of the business objective. The same host
   shows the **hybrid-identity pivot actually exercised**: the AAD Connect Provisioning Agent (gMSA) was
   restarted and a **new Entra app credential was created** (DF-53), plus tenant-wide **Graph
   collection** (DF-54) and **kubeconfig theft** with a *failed* k8s connect (DF-55). This complements —
   and partly supersedes — the *probe-only* hybrid picture on dc01 (DF-49).

## Attribution guard

The external attacker host of record remains **`37.27.52.19` (= `artex.agenticir.si`)**.
`/tmp/jfSwIh/*.cap` is the **lab's own** packet-capture spool (DF-13) and the `agenticir.si`
telemetry/`velociraptor-client` strings seen elsewhere are **lab DFIR tooling** — none of these are
ARTEX activity. `57.150.59.97` is the lab's Azure Blob target, **not** exfiltration (NF-14).
On **k8s02** the Azure RunCommand scripts (`mzc-k8s-node`, `MZC-K8S-VERIFY-*`, Velociraptor
install) and the Falco `/etc/shadow` hits are likewise **lab** activity, not attacker (DF-30).
`HIJACK-MARKER-v2` (DF-28) **is** attacker-planted (matches prior F22 registry poisoning).
