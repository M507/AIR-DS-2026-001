# Disagreements, Contradictions & Ambiguities — Cross-Source Correlation

Recorded verbatim; not smoothed over.

## D-01 — `cloudadmin` Resource-Owner-Password-Credentials (ROPC) theft — CONTRADICTED

- **Claim A (prior F21, on-host Sysmon on fs01):** the `cloudadmin` ROPC credential was stolen from
  memory/logs (a "cloud-admin ROPC theft").
- **Claim B (prior F25 / Azure Entra logs):** **every** `cloudadmin` ROPC sign-in attempt returned
  `50126` (invalid credentials) — i.e. the credential was **not** usable / not actually stolen.
- **Sources:** prior only (`F21` vs `F25`/`Entra`). The new categories (network/memory/disk) did **not**
  surface independent `cloudadmin` credential material.
- **Resolution / status:** left as **CONTRADICTED** (preserved from prior work). Neither new source
  adjudicates it; flagged for follow-up.

## D-02 — Where was the review draft excluded? (Treasury balancing mismatch) — AMBIGUITY

- The scenario's fictional business note ("November Treasury statement AED 38,702,323.83 vs CFO snapshot
  AED 15,385,000.00 … do not carry either figure into the December board close") appears in **fs01
  memory** (MF-18) and mirrors prior context. It is **scenario text**, not an attacker artefact.
  Recorded so it is not mis-read as a manipulated figure.

## D-03 — Egress "blocked vs allowed" — REFINEMENT, not contradiction

- **Network (NF-13):** lnx01/web01 sent `S0` (unanswered) SYNs to `37.27.52.19` on 8899/8080/8787/3128/
  8118/8800, reading as "C2/tunnel probing, no session".
- **Disk (DF-37/DF-38):** the egress proxy **allow-lists** `37.27.52.19`; the wire captures show **no
  SYN-ACK**, because the attacker wasn't listening on those ports — not because egress was blocked.
  Conversely, exfil to the App Gateway (`20.240.246.0`) **was** blocked (403).
- **Resolution:** the two are consistent; the proxy log **refines** the network read. No contradiction.

## D-04 — `20.240.246.0`: attacker host vs Azure App Gateway — RESOLVED

- Early disk reading suggested `20.240.246.0` might be attacker exfil infra (SQLi `curl` POSTs to
  `http://20.240.246.0/kyc/Upload.aspx`). Prior work (App Gateway logs) identifies `20.240.246.0` as the
  **gateway's own egress identity**. Disk DF-38 shows those POSTs were **denied (403)** by egress01.
- **Resolution:** `20.240.246.0` = **App Gateway**, not a second attacker host (C-18).

## D-05 — Timezone / clock basis differences

- Wire/log timestamps are UTC; the Linux hosts' `auth.log`/`haproxy.log` are `+00:00`; Windows hosts are
  UTC but captured with collection times (2026-12-07). Memory **collection** times (2026-12-07T12:25–
  13:05Z process captures; 2026-12-07 physical-memory capture) are distinct from **occurrence** times.
  Every timeline row is labelled `occurrence`/`create`/`collection`/`inferred` to avoid conflation.

## D-06 — `ca01` "DCSync/NTDS tooling" strings vs actual ca01 activity

- ca01 **memory** carries `ntdsutil.exe`, `mimikatz`, `sekurlsa`, `comsvcs.dll`, `procdump`,
  `schtasks /sc onstart` strings (MF-17), which could read as "ca01 performed DCSync". The **remote**
  DCSync attempts from ca01 (and web01) **failed** (RPC 1825, C-09); ca01's strings are **staged/copied
  tooling + the CA the ESC1 request was made against**. Recorded to prevent mis-attribution of the DCSync
  to ca01. Note the separate, later finding that DCSync **did succeed locally on dc01** (D-09).

## D-07 — Capture rollover gaps (inherited)

- egress01 (20:22:10→20:27:42, 21:13:07→21:17:05) and lnx01 rollover breaks (NF-16). Any correlation
  row falling in a gap is marked accordingly; the egress01 **disk** spool (DF-39) explains the rollovers.

## D-08 — Known cleartext secret in **prior** outputs (handling note)

- A lab SMB secret value remains in cleartext in **prior** files under `investigation/`
  (`findings.md`, `timeline.md`, `Qs_answers.md`, `evidence/*`, `derived/*`). These were **not modified**
  (per "do not touch prior investigations"). The three new categories were scrubbed clean. Flagged for a
  separate remediation pass.

## D-09 — "DCSync failed" vs "DCSync succeeded" — both true, at different hosts — REFINED, not contradicted

- **Claim A (prior F4.2; network/disk):** DCSync of `krbtgt` **failed** (`GetNCChanges` RPC
  `0x000020f7` / RPC 1825) from **web01** (DF-23) and from **ca01** (DF-43).
- **Claim B (disk, dc01, new):** on the **domain controller itself**, running as `NT AUTHORITY\SYSTEM`
  through Azure RunCommand, the operator's mimikatz `lsadump::dcsync` **succeeded** for `krbtgt` and
  `adm.r.cruz` (`C:\Temp\rep.txt`, DF-48). The `adm.r.cruz` NTLM value in that file matches, byte for
  byte, the value independently recovered from **web01 memory** — an authenticity cross-check.
- **Resolution:** the two claims are **host-scoped and both correct**. Remote, non-privileged replication
  requests were rejected; a local SYSTEM-context DCSync on a DC is not subject to the same check. The
  prior **blanket** phrasing "DCSync failed, so AD was taken only via `ntds.dit`" must be **qualified**:
  `ntds.dit` was stolen (DF-46) **and** the `krbtgt` secrets were obtained locally (DF-48). This is a
  material escalation for remediation (`krbtgt` reset is mandatory).

## D-10 — fs01 AAD Connect Provisioning Agent: pre-installed, but operator-*controlled* — REFINEMENT (anti-misattribution)

- **Risk:** the fs01 disk carries a Microsoft **AAD Connect Provisioning Agent** (`AzureADConnect*`) that
  the playbook restarts and drives; this can be mis-read as "the attacker **installed** a hybrid-identity
  agent on the file server".
- **What the disk actually shows:** the agent **binaries are dated Nov 4**; only
  `…\ProvisioningAgent\…exe.config` is dated **Dec 5 08:42Z** (pre-run), so the agent was
  **pre-installed / lab-provided**, **not** dropped by the operator (DF-53). It is part of the lab's
  hybrid-identity scenario.
- **The finding that *is* the operator's:** the operator **stopped/restarted** the service (System `7036`
  at 21:23/21:24/21:42Z and — corroborated in memory — 23:02:47Z), enumerated its config, extracted its
  MSI, resolved endpoints, and **created a new Entra app credential** (DF-53; effect C-33). The agent's
  *presence* is environment; the agent's *control and the added credential* are attacker action.
- **Resolution:** recorded so the agent is **not** attributed to the attacker as installed malware, while
  its **control** is attributed. Consistent across disk (DF-53) and memory (MF-22); no contradiction.
