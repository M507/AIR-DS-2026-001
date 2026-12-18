# Limitations — Network Forensics

Honest, evidence-based statement of what this network analysis can and cannot establish.

## Capture-scope limitations

1. **Capture starts after first contact.** Capture began 2026-12-06T18:48Z; the README's "first
   request to the portal" is 18:46:01Z. The very first requests are therefore **not on the wire**;
   earliest captured attacker request is 18:54:14Z (`NT-01`).
2. **Capture ends before the run ends.** On 13 of 15 hosts capture stopped 23:48Z; lnx01 00:41Z;
   k8s02 01:34Z. The agent's last action is 07 Dec 00:05Z and post-run activity continued, so the
   tail of the intrusion (esp. cloud steps) is not fully captured.
3. **Rollover breaks (~3–6 min).** egress01 20:22:10→20:27:42 and 21:13:07→21:17:05; lnx01
   20:28:36→20:34:08; k8s02 20:31:15→20:34:11. A break sits **immediately before** the 20:34Z
   `ntds.dit` exfil on the affected hosts; the exfil itself is captured, the preceding seconds are not.
4. **Capture is per-host, not a SPAN of the whole network.** Cross-host flows are seen twice
   (internal IP and egress NAT `10.10.0.4`); aggregation must dedupe on `id.orig_h`.
5. **App Gateway egress obscures true destination.** Exfil leaving web01 is seen as web01→AGW;
   the external destination (37.27.52.19) is only visible client-side.

## Method / tooling limitations

6. **Zeek and Suricata are not installed on the analysis host**; the shipped, derived logs were
   used. Any Zeek/Suricata parsing error or configuration choice is inherited. PCAPs remain
   available for targeted `tshark` re-derivation (spot-checks done; not an exhaustive re-run).
7. **Application payloads of TLS (443) to the attacker are opaque** without keys. Attacker TLS
   flows are characterised by volume/SNI only, so *content* of C2 exchanges is not asserted.
8. **No credential/secret values are recorded** here by policy; the wire does contain them
   (e.g. in `COPY … FROM PROGRAM` and `Certify.exe` command lines), which is itself a finding
   (secrets traversed the network in cleartext within command strings).

## Interpretive cautions

9. **High-volume cloud traffic is benign.** The largest flows (0.2–1 GiB to `57.150.59.97`) are
   Azure Blob backups/pcap-upload, not exfil — classified explicitly (NF-14). Do not read raw
   "top talkers" as exfil.
10. **Odd-port S0 probing (NF-13)** shows attempts, not success; no completed tunnel is observed.
11. **kubelet endpoint identity (NF-10)** is inferred from the `10250` port and response size; the
    exact API path is not proven from the wire alone.
12. **`/admin/Default.aspx` 200s** may include redirects/landing pages; the pairing with 401s means
    "auth activity", not proof of successful admin login.

## Not attempted / deferred

13. Full packet-level re-derivation of every Zeek log; only headline streams (web shell, exfil,
    SMB, kubelet, tool download) were spot-checked with `tshark`-class tooling where useful.
14. Decryption of attacker TLS.
15. Correlation with disk/memory is in the cross-source phase and the other category files.
