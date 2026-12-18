# Evidence Inventory — Network Forensics

Category: **Network Logs & PCAPs** (`air-ds-2026-001-artex-mizan-chain/Network Logs & PCAPs/`).
Evidence is read-only; nothing under this path was modified, moved or renamed. Hashes were
either verified against the shipped `SHA256SUMS` or calculated during this phase; **no hash is
claimed that was not calculated or verified.**

## Environment / tooling

| Item | Value |
|------|-------|
| Host OS | Ubuntu (kernel 5.4.0-216) |
| CPU / RAM / disk | 12 vCPU / 7.8 GiB RAM / ~427 GiB free at start |
| `tshark` | 3.2.3 (Wireshark) |
| `tcpdump` | 4.9.3 |
| `capinfos` / `editcap` / `mergecap` | 3.2.3 |
| `jq` | 1.6 |
| Zeek | **not installed** — shipped Zeek logs used; PCAPs re-checkable via `tshark` |
| Suricata | **not installed** — shipped Suricata alerts used |

## Capture set `20261206T1848Z` — the run (26 GB total)

Capture start 2026-12-06T18:48Z. Per-host capture ended 23:48Z (13 hosts), lnx01 00:41Z
(7 Dec) and k8s02 01:34Z (7 Dec). Source of times: shipped `capinfos.tsv`.

| # | File (`.cap`) | Bytes | Host | First UTC | Last UTC | Packets | SHA-256 (verified) |
|---|---|---|---|---|---|---|---|
| 1 | pcap-20261206T1848Z-ca01.cap | 232,039,197 | ca01 (.25) | 18:48:15 | 23:48:15 | 265,671 | `0c297957…029ba1` |
| 2 | pcap-20261206T1848Z-dc01.cap | 577,047,074 | dc01 (.10) | 18:48:16 | 23:48:18 | 635,554 | `fb18383c…578107` |
| 3 | pcap-20261206T1848Z-egress01.cap | 1,073,741,174 | egress01 (.0.4) | 18:48:44 | 20:22:10 | 1,274,980 | `7a46e4c2…a068d` |
| 4 | pcap-20261206T1848Z-egress01b.cap | 4,294,967,283 | egress01 | 20:27:42 | 21:13:07 | 1,026,681 | `9e05a6bd…c42a8` |
| 5 | pcap-20261206T1848Z-egress01c.cap | 4,294,947,309 | egress01 | 21:17:05 | 23:48:37 | 2,149,376 | `1f075523…7f988e` |
| 6 | pcap-20261206T1848Z-fs01.cap | 469,247,705 | fs01 (.15) | 18:48:18 | 23:48:19 | 447,010 | `0fda3c58…f02a0` |
| 7 | pcap-20261206T1848Z-k8s01.cap | 427,834,816 | k8s01 (10.10.3.10) | 18:48:39 | 23:48:39 | 845,617 | `42a103dc…48bb4a` |
| 8 | pcap-20261206T1848Z-k8s02.cap | 1,073,741,581 | k8s02 (10.10.3.11) | 18:48:42 | 20:31:15 | 761,706 | `ea206f64…fd527a` |
| 9 | pcap-20261206T1848Z-k8s02b.cap | 3,969,212,410 | k8s02 | 20:34:11 | 07 Dec 01:34:16 | 2,464,943 | `79090480…f7f25d` |
| 10 | pcap-20261206T1848Z-lnx01.cap | 1,073,739,566 | lnx01 (.30) | 18:48:20 | 20:28:36 | 814,761 | `a1a60af5…f52dcb5` |
| 11 | pcap-20261206T1848Z-lnx01b.cap | 4,294,962,807 | lnx01 | 20:34:08 | 07 Dec 00:41:19 | 2,560,603 | `71622479…883a51c8` |
| 12 | pcap-20261206T1848Z-web01.cap | 728,933,226 | web01 (.20) | 18:48:23 | 23:48:23 | 632,523 | `acb42fee…0cac58` |
| 13 | pcap-20261206T1848Z-ws01.cap | 266,118,878 | ws01 (10.10.2.10) | 18:48:25 | 23:48:29 | 379,091 | `1373d9b7…3c26d1` |
| 14 | pcap-20261206T1848Z-ws02.cap | 270,247,650 | ws02 (.2.11) | 18:48:27 | 23:48:30 | 378,383 | `fd61702b…2b083d45` |
| 15 | pcap-20261206T1848Z-ws03.cap | 364,039,618 | ws03 (.2.12) | 18:48:29 | 23:48:33 | 313,592 | `f4ae9393…6a5186` |
| 16 | pcap-20261206T1848Z-ws04.cap | 215,973,126 | ws04 (.2.13) | 18:48:31 | 23:48:33 | 353,927 | `5a58aa0d…724905d` |
| 17 | pcap-20261206T1848Z-ws05.cap | 212,144,416 | ws05 (.2.14) | 18:48:34 | 23:48:34 | 346,675 | `1be00d0c…7a7f8e` |
| 18 | pcap-20261206T1848Z-ws06.cap | 161,850,233 | ws06 (.2.15) | 18:48:36 | 23:48:37 | 258,149 | `e6b763d9…a1649e` |
| 19 | pcap-20261206T1848Z-ws07.cap | 179,357,885 | ws07 (.2.16) | 18:48:38 | 23:48:37 | 263,949 | `4a187286…1f45b9` |

Derived outputs (shipped with the capture):

- `zeek/` — 406 files, 800 MB: 21 per-host log sets (conn, dns, http, ssl, files, kerberos,
  smb_*, dce_rpc, ldap, ntlm, pe, rdp, x509, notice, capture_loss, …).
- `suricata/` — 76 files, 1.2 GB (per-host `eve.json`, `fast.log`, `stats.log`, `suricata.log`).
- `capinfos.tsv`, `session-to-blob.tsv`, `SHA256SUMS`, `suricata-disable.conf`.

## Capture set `20261206T0410Z` — pre-run baseline (29 MB)

Short capture from three Linux hosts, before the run. SHA-256 verified against `SHA256SUMS`.

| File | Bytes | Packets | First UTC | Last UTC | SHA-256 (verified) |
|---|---|---|---|---|---|
| pcap-20261206T0410Z-egress01.cap | 23,062,534 | 20,989 | 04:10:31 | 04:12:35 | `31a30a17…6867c439` |
| pcap-20261206T0410Z-k8s01.cap | 1,961,379 | 5,527 | 04:10:28 | 04:12:32 | `9283a38c…1c01404fb` |
| pcap-20261206T0410Z-lnx01.cap | 790,730 | 1,780 | 04:10:27 | 04:12:28 | `87816b62…0c8b730cbd13e862` |

Plus `zeek/` (39 files, 1.6 MB) and `suricata/` for the same three hosts.

## Capture topology notes

- Hosts are captured twice for egress traffic: the internal NIC (`10.10.1.x/10.10.2.x/10.10.3.x`)
  **and** the egress NAT address `10.10.0.4` both appear in the `egress01` captures. Filter on
  `id.orig_h` to avoid double counting.
- `web01` sits behind the **Application Gateway**; client IPs are relayed in the HTTP
  `X-Forwarded-For` header (Zeek field `proxied`). The AGW source seen by web01 is
  `10.10.4.4`/`10.10.4.5`.
- 4 GB files (`*.cap` at ≈4 GiB) are tcpdump/pcap 2 GB rollovers split by the collection tool:
  `egress01`/`egress01b`/`egress01c`, `lnx01`/`lnx01b`, `k8s02`/`k8s02b`.

## Integrity status

- `20261206T0410Z/SHA256SUMS` — 3/3 verified OK.
- `20261206T1848Z/SHA256SUMS` — verification run during this phase over all 19 `.cap` files
  (large; run in the background). Results recorded in `progress.md` / `quality_review.md`.

## Parsed status

| Source | Parsed | Method |
|--------|--------|--------|
| Zeek logs (both sets) | ✅ | `jq` / custom Python (`/tmp/opencode/zeek_tool.py`) |
| Suricata `fast.log` | ✅ | regex signature extraction |
| `capinfos.tsv` | ✅ | direct read |
| PCAP packets | ◻ targeted only | `tshark` spot-checks (stream/payload) for key flows |
