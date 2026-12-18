# Detection Opportunities — Network Forensics

Derived from the wire evidence. For each: what to detect, the observable, a suggested rule
idea (Suricata/Sigma-ish/Zeek), the false-positive surface, and the MITRE mapping. Where the
shipped Suricata set already fired, that is noted.

## D-01 — HTTP tool download from a raw IP (dotted-quad)

- **Observable:** HTTP `Host`/URI is a bare IPv4 (esp. `/lib.tgz`, `*.tgz`), `User-Agent: curl/*`.
- **Signal on data:** `37.27.52.19` `/lib.tgz` requests (NT-21); Suricata `ET INFO Dotted Quad Host TGZ Request` ×7, `ET HUNTING curl User-Agent to Dotted Quad` ×39.
- **Rule idea:** alert when `http.host` matches `^\d{1,3}(\.\d{1,3}){3}$` and (`.tgz|.tar|.zip|.exe|.bin`) in `uri`, or `User-Agent` contains `curl` to dotted-quad from a server role.
- **FP:** none expected from server subnets; dev downloads from IPs are rare.
- **MITRE:** T1105, T1071.001.

## D-02 — ASPX/ASHX web shell creation & use in an upload directory

- **Observable:** new `.ashx/.aspx/.asmx/.soap` files under `wwwroot/uploads/**`, then repeated
  `GET`/`POST` with `?c=`/`?p=` query parameters.
- **Signal on data:** NF-02 paths (`f.ASHX/g.ASHX/sh.ASHX/put.ASHX`), Suricata `Python-urllib/`, malformed-host alerts.
- **Rule idea:** file-integrity monitor on web-root upload dirs; alert on URI matching
  `/uploads/.*\.(ashx|aspx)\?(c|p)=`.
- **FP:** legitimate `.ashx` handlers do not live in user upload folders.
- **MITRE:** T1505.003.

## D-03 — SQL injection / `COPY … FROM PROGRAM` signature in HTTP parameters

- **Observable:** `ref=` containing `UNION SELECT`, `pg_read_file`, `COPY … FROM PROGRAM`,
  `chr(`, `string_agg(`.
- **Signal on data:** NF-01/NF-03 commands.
- **Rule idea:** WAF + IDS regex on `ref` (`(?i)(union\s+select|copy\s+.*from\s+program|pg_read_file|pg_sleep)`).
- **FP:** low; parameter should never carry SQL keywords.
- **MITRE:** T1190, T1059.004.

## D-04 — Large HTTP responses from a web shell (exfil)

- **Observable:** single HTTP response > 10 MB from an upload-path shell, or a 90 MB+ response from web01.
- **Signal on data:** NF-08 `resp=100,663,296`; total `f.ASHX` 141.6 MiB.
- **Rule idea:** Zeek `http` length > threshold + URI in upload dir; Suricata `file.size` / stream byte count.
- **FP:** legitimate downloads; scope to server-side shells / upload dirs.
- **MITRE:** T1041, T1005.

## D-05 — SMB read of `ntds.dit` / `SYSTEM` hive (DCSync-adjacent)

- **Observable:** SMB (`445`) access to `ntds.dit` by a non-DC host, or large SMB reads.
- **Signal on data:** NF-08 web01→dc01 `445` 48 MB.
- **Rule idea:** alert when `smb_files.name == "ntds.dit"` or `path` contains `Active Directory` from a non-DC source IP.
- **FP:** backup software — allow-list the backup service account.
- **MITRE:** T1003.003.

## D-06 — AD CS certificate-template enumeration/abuse

- **Observable:** process/tool `Certify.exe`, `enum-templates --filter-vulnerable`,
  certificate requests for `MizanVPNUser`, PKINIT (4768 with cert).
- **Signal on data:** NF-07 commands; prior CA `4886/4887/4888`.
- **Rule idea:** Sigma for `Certify`/`Rubeus` strings; alert on `MizanVPNUser` issuance.
- **MITRE:** T1649, T1556.006.

## D-07 — kubelet API access from a non-node host

- **Observable:** TCP to `:10250` from a host outside the control plane; large responses.
- **Signal on data:** NF-10 lnx01→k8s02:10250 ≈110 MB.
- **Rule idea:** NetworkPolicy deny-list + flow alert on `dpt=10250` not from `kube-apiserver`.
- **FP:** metrics scraping — allow-list.
- **MITRE:** T1613, T1610.

## D-08 — Odd-port probing / tunneling to a single external IP

- **Observable:** repeated unanswered SYNs (`S0`) to one external IP across 3128/8118/8800/8899/8080/8787/8788.
- **Signal on data:** NF-13.
- **Rule idea:** alert on many `S0` conns from one internal host to one external IP on non-standard ports.
- **FP:** legit scans.
- **MITRE:** T1046, T1090, T1571.

## D-09 — Suricata alerts already firing (tune/raise severities)

- `ET HUNTING curl User-Agent to Dotted Quad`, `ET INFO Dotted Quad Host TGZ Request`,
  `ET HUNTING ZIP file exfiltration over raw TCP`, `ET HUNTING Single NULL Byte Port 443`,
  `ET USER_AGENTS WinRM User Agent`, `ET INFO SMB2 NT Create AndX … DLL`.
- **Action:** elevate to paging for server subnets; add to SIEM correlation.
- **MITRE:** T1105, T1041, T1090, T1021.006.

## D-10 — Brute-force / credential stuffing on the portal

- **Observable:** 21k `POST /api/login` 401s; `/admin/Default.aspx` 200s.
- **Rule idea:** alert on > N failed logins per source per minute; lockout policy.
- **MITRE:** T1110.001.

## Coverage gaps (detections that would **not** have fired from these captures)

- Exfil over the App Gateway is only visible as web01→AGW large response — endpoint/AGW-side
  logging is required to see the true external destination.
- Tailscale-encrypted C2 (if used) would not be content-inspectable.
- kubelet abuse is visible only as flow volume; the API sub-path needs API-server/Falco logs.
