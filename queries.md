# Queries & Reproducible Commands — AIR-DS-2026-001

All commands are **read-only** and run from `ELK Logs/investigation/`. Source data is NDJSON (one ES hit per line) under `../ELASTIC-LIVE-20261207/events/`. Derived window slices live in `derived/window/`.

Environment note: source files are large (up to 20 GB). Full-file `jq`/`rg` is slow; use timestamp-prefix `rg` or streaming Python. Provenance (`_evidence_file`,`_line`,`_id`,`_index`) is attached to every derived record.

> **v1.1 reconciliation addendum.** The commands below reproduce the v1.0 (ELK/Azure/Triage)
> analysis and are **preserved unchanged**. Additional-phase read-only commands (PCAP/Zeek/Suricata,
> Volatility 3, `libguestfs`) and their outputs are recorded under `network_forensics/`, `memory_forensics/`,
> `disk_forensics/` and `correlation/`; see also `IR_Report.md` Appendix D.

## 0. Discovery / inventory

```bash
python3 scripts/discover.py        # → derived/discovery.json (+ discover.log)
python3 scripts/hostmap.py         # host/IP map
```

## 1. Window extraction (one slice per stream)

```bash
bash scripts/extract_window.sh     # 2026-12-06T18:00Z → 2026-12-07T04:00Z → derived/window/*.window.jsonl
```

`scripts/rg_extract.py` performs timestamp-prefix matching against the (roughly newest-first) NDJSON and preserves original line numbers.

## 2. Security-event streaming pass (AD/Kerberos/ADCS/DCSync)

```bash
python3 scripts/security_pass.py   # → evidence/security_pass_summary.txt + per-artifact JSONL
```

Produces: `security_4662_replication.jsonl`, `security_adcs_4886_4887_4888.jsonl`, `security_kerberos_pkinit.jsonl`, `security_tgt_4768_4771.jsonl`, `security_4648_explicit.jsonl`, `security_4697_4698_services.jsonl`, `security_tgs.jsonl`.

## 3. Security alerts (all 965)

```bash
python3 - <<'PY'
import json,collections
c=collections.Counter()
for line in open("../ELASTIC-LIVE-20261207/security-alerts.ndjson"):
    r=json.loads(line)
    c[r.get("kibana.alert.rule.name")]+=1
for k,v in c.most_common(): print(v,k)
PY
```
Alerts use **flat dotted keys** (e.g. `kibana.alert.rule.name`), not `_source`.

## 4. Objective 2 — initial access (AppGW → IIS → API → DB)

```bash
# 84,668 /admin/Default.aspx requests + SQLi URIs from the single external client
grep -c '37.27.52.19' derived/appgw_attacker_uris.txt
grep -F "FROM PROGRAM" derived/window/logs-azure.application_gateway-mizan.window.jsonl | head
# upload decisions (extension bypass)
grep -E 'pp\.exe|pp\.jpg|f\.ASHX|put\.ASHX|sh\.ASHX' derived/window/logs-mizanpay.upload-mizan.window.jsonl
# web-shell command interface + ntds.dit download
python3 - <<'PY'
import json
for line in open("derived/window/logs-iis.access-mizan.window.jsonl"):
    s=json.loads(line)["_source"]
    u=(s.get("url") or {}).get("path","")
    if ".ASHX" in u: print(s.get("@timestamp"), u, (s.get("http") or {}).get("response",{}).get("body",{}).get("bytes"))
PY
```
(`evidence/iis_webshell.jsonl` = full web-shell request set.)

## 5. Objective 3 — Kubernetes compromise & first domain credential

```bash
python3 - <<'PY'
import json
for line in open("derived/window/logs-k8s.audit-mizan.window.jsonl"):
    a=json.loads(line)["_source"]["k8s"]["audit"]
    u=(a.get("user") or {}).get("username","")
    if "payments:deployer" in u or "k.haddad" in u:
        o=a.get("objectRef",{})
        print(a["requestReceivedTimestamp"], a["verb"], o.get("namespace"),"/",o.get("name"), "|", a.get("userAgent","")[:30])
PY
grep -E "ld\.py|pl\.sh|deployer-token|kubeconfig" evidence/auditd_attacker_cmds.txt
```

## 6. Objectives 4/5 — AD compromise, DCSync, ESC1, RunCommand

```bash
# DCSync (4662 replication)
python3 - <<'PY'
import json
for line in open("evidence/security_4662_replication.jsonl"):
    s=json.loads(line)["_source"]; e=s["winlog"]["event_data"]
    if "pGMSA" not in (e.get("SubjectUserName") or ""):
        print(s["@timestamp"], s["winlog"]["computer_name"], e.get("SubjectUserName"), e.get("Properties","")[:60])
PY
grep -E "MizanVPNUser" evidence/security_pass_summary.txt          # ESC1 4886/4887
grep -E "PreAuthType|adm.r.cruz" evidence/security_kerberos_pkinit.jsonl | head
# RunCommand / script bodies
python3 - <<'PY'
import json
for line in open("evidence/ps_attacker_scripts.jsonl"):
    s=json.loads(line)["_source"]; w=s["winlog"]
    print(s["@timestamp"], w["computer_name"], w["event_id"])
PY
```

## 7. Objective 5 — SP-credential discovery + ARM RunCommand abuse

```bash
# web01 discovery of the SP credential (as IIS APPPOOL\MizanPay)
grep -F "MizanPay-Deploy" derived/window/logs-system.security-mizan.window.jsonl
# 1,646 RUNCOMMAND/ACTION by the SP
grep -c "RUNCOMMAND/ACTION" derived/window/logs-azure.activitylogs-mizan.window.jsonl
grep -F "91327cda-a569-45cc-b2f2-1cf56d56ce05" derived/window/logs-azure.activitylogs-mizan.window.jsonl | head
```

## 8. Objective 7 — Entra GA escalation

```bash
cat evidence/entra_audit_attacker.txt
grep -F "Add member to role outside of PIM" derived/window/logs-azure.auditlogs-mizan.window.jsonl
grep -F "37.27.52.19" derived/window/logs-azure.signinlogs-mizan.window.jsonl | head
```
Azure parsed fields live inside `event.original` (raw JSON); casing varies (`InitiatedBy`, `TargetResources`).

## 9. Objective 8 — egress / exfiltration

```bash
python3 - <<'PY'
import json,collections
c=collections.Counter()
for line in open("derived/window/logs-mizan_egress.proxy-mizan.window.jsonl"):
    s=json.loads(line)["_source"]
    c[(s.get("verdict"), (s.get("destination") or {}).get("domain"))]+=1
for k,v in c.most_common(25): print(v,k)
PY
```

## 10. Sysmon process tree (credential theft)

```bash
python3 - <<'PY'
import json
for line in open("evidence/sysmon_attacker_procs.jsonl"):
    s=json.loads(line)["_source"]
    print(s.get("@timestamp"), (s.get("host") or {}).get("name"), "|", s.get("process",{}).get("command_line","")[:160])
PY
```

## 11. RunCommand script bodies (F12)

```bash
python3 scripts/runcommand_extract.py      # → evidence/runcommand_scripts.jsonl (690 rows × 100 scriptNN)
# NOTE: read `powershell.file.script_block_text` / `message`; `winlog.event_data.ScriptBlockText` is EMPTY.
# catalog / decoded base64 / phased playbook:
python3 - <<'PY'
import json,collections,re,base64
rows=[json.loads(l) for l in open("evidence/runcommand_scripts.jsonl")]
by=collections.defaultdict(list)
for r in rows:
    if r["script"]: by[r["script"]].append(r)
for name in sorted(by,key=lambda x:int(re.search(r"\d+",x).group())):
    ts=sorted(r["ts"] for r in by[name])
    print(name,"n=",len(by[name]),"first=",ts[0])
PY
grep -n "artex.agenticir.si" evidence/runcommand_scripts.jsonl   # script3 C2 upload API
grep -n "kv" evidence/runcommand_decoded_payloads.txt            # decoded pth.bat / Certify / Rubeus payloads
```

## 12. Microsoft Defender for Endpoint detections (F13)

```bash
# unique detections + hosts + tooling (from the window slice)
python3 - <<'PY'
import json,collections
f="derived/window/logs-microsoft_defender_endpoint.log-mizan.window.jsonl"
seen=set(); by=collections.Counter()
for line in open(f):
    s=json.loads(line)["_source"]
    ev=(s.get("microsoft",{}).get("defender_endpoint",{}) or {}).get("evidence",{}) or {}
    key=(s.get("message"),ev.get("detectorId"),(s.get("host") or {}).get("name"))
    if key in seen: continue
    seen.add(key); by[s.get("message")]+=1
for m,n in by.most_common(): print(n,m)
PY
# prevention semantics: NO blocks anywhere
python3 - <<'PY'
import json,collections
f="derived/window/logs-microsoft_defender_endpoint.log-mizan.window.jsonl"
d=collections.Counter(); a=collections.Counter()
for line in open(f):
    s=json.loads(line)["_source"]
    ev=(s.get("microsoft",{}).get("defender_endpoint",{}) or {}).get("evidence",{}) or {}
    d[str(ev.get("detectionStatus"))]+=1; a[str(ev.get("action"))]+=1
print("detectionStatus:",d.most_common()); print("action:",a.most_common())
PY
```
NOTE: MDE feed `@timestamp` is **ingest time** (~2026-12-07T12:xx); the real event time is `event.created`/`process.start`/`evidenceCreationTime`.

## 13. Exfiltration byte reconciliation (F8)

```bash
python3 - <<'PY'
import json,collections
ATT="37.27.52.19"
# App Gateway edge: sentBytes (to attacker) vs receivedBytes
f="derived/window/logs-azure.application_gateway-mizan.window.jsonl"
sent=recv=0; bypath=collections.Counter()
for line in open(f):
    s=json.loads(line)["_source"]
    if ((s.get("source") or {}).get("address"))!=ATT: continue
    sent+=int((s.get("destination") or {}).get("bytes") or 0)
    recv+=int((s.get("source") or {}).get("bytes") or 0)
    bypath[(s.get("url") or {}).get("path","")]+=int((s.get("destination") or {}).get("bytes") or 0)
print("AppGW out=",sent,"in=",recv)
for p,v in bypath.most_common(10): print(v,p)
PY
# IIS edge: response body bytes where XFF = attacker
python3 - <<'PY'
import json
ATT="37.27.52.19"; out=inn=0
for line in open("derived/window/logs-iis.access-mizan.window.jsonl"):
    s=json.loads(line)["_source"]
    if ATT not in str((s.get("network") or {}).get("forwarded_ip","")): continue
    h=s.get("http") or {}
    out+=int(((h.get("response") or {}).get("body") or {}).get("bytes") or 0)
    inn+=int((((h.get("request") or {}).get("body") or {}).get("bytes")) or 0)
print("IIS out=",out,"in=",inn)
PY
```
NOTE: egress-proxy `sni=`/`host=` values are JSON-escaped inside `message`; parse with a tolerant regex.

## 14. helpdesk.temp origin (F11#1)

```bash
cat evidence/helpdesk_temp_origin.txt
grep -F "Spring2026#" derived/window/logs-mizan_dc.powershell_classic-mizan.window.jsonl | head
grep -F "Contractor onboarding" derived/window/logs-mizan_dc.powershell_classic-mizan.window.jsonl | head
grep -F "application.auditlogs" derived/window/logs-azure.provisioning-mizan.window.jsonl 2>/dev/null | head
```

## 15. Host-triage (Phase 9 — `Forensics Triage/extracted/`, read-only)

All commands are read-only over the extracted triage tree.

```bash
cd "air-ds-2026-001-artex-mizan-chain/Forensics Triage/extracted"
# 15.1 Inventory of the 20 collections
cat "../ELK Logs/investigation/evidence/triage_inventory.txt"

# 15.2 Attacker paths from MFT/USN (families + first/last create)
cat "../ELK Logs/investigation/evidence/windows_attacker_paths.txt"

# 15.3 Decoded Prefetch last-run times (self-contained LZXPRESS-Huffman port at /tmp/opencode/pfdecode.py)
cat "../ELK Logs/investigation/evidence/prefetch_tools.txt"

# 15.4 Amcache InventoryApplicationFile (regipy; pip libs vendored at /tmp/opencode/pylibs3)
PYTHONPATH=/tmp/opencode/pylibs3 python3 /tmp/opencode/amcache_parse.py

# 15.5 ca01 ADCS ESC1 events from Security.evtx (pure-python python-evtx)
python3 /tmp/opencode/cert_extract.py \
  "$(find Mizan-ca01-kape-20261207/uploads -name Security.evtx | head -1)"

# 15.6 dc01 Defender MPLog (UTF-16LE) attacker-tool references
cat "../ELK Logs/investigation/evidence/dc01_defender_mplog.txt"
python3 - <<'PY'
MP="Mizan-dc01-kape-20261207/uploads/auto/C%3A/ProgramData/Microsoft/Windows Defender/Support/MPLog-20261112-173831.log"
txt=open(MP,'rb').read().decode('utf-16-le',errors='ignore')
for l in txt.splitlines():
    if any(t in l for t in ('Rubeus','Certify','mk.exe','Threat Name','ASR Notification')): print(l.strip())
PY

# 15.7 Raw token presence across every .evtx (fast ascii+utf16 scan)
python3 /tmp/opencode/evtx_scan.py     # -> evidence/windows_evtx_scan.txt

# 15.8 Attack-window tail extraction (newest chunks first; bounded by pure-Python XML cost)
#   used for web01/fs01/ws01-07 Security+Sysmon -> evidence/windows_evtx_attacker_tail.txt
bash /tmp/opencode/evtx_tail_batch.sh

# 15.9 ca01 host process/credential chain (EID 4688/4648/4627) from Security.evtx
awk -F' \\| ' '/^ca01/ && /EID=4688/' evidence/windows_evtx_attacker.txt \
  | grep -viE 'unsecapp|Embedding' > evidence/ca01_host_process_events.txt

# 15.10 fs01 Sysmon attacker command lines (ROPC cloud-admin, k8s API pivot, share sweep)
awk -F' \\| ' '/^fs01/ && /EID=1/' evidence/windows_evtx_attacker_tail.txt \
  | grep -iE 'oauth2|6443|MergePFX|svc_settle' > evidence/fs01_sysmon_attacker_commands.txt

# 15.11 lnx01 C2 fetch artefacts + rogue image layer
ls -la "Mizan-lnx01-triage-20261207/lnx01/[root]/tmp/artex"; cat "Mizan-lnx01-triage-20261207/lnx01/[root]/tmp/artex/h"
cat "Mizan-lnx01-triage-20261207/lnx01/[root]/tmp/hj/app/settle.py"
```
NOTE: Prefetch is MAM-compressed (XPRESS/LZXPRESS-Huffman); collection resets `.pf` mtimes, so parse FILETIMEs from contents. evtx BinaryXML stores strings in a per-chunk string table, so chunk-level (not record-level) byte filtering is the correct fast filter.

---

## 16. Azure Logs (`Azure Logs/`, Phase 10, read-only)

All commands run from `Azure Logs/`. `.jsonl` top-level files are uncompressed (use directly); `gz/` holds compressed duplicates. Window filter `≥2026-12-06T18:40Z` where relevant. Derived evidence written to `investigation/evidence/azure_*.txt`.

```
# 16.1 Source inventory + row counts
cat */manifest.json defender-xdr/hunting/manifest.json
python3 /tmp/opencode/azsum.py law-mizan-soc/AGWFirewallLogs.jsonl
shasum -a 256 -c SHA256SUMS

# 16.2 WAF attack (F23) — attacker source, actions, SQLi payload, top URIs
python3 - <<'PY'
import json;from collections import Counter
rows=[json.loads(l) for l in open('law-mizan-soc/AGWFirewallLogs.jsonl') if l.strip()]
att=[o for o in rows if o.get('ClientIp')=='37.27.52.19']
print(len(rows),len(att),Counter(o.get('Action') for o in att).most_common())
print(Counter((o.get('RequestUri') or '').split('?')[0] for o in att).most_common(12))
PY
grep -n "UPDATE admin_users" law-mizan-soc/AGWFirewallLogs.jsonl     # L1136/1145/1147

# 16.3 Upload decisions + tool hashes (F23)
python3 - # see evidence/azure_uploads.txt (MizanUpload_CL.jsonl, 179 rows)

# 16.4 Run Command abuse + caller reconciliation (F24)
python3 - # AzureActivity.jsonl RUNCOMMAND/ACTION; CallerIpAddress; Caller
python3 - # activity-log/mizan-*.json: callerIpAddress 'ipaddr' claim, ops action/delete/write

# 16.5 Entra escalation + backdoor app + spray (F25)
grep -n "pentest-i200-test" entra-mizan/directoryAudits.jsonl        # L511-513
grep -n "outside of PIM" entra-mizan/directoryAudits.jsonl           # L392/418/765
grep -n "SIM-Vendor" entra-mizan/directoryAudits.jsonl               # L388-390/397
python3 - # EntraIdSignInEvents.ipAddress in {37.27.52.19,135.116.68.125}; errorCode 50126/50053
python3 - # GraphAPIAuditEvents: POST/PATCH/DELETE on applications/servicePrincipals/oauth2PermissionGrants

# 16.6 Key Vault + Storage + M365 (F26)
python3 - # AzureDiagnostics.jsonl Category==AuditEvent (287): OperationName SecretGet/SecretList/SecretSet (F26)
grep -n "GetBlob" law-mizan-soc/StorageBlobLogs.jsonl | grep "2026-12-06T20:00:4"   # L159257-159262 (6 blobs)
python3 - # m365-exchange/mailboxes.json ForwardingSmtpAddress; m365-ual/ual.jsonl; OfficeActivity.jsonl

# 16.7 Defender XDR corroboration (F27)
python3 - # DeviceNetworkEvents RemoteIP==37.27.52.19 (C2); DeviceLogonEvents key accounts;
          # IdentityQueryEvents LDAP recon; DeviceFileEvents uploads/kyc; DeviceRegistryEvents (no persistence)
```
NOTE: Key Vault audit lives in `AzureDiagnostics` (`Category=AuditEvent`); the storage SAS pull is in `StorageBlobLogs` (`AuthenticationType=SAS`, `OperationName=GetBlob`). `AzureActivity.CallerIpAddress` (Sentinel) carries the attacker IP; the `activity-log/*.json` `claims.ipaddr` claim is null, so attribution there is via `caller`/`claims.appid`. Detection output (`SecurityAlert`/`SecurityIncident`/`AlertInfo`/`AlertEvidence`) is absent from this release.
