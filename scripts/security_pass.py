#!/usr/bin/env python3
"""Single streaming pass over the security window to pull Kerberos/ADCS/DCSync/
explicit-credential/service-install artifacts with full provenance. Read-only."""
import json, os, collections
WIN = "derived/window/logs-system.security-mizan.window.jsonl"
OUT = "evidence"
os.makedirs(OUT, exist_ok=True)

dcsync = open(f"{OUT}/security_4662_replication.jsonl", "w")
adcs = open(f"{OUT}/security_adcs_4886_4887_4888.jsonl", "w")
pkinit = open(f"{OUT}/security_kerberos_pkinit.jsonl", "w")
tgs = open(f"{OUT}/security_tgs.jsonl", "w")
tgt = open(f"{OUT}/security_tgt_4768_4771.jsonl", "w")
expl = open(f"{OUT}/security_4648_explicit.jsonl", "w")
svc = open(f"{OUT}/security_4697_4698_services.jsonl", "w")

REPL = ("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
        "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
        "89e95b76-444d-4c62-991a-0facbeda640c")

counts = collections.Counter()
dcsync_acct = collections.Counter()
adcs_rows = collections.Counter()
tgs_rc4 = collections.Counter()
pkinit_rows = collections.Counter()
tgt_fail = collections.Counter()
expl_rows = collections.Counter()
svc_rows = collections.Counter()

def W(fh, rec):
    fh.write(json.dumps(rec) + "\n")

n = 0
for line in open(WIN):
    rec = json.loads(line)
    s = rec["_source"]; w = s.get("winlog", {}) or {}
    eid = str(w.get("event_id")); ed = w.get("event_data") or {}
    host = w.get("computer_name"); ts = s.get("@timestamp")
    counts[eid] += 1
    if eid == "4662":
        props = json.dumps(ed.get("Properties", "")) + json.dumps(ed.get("ObjectName", ""))
        objtype = ed.get("ObjectType", "")
        if any(r in props for r in REPL) or objtype in ("domainDNS", "SecretObject") and "Replicat" in json.dumps(ed):
            W(dcsync, rec)
            dcsync_acct[(ed.get("SubjectUserName"), ed.get("SubjectDomainName"), ed.get("ObjectType"), ed.get("ObjectName"))] += 1
        elif any(r in json.dumps(ed) for r in REPL):
            W(dcsync, rec)
            dcsync_acct[(ed.get("SubjectUserName"), ed.get("SubjectDomainName"), ed.get("ObjectType"), ed.get("ObjectName"))] += 1
    elif eid in ("4886", "4887", "4888"):
        W(adcs, rec)
        adcs_rows[(ts, eid, ed.get("Requester"), ed.get("CertificateTemplate"), ed.get("Subject"), ed.get("SerialNumber"), ed.get("Disposition"))] += 1
    elif eid in ("4768", "4771"):
        pa = str(ed.get("PreAuthType"))
        if pa == "16" or "certificate" in json.dumps(ed).lower() and pa not in ("", "None"):
            W(pkinit, rec)
            pkinit_rows[(ts, eid, ed.get("TargetUserName"), pa, ed.get("Status"), s.get("source", {}).get("ip"))] += 1
        if eid == "4768":
            W(tgt, rec)
            if ed.get("Status") != "0x0":
                tgt_fail[(ed.get("TargetUserName"), ed.get("Status"), s.get("source", {}).get("ip"))] += 1
        else:
            tgt_fail[(ed.get("TargetUserName"), ed.get("Status"), s.get("source", {}).get("ip"))] += 1
    elif eid == "4769":
        W(tgs, rec)
        if str(ed.get("TicketEncryptionType")) == "0x17":
            tgs_rc4[(ed.get("TargetUserName"), ed.get("ServiceName"), ed.get("Status"), s.get("source", {}).get("ip"))] += 1
    elif eid == "4648":
        W(expl, rec)
        expl_rows[(ts, ed.get("SubjectUserName"), ed.get("TargetUserName"), ed.get("TargetServerName"), ed.get("ProcessName"))] += 1
    elif eid in ("4697", "4698", "4699", "7045"):
        W(svc, rec)
        svc_rows[(ts, eid, host, ed.get("ServiceName") or ed.get("TaskName"))] += 1
    n += 1

for fh in (dcsync, adcs, pkinit, tgs, tgt, expl, svc):
    fh.close()

with open(f"{OUT}/security_pass_summary.txt", "w") as o:
    o.write(f"total scanned: {n}\n\n== event id counts ==\n")
    for k, v in counts.most_common():
        o.write(f"{v:9d} {k}\n")
    o.write("\n== 4662 replication subjects ==\n")
    for k, v in dcsync_acct.most_common():
        o.write(f"{v:6d} {k}\n")
    o.write("\n== ADCS 4886/4887/4888 ==\n")
    for k, v in sorted(adcs_rows.items(), key=lambda x: str(x[0][0])):
        o.write(f"{v:4d} {k}\n")
    o.write("\n== PKINIT (PreAuthType 16) ==\n")
    for k, v in sorted(pkinit_rows.items(), key=lambda x: str(x[0][0])):
        o.write(f"{v:4d} {k}\n")
    o.write("\n== TGS RC4 (0x17) requests ==\n")
    for k, v in tgs_rc4.most_common(80):
        o.write(f"{v:6d} {k}\n")
    o.write("\n== TGT/4771 failures ==\n")
    for k, v in tgt_fail.most_common(80):
        o.write(f"{v:6d} {k}\n")
    o.write("\n== 4648 explicit creds ==\n")
    for k, v in sorted(expl_rows.items(), key=lambda x: str(x[0][0])):
        o.write(f"{v:4d} {k}\n")
    o.write("\n== 4697/4698/4699/7045 services/tasks ==\n")
    for k, v in sorted(svc_rows.items(), key=lambda x: str(x[0][0])):
        o.write(f"{v:4d} {k}\n")
print("done")
