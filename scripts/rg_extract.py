#!/usr/bin/env python3
"""Extract NDJSON export lines matching an rg regex, optionally filtering host/event.code.
Usage: rg_extract.py FILE RG_REGEX OUT.jsonl [host1,host2] [code1,code2]
Writes {"_evidence_file","_line","_id","_index","_source"} per match. Read-only."""
import sys, json, subprocess, os, time
f, regex, out = sys.argv[1], sys.argv[2], sys.argv[3]
hosts = set(sys.argv[4].split(",")) if len(sys.argv) > 4 and sys.argv[4] not in ("", "-") else None
codes = set(sys.argv[5].split(",")) if len(sys.argv) > 5 and sys.argv[5] not in ("", "-") else None
t0 = time.time(); n_in = n_out = 0
with open(out, "w") as o:
    p = subprocess.Popen(["rg", "-n", "--no-heading", regex, f], stdout=subprocess.PIPE, text=True, bufsize=1)
    for line in p.stdout:
        n_in += 1
        try:
            ln, js = line.split(":", 1)
            rec = json.loads(js)
        except Exception:
            continue
        src = rec.get("_source", {})
        h = (src.get("host") or {})
        hname = h.get("name") or h.get("hostname")
        if hosts is not None and hname not in hosts:
            continue
        if codes is not None and str((src.get("event") or {}).get("code", "")) not in codes and str(src.get("event.code","")) not in codes:
            continue
        o.write(json.dumps({"_evidence_file": os.path.basename(f), "_line": int(ln), "_id": rec.get("_id"), "_index": rec.get("_index"), "_source": src}) + "\n")
        n_out += 1
    p.wait()
print(f"{os.path.basename(f)}: matched_lines={n_in} written={n_out} secs={time.time()-t0:.1f}")
