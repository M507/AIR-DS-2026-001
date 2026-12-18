#!/usr/bin/env python3
"""Extract all Azure Run Command / CustomScript script-block executions (4104) from the
PowerShell operational window, to determine what each host actually did.

Read-only. Writes evidence/runcommand_scripts.jsonl and a summary.
"""
import json, re, collections, sys

SRC = "derived/window/logs-windows.powershell_operational-mizan.window.jsonl"
OUT = "evidence/runcommand_scripts.jsonl"
SUM = "evidence/runcommand_scripts.summary.txt"

# scripts delivered by RunCommand land in C:\Packages\Plugins\...\Downloads\scriptNN.ps1 or job.ps1
PATH_RE = re.compile(r"(script\d+\.ps1|job\.ps1|Script_[A-Za-z0-9_\-]+_\d+\.ps1)", re.I)

def main():
    seen = set()
    rows = []
    total = 0
    for line in open(SRC):
        total += 1
        try:
            rec = json.loads(line)
            s = rec["_source"]
        except Exception:
            continue
        w = s.get("winlog", {}) or {}
        if str(w.get("event_id")) != "4104":
            continue
        e = w.get("event_data", {}) or {}
        txt = (e.get("ScriptBlockText") or e.get("script_block_text")
               or (s.get("powershell", {}) or {}).get("file", {}).get("script_block_text")
               or "")
        if not txt:
            msg = s.get("message", "") or ""
            m2 = re.search(r"Creating Scriptblock text \(\d+ of \d+\):\s*\n(.*?)(?:\n\nScriptBlock ID:|\Z)", msg, re.S)
            txt = m2.group(1) if m2 else msg
        fpath = (s.get("file", {}) or {}).get("path", "") or ""
        if "RunCommand" not in fpath and "CustomScript" not in fpath and "Downloads" not in fpath:
            continue
        m = PATH_RE.search(fpath)
        name = m.group(1) if m else fpath.split("\\")[-1]
        host = (s.get("host", {}) or {}).get("name")
        ts = s.get("@timestamp")
        key = (host, name, ts, txt[:80])
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "_evidence_file": rec.get("_evidence_file"),
            "_line": rec.get("_line"),
            "_id": rec.get("_id"),
            "ts": ts,
            "host": host,
            "script": name,
            "path": fpath,
            "len": len(txt),
            "text": txt,
        })
    rows.sort(key=lambda r: (str(r["ts"]), r["host"] or "", r["script"] or ""))
    with open(OUT, "w") as o:
        for r in rows:
            o.write(json.dumps(r) + "\n")

    with open(SUM, "w") as o:
        o.write(f"RunCommand/CustomScript 4104 blocks in window: {len(rows)} (scanned {total})\n\n")
        o.write("== scripts by host ==\n")
        c = collections.defaultdict(set)
        for r in rows:
            c[r["host"]].add(r["script"])
        for h in sorted(c, key=lambda x: str(x)):
            o.write(f"{h}: {sorted(c[h])}\n")
        o.write("\n== distinct scripts ==\n")
        alls = collections.Counter(r["script"] for r in rows)
        for k, v in sorted(alls.items()):
            o.write(f"{v:4d} {k}\n")
    print(f"wrote {OUT} ({len(rows)} rows); {SUM}")

if __name__ == "__main__":
    main()
