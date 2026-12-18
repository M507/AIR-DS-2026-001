#!/usr/bin/env python3
"""Extract Microsoft Defender for Endpoint (MDE) detections from the ELK export.

Read-only. Writes evidence/mde_detections.jsonl (one JSON per unique detection event)
and evidence/mde_detections.summary.txt.

Window filter is applied on the *event* time (event.created / process.start), NOT the
ingestion @timestamp (which is 2026-12-07T12:xx for the MDE feed).
"""
import json, sys, collections, os

SRC = "ELASTIC-LIVE-20261207/events/logs-microsoft_defender_endpoint.log-mizan.ndjson"
OUT = "investigation/evidence/mde_detections.jsonl"
SUM = "investigation/evidence/mde_detections.summary.txt"
WIN_LO, WIN_HI = "2026-12-06T18:00", "2026-12-07T04:00"

def evtime(s):
    e = s.get("event", {}) or {}
    for k in ("created", "start"):
        v = e.get(k)
        if v:
            return v
    return s.get("@timestamp")

def main():
    seen = {}
    total = 0
    for line in open(SRC):
        total += 1
        try:
            s = json.loads(line)["_source"]
        except Exception:
            continue
        t = evtime(s)
        if not (t and WIN_LO <= t <= WIN_HI):
            continue
        eid = (s.get("event", {}) or {}).get("id") or (s.get("process", {}) or {}).get("entity_id")
        mde = (s.get("microsoft", {}) or {}).get("defender_endpoint", {}) or {}
        ev = mde.get("evidence", {}) or {}
        rec = {
            "_id": json.loads(line).get("_id"),
            "event_time": t,
            "event_created": (s.get("event", {}) or {}).get("created"),
            "host": (s.get("host", {}) or {}).get("name"),
            "message": s.get("message"),
            "severity": (s.get("event", {}) or {}).get("severity"),
            "detectionStatus": ev.get("detectionStatus"),
            "entityType": ev.get("entityType"),
            "action": ev.get("action"),
            "accountName": ev.get("accountName"),
            "domainName": ev.get("domainName"),
            "process_name": (s.get("process", {}) or {}).get("name"),
            "process_cmd": (s.get("process", {}) or {}).get("command_line"),
            "process_start": (s.get("process", {}) or {}).get("start"),
            "parent_name": ((s.get("process", {}) or {}).get("parent", {}) or {}).get("name")
                           or ev.get("parentProcessFileName"),
            "file_name": (s.get("file", {}) or {}).get("name"),
            "sha256": ((s.get("file", {}) or {}).get("hash", {}) or {}).get("sha256"),
            "mitre": (mde.get("mitreTechniques") or (s.get("threat", {}) or {}).get("technique", {}).get("name")),
            "detectorId": mde.get("detectorId"),
            "incidentId": mde.get("incidentId"),
            "loggedOnUsers": mde.get("loggedOnUsers"),
            "status": mde.get("status"),
        }
        key = (eid, s.get("message"))
        if key not in seen:
            seen[key] = rec

    rows = sorted(seen.values(), key=lambda r: str(r["event_time"]))
    with open(OUT, "w") as o:
        for r in rows:
            o.write(json.dumps(r) + "\n")

    with open(SUM, "w") as o:
        o.write(f"MDE unique detections in window {WIN_LO}..{WIN_HI}: {len(rows)}\n")
        o.write(f"(scanned {total} MDE docs)\n\n")
        byh = collections.Counter(r["host"] for r in rows)
        o.write("== by host ==\n")
        for k, v in byh.most_common():
            o.write(f"{v:7d} {k}\n")
        bym = collections.Counter(r["message"] for r in rows)
        o.write("\n== by message ==\n")
        for k, v in bym.most_common():
            o.write(f"{v:7d} {k}\n")
        bys = collections.Counter((r["detectionStatus"], r["entityType"]) for r in rows)
        o.write("\n== by detectionStatus / entityType ==\n")
        for k, v in bys.most_common():
            o.write(f"{v:7d} {k}\n")
        byt = collections.Counter(tuple(r["mitre"]) if isinstance(r["mitre"], list) else (r["mitre"],) for r in rows)
        o.write("\n== by MITRE ==\n")
        for k, v in byt.most_common(30):
            o.write(f"{v:7d} {k}\n")
    print(f"wrote {OUT} ({len(rows)} unique detections); summary {SUM}")

if __name__ == "__main__":
    main()
