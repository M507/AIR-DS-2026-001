#!/usr/bin/env python3
"""Read-only ELK event stream discovery: head/tail timestamps, sample fields, host/IP pairs."""
import os, json, gzip, glob, collections, sys
ROOT = "/root/mcp-server-elasticsearch/air-ds-2026-001-artex-mizan-chain/ELK Logs"
EV = os.path.join(ROOT, "ELASTIC-LIVE-20261207", "events")
MAN = json.load(open(os.path.join(ROOT, "ELASTIC-LIVE-20261207", "manifest.json")))
streams = MAN["streams"]

def flat(d, prefix=""):
    out = {}
    if isinstance(d, dict):
        for k, v in d.items():
            p = f"{prefix}.{k}" if prefix else k
            if isinstance(v, dict):
                out.update(flat(v, p))
            else:
                out[p] = type(v).__name__
    return out

def get(d, path):
    cur = d
    for p in path.split("."):
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return None
    return cur

result = {}
for sname, meta in sorted(streams.items()):
    path = os.path.join(EV, sname + ".ndjson")
    if not os.path.exists(path):
        result[sname] = {"missing_file": True, "docs": meta["docs"]}
        continue
    size = os.path.getsize(path)
    fields = {}
    hosts = collections.Counter()
    ips = collections.Counter()
    dates = collections.Counter()
    datasets = collections.Counter()
    head_ts = tail_ts = None
    first_line = None
    n = 0
    # head sample (up to 200 lines)
    with open(path, "r", errors="replace") as f:
        for line in f:
            n += 1
            if n <= 200:
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                if first_line is None:
                    first_line = rec
                    head_ts = rec.get("_source", {}).get("@timestamp")
                src = rec.get("_source", {})
                for k, t in flat(src).items():
                    fields[k] = t
                hn = get(src, "host.name") or get(src, "host.hostname")
                if hn: hosts[str(hn)] += 1
                for key in ("host.ip",):
                    v = get(src, key)
                    if isinstance(v, list):
                        for x in v: ips[str(x)] += 1
                    elif v: ips[str(v)] += 1
                ds = get(src, "data_stream.dataset")
                if ds: datasets[str(ds)] += 1
            else:
                break
    # tail: read last 64KB, parse last line
    with open(path, "rb") as f:
        f.seek(max(0, size - 65536))
        chunk = f.read().decode("utf-8", errors="replace")
    for line in reversed(chunk.splitlines()):
        if line.strip():
            try:
                rec = json.loads(line)
                tail_ts = rec.get("_source", {}).get("@timestamp")
                break
            except Exception:
                continue
    result[sname] = {
        "docs": meta["docs"], "expected": meta.get("expected"), "sha256": meta.get("sha256"),
        "bytes": size, "head_line_ts": head_ts, "tail_line_ts": tail_ts,
        "fields": fields, "hosts_sample": dict(hosts), "host_ips_sample": dict(ips),
        "datasets_sample": dict(datasets),
    }
    print(f"{sname}: docs={meta['docs']} size={size} head={head_ts} tail={tail_ts} fields={len(fields)} hosts={list(hosts)[:6]}", flush=True)

json.dump(result, open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "derived", "discovery.json"), "w"), indent=1)
print("WROTE discovery.json")
