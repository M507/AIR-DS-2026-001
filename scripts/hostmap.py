import os, json, glob, collections
EV="/root/mcp-server-elasticsearch/air-ds-2026-001-artex-mizan-chain/ELK Logs/ELASTIC-LIVE-20261207/events"
m=collections.defaultdict(collections.Counter)
for p in glob.glob(EV+"/*.ndjson"):
    with open(p, errors="replace") as f:
        for i,line in enumerate(f):
            if i>=600: break
            try: s=json.loads(line)["_source"]
            except: continue
            h=s.get("host") or {}
            name=h.get("name") or h.get("hostname")
            ips=h.get("ip")
            if isinstance(ips,str): ips=[ips]
            for ip in ips or []:
                if isinstance(ip,str) and not ip.startswith("fe80") and not ip.startswith("172."):
                    m[ip][str(name)]+=1
for ip,c in sorted(m.items()):
    print(ip, c.most_common(3))
