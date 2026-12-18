# Environment

Dataset root: `/root/mcp-server-elasticsearch/air-ds-2026-001-artex-mizan-chain`

| Folder | Local path | Status | What is inside |
|---|---|---|---|
| Azure Logs | [`Azure Logs/`](../Azure%20Logs/) | Present (25 GB) | Endpoint, identity, cloud, portal and network logs exported from Microsoft Sentinel, Defender XDR, Entra ID, Microsoft 365 and Azure |
| ELK Logs | [`ELK Logs/`](../ELK%20Logs/) | Present (68 GB) | The same environment as Elastic parsed it, as NDJSON, one file per data stream |
| Network Logs & PCAPs | `Network Logs & PCAPs/` | **Not downloaded** | Packet capture from all 15 machines, with Zeek logs and Suricata alerts for each capture |
| Memory Dumps | `Memory Dumps/` | **Not downloaded** | Full physical memory from the 11 Windows machines, and process memory from the four Linux machines |
| Forensics Image | `Forensics Image/` | **Not downloaded** | The operating system disk of each of the 15 machines |
| Forensics Triage | [`Forensics Triage/`](../Forensics%20Triage/) | Present (7.4 GB) | A triage collection from each of the 15 machines, for the key artefacts without a whole disk |

The three missing folders are part of the full dataset but were not fetched locally; the download script only pulls `ELK Logs/**`. Full dataset: <https://huggingface.co/datasets/r3nzsec/air-ds-2026-001-artex-mizan-chain>.

## Key data paths

| Item | Path | Notes |
|---|---|---|
| ELK event records | [`ELK Logs/ELASTIC-LIVE-20261207/events/`](../ELK%20Logs/ELASTIC-LIVE-20261207/events/) | 47 decompressed `.ndjson` files (one per data stream); the restore source |
| ELK compressed originals | [`ELK Logs/gz_files/`](../ELK%20Logs/gz_files/) | 48 `.ndjson.gz` files (47 event streams + `security-alerts`); hash-verified against the manifest |
| ELK manifest | [`ELK Logs/ELASTIC-LIVE-20261207/manifest.json`](../ELK%20Logs/ELASTIC-LIVE-20261207/manifest.json) | Stream names, document counts, SHA-256 hashes |
| ELK collection metadata | [`ELK Logs/ELASTIC-LIVE-20261207/`](../ELK%20Logs/ELASTIC-LIVE-20261207/) | `progress.json`, `source-inventory.json`, `security-alerts.ndjson` |
| Azure log sources | [`Azure Logs/`](../Azure%20Logs/) | See [`Azure Logs/README.md`](../Azure%20Logs/README.md) for the per-folder breakdown |
| Forensics triage archives | [`Forensics Triage/`](../Forensics%20Triage/) | 20 ZIPs covering 15 machines (KAPE/triage + metadata) |

## Restore working artefacts

| Item | Path |
|---|---|
| Dataset discovery summary | [`restore/discovery_dataset.json`](../restore/discovery_dataset.json) |
| Elasticsearch/Kibana evidence | [`restore/evidence/`](../restore/evidence/) |
| Sampled source documents | [`restore/samples/`](../restore/samples/) |
| Task plan | [`task_plan.md`](../task_plan.md) |
| Findings | [`findings.md`](../findings.md) |
| Progress log | [`progress.md`](../progress.md) |

## Notes

- `events/` contains decompressed `.ndjson` only; the matching `.ndjson.gz` originals are in `gz_files/`. The restore loader can read either, but the planning files describe the compressed stream as the ingestion source.
- All paths above are relative to the dataset root and are clickable from this file.
