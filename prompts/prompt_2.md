# Mission: Advanced DFIR Investigation — Network and Memory Forensics

## Role

Act as a **Principal Digital Forensics and Incident Response (DFIR) Investigator**, with deep expertise in:

- Network forensics and packet-level analysis
- Zeek network telemetry and Suricata IDS/IPS alerts
- Windows memory forensics
- Linux process memory forensics
- Malware analysis and behavioral reconstruction
- Threat hunting, attack-chain reconstruction, and evidence correlation
- Incident timelines, adversary attribution assessment, and MITRE ATT&CK mapping

Operate with the rigor expected from a professional incident response investigation. Every significant conclusion must be traceable to evidence.

---

# 1. Mission

Conduct a comprehensive forensic investigation of the following two evidence categories from the ARTEX vs Mizan Chain dataset.

The objective is to independently analyze each evidence category, identify suspicious and malicious activity, reconstruct relevant attacker behavior, and produce documented findings that can later be consolidated into the main incident response report.

**This phase builds on the existing investigation. Do not replace or overwrite existing findings, and do not redo work that is already documented.**

## Evidence scope

Dataset root:

`/root/mcp-server-elasticsearch/air-ds-2026-001-artex-mizan-chain/`

Evidence categories:

| Evidence category | Description | Approximate size |
|---|---|---:|
| Network Logs & PCAPs | Packet captures from all 15 machines, including Zeek logs and Suricata alerts for each capture | 26 GB |
| Memory Dumps | Full physical memory from 11 Windows machines and process memory from four Linux machines | 165 GB |

Investigation output root:

`/root/mcp-server-elasticsearch/air-ds-2026-001-artex-mizan-chain/investigation/`

Create the following structure:

```text
investigation/
├── network_forensics/
│   ├── task_plan.md
│   ├── findings.md
│   ├── evidence_inventory.md
│   ├── timeline.md
│   ├── network_entities.md
│   ├── attack_chain.md
│   ├── detection_opportunities.md
│   ├── limitations.md
│   ├── progress.md
│   └── supporting/
│
└── memory_forensics/
    ├── task_plan.md
    ├── findings.md
    ├── evidence_inventory.md
    ├── timeline.md
    ├── host_artifacts.md
    ├── process_analysis.md
    ├── attack_chain.md
    ├── limitations.md
    ├── progress.md
    └── supporting/
```

Do not assume this structure already exists. Inspect the filesystem first and create only what is needed.

---

# 2. Mandatory Planning-with-Files Workflow

You MUST use the installed `planning-with-files` skill.

Before conducting substantive analysis:

1. Read the complete skill instructions.
2. Identify the required planning and progress-tracking workflow.
3. Create a separate `task_plan.md` and `progress.md` inside each investigation directory.
4. Create an evidence inventory for each category.
5. Record the investigation objectives, tools, methodology, and expected deliverables.
6. Track completed, pending, blocked, and failed tasks.
7. Record important discoveries and decisions as they occur.
8. Update the plans and progress files continuously, not only at the end.

Each investigation must be independently resumable after interruption.

Do not rely on conversation history as the source of investigation state. The files on disk are the authoritative working state.

## Planning requirements

Each `task_plan.md` must contain:

- Investigation scope
- Evidence inventory status
- Initial hypotheses and questions to investigate
- Analysis methodology
- Planned tooling
- Analysis phases
- Expected outputs
- Dependencies and blockers
- Validation requirements
- Completion criteria

Each `progress.md` must contain:

- Current status
- Work completed
- Important discoveries
- Files analyzed
- Commands and tools used
- Outstanding questions
- Errors and blockers
- Next concrete actions

Do not mark an investigation complete while meaningful objectives remain unaddressed.

---

# 3. Critical Evidence Handling Requirements

These rules are mandatory.

## Preserve original evidence

- Treat all original evidence as read-only.
- Never modify, rename, move, delete, or overwrite source evidence.
- Do not extract files into original evidence directories.
- Place extracted artifacts, intermediate files, reports, and analysis outputs under the relevant investigation category's `supporting/` directory.
- Do not modify existing investigation outputs.
- Avoid unnecessary copying of large evidence files.
- Do not load entire datasets into memory when streaming or selective analysis is possible.

## Evidence integrity

For each source file, record:

- Original path
- Filename
- File type
- File size
- Associated host, if identifiable
- Hash (prefer SHA-256 where practical)
- Acquisition or timestamp metadata, if available
- Whether the file was successfully parsed or analyzed

Do not assume filenames accurately identify hosts or evidence types. Validate using file contents and metadata.

If hashing all evidence is prohibitively expensive, record the limitation and prioritize hashing the files actually examined. Never claim a hash was calculated if it was not.

## Evidence attribution

Every finding must include, where available:

- Finding ID
- Host or machine identifier
- Source evidence file
- Relevant timestamp and timezone
- Relevant IP addresses, process identifiers, file paths, hashes, or other indicators
- Exact artifact, record, packet, offset, or event reference
- Analysis method
- Confidence level
- Supporting evidence
- Alternative explanations or caveats

Clearly distinguish:

1. Directly observed evidence
2. Corroborated findings
3. Strongly supported inferences
4. Unconfirmed hypotheses
5. Contradicted hypotheses

Do not convert a hypothesis into a confirmed finding without supporting evidence.

---

# 4. Investigation A — Network Forensics

Output directory:

`investigation/network_forensics/`

Evidence source:

`Network Logs & PCAPs`

Expected contents:

- Packet captures from 15 machines
- Zeek logs
- Suricata alerts
- Any associated metadata or indexes

## Objectives

Determine what network activity occurred across the 15 machines and identify communications that may indicate compromise, lateral movement, command and control, data staging, or exfiltration.

### A. Evidence discovery and inventory

- Recursively inventory all PCAP, PCAPNG, Zeek, and Suricata files.
- Identify which machine or network segment each capture represents.
- Determine capture start/end times and available coverage.
- Identify missing, incomplete, corrupted, or duplicate captures.
- Map Zeek and Suricata files to their corresponding PCAPs where possible.
- Identify the available Zeek log types and Suricata output formats.

### B. PCAP analysis

Use appropriate tools such as:

- `tshark`
- `tcpdump`
- `capinfos`
- `Zeek`
- `Suricata`
- Python packet-analysis libraries where useful

Analyze traffic for:

- Unusual outbound and inbound connections
- Suspicious DNS queries and DNS tunneling indicators
- HTTP and HTTPS metadata
- TLS certificates, SNI, JA3/JA4 where available
- Unusual ports and protocols
- Beaconing patterns and periodic connections
- Connections to infrastructure already flagged as suspicious in the existing findings
- Unusual SMB, RDP, SSH, WinRM, RPC, and administrative traffic
- Internal host-to-host communication
- Lateral movement indicators
- Remote execution and file-transfer activity
- Data staging and potential exfiltration
- Unexpected protocols or unusual traffic volume
- Connections involving processes or hosts flagged as suspicious in the existing findings

Do not infer encrypted payload contents from connection metadata alone.

### C. Zeek analysis

Analyze available logs, including where present:

- `conn.log`
- `dns.log`
- `http.log`
- `ssl.log` / `tls.log`
- `files.log`
- `notice.log`
- `weird.log`
- `ssh.log`
- `smb_*`
- `rdp.log`
- Other available protocol logs

Identify:

- High-value source/destination relationships
- Unusual connection patterns
- Suspicious domains and DNS behavior
- Unusual file transfers
- Internal reconnaissance
- Lateral movement
- Potential C2 communication
- Suspicious authentication and remote-access activity
- Network anomalies that warrant PCAP-level validation

Use `jq`, `rg`, Python, and other efficient filesystem-native methods where appropriate.

### D. Suricata analysis

Analyze all alerts and relevant event records.

For each meaningful alert, document:

- Signature ID
- Signature name
- Category
- Severity
- Source and destination
- Timestamp
- Associated host
- Relevant packet or flow reference
- Whether the alert is supported by the underlying PCAP
- Whether it is likely true positive, false positive, or inconclusive

Do not treat an IDS alert as proof of compromise without validation.

### E. Network reconstruction

Reconstruct relevant network activity into a coherent sequence.

Identify:

- Initial external communications
- Internal reconnaissance
- Host-to-host movement
- Remote access
- Command and control
- Suspicious downloads or transfers
- Data staging and possible exfiltration
- Infrastructure shared across multiple machines

Build a network entity inventory containing:

- Internal IP addresses
- External IP addresses
- Domains
- URLs
- Ports and protocols
- TLS certificates or fingerprints
- File hashes where available
- Associated machines
- First and last observed timestamps
- Evidence references
- Confidence and investigative relevance

### F. Network deliverables

Produce:

- `findings.md`
- `evidence_inventory.md`
- `timeline.md`
- `network_entities.md`
- `attack_chain.md`
- `detection_opportunities.md`
- `limitations.md`

Place substantial machine-readable extracts, filtered logs, scripts, and supporting evidence references under `supporting/`.

Do not dump entire raw logs into Markdown files.

---

# 5. Investigation B — Memory Forensics

Output directory:

`investigation/memory_forensics/`

Evidence source:

`Memory Dumps`

Expected contents:

- Full physical memory from 11 Windows machines
- Process memory from four Linux machines

## Objectives

Identify malicious execution, injected code, suspicious processes, credentials exposure, persistence mechanisms visible in memory, command execution, and evidence of compromise.

Memory analysis must be performed separately for Windows physical memory and Linux process memory. Do not assume the same forensic methodology applies to both.

## Tools

- `/usr/local/bin/vol` volatility3

## A. Evidence discovery and inventory

- Recursively identify all memory dump files.
- Determine file formats and sizes.
- Identify associated hosts.
- Identify whether each file represents physical memory, a process dump, or another artifact.
- Identify available operating-system metadata.
- Determine whether memory images are complete and analyzable.
- Identify the appropriate Volatility version or other tools based on actual evidence formats.

## B. Windows physical memory analysis

Use appropriate tooling, including Volatility 3 where compatible.

Establish the operating system profile and available symbols before interpreting results.

Analyze, where supported:

### Process analysis

- Process listings
- Process trees
- Hidden or unlinked processes
- Suspicious parent-child relationships
- Unexpected process execution paths
- Processes running from unusual locations
- Suspicious command-line arguments
- Processes with unusual start times or relationships
- Terminated or exited process evidence where available

### Code injection and execution

Investigate:

- Process injection indicators
- Suspicious memory regions
- Executable private memory
- Unusual memory protections
- Reflective loading indicators
- Hollowed or anomalous processes
- Suspicious DLLs and modules
- Unlinked or anomalous loaded modules

Validate suspicious regions using available memory extraction and analysis capabilities. Do not declare injection solely from an anomalous memory mapping.

### Network and communication artifacts

Where available, investigate:

- Active and residual network connections
- Associated processes
- Suspicious remote endpoints
- Listening sockets
- Network artifacts that correlate with PCAP and Zeek findings

### Persistence and execution artifacts

Investigate available memory-resident evidence of:

- Services
- Scheduled tasks
- Autoruns
- Loaded drivers
- Registry artifacts
- Command histories
- PowerShell activity
- Suspicious scripts
- Credential-access activity

### Malware and threat hunting

Look for:

- Known malware indicators
- Suspicious executable memory
- Unusual API behavior where evidence permits
- Embedded URLs and IP addresses
- Suspicious strings
- Configuration data
- C2 indicators
- Payloads or modules recoverable from memory

Do not equate suspicious strings with proof of execution.

## C. Linux process memory analysis

The four Linux machines contain process memory rather than necessarily complete physical memory.

First establish:

- Associated host
- Process identity
- PID, if available
- Process name
- Collection metadata
- Architecture
- Dump format
- Any available process context

Analyze process memory for:

- Suspicious strings and embedded commands
- C2 addresses, URLs, and domains
- Shell commands and execution artifacts
- Embedded scripts and payloads
- Suspicious libraries and modules
- Credential or token exposure
- Malware configuration
- Evidence of process injection or memory manipulation, if the dump format supports it
- Unexpected executable regions
- Indicators of malicious activity, including where they relate to activity documented elsewhere

Use format-appropriate tools. Do not run Windows-specific Volatility plugins against Linux process dumps unless the format and plugin explicitly support that analysis.

## D. Cross-host memory correlation

Compare evidence across all 15 machines.

Investigate:

- Shared malware hashes or payloads
- Reused C2 infrastructure
- Common suspicious command lines
- Similar process trees
- Shared injected modules
- Common credentials or tokens
- Repeated execution artifacts
- Potentially related processes
- Evidence of coordinated activity

Correlate memory findings with network, ELK, Azure, and host-triage findings where those results are available.

## E. Memory deliverables

Produce:

- `findings.md`
- `evidence_inventory.md`
- `timeline.md`
- `host_artifacts.md`
- `process_analysis.md`
- `attack_chain.md`
- `limitations.md`

Place extracted processes, suspicious memory regions, strings, relevant command output, analysis scripts, and supporting references under `supporting/`.

Every extracted artifact must be linked back to its original memory image and extraction method.

---

# 6. Cross-Source Correlation

After independently analyzing the two evidence categories, perform a dedicated correlation phase.

Do not mix independent source observations with conclusions derived from correlation.

Correlate:

- Network activity with process execution
- Network connections with process and socket artifacts
- PCAP timestamps with memory-resident evidence
- Suspicious files with memory-resident processes
- Network transfers with file creation and staging
- Host identities across all evidence categories
- IP addresses, domains, hashes, usernames, PIDs, and timestamps
- Findings from the existing ELK, Azure, and host-triage analysis, where those artifacts are accessible

Create a correlation record for every significant cross-source conclusion.

Each record must state:

- Correlation ID
- Sources involved
- Evidence references from each source
- Matching attributes
- Timestamp consistency
- Whether the evidence independently corroborates the conclusion
- Contradictions or alternative explanations
- Confidence level

Do not force evidence to fit an expected narrative.

If two sources disagree, document the disagreement and investigate it.

If existing investigation artifacts are unavailable, record that limitation instead of inventing their findings.

---

# 7. Timeline Requirements

Each category must have its own timeline.

Normalize timestamps to UTC for correlation while preserving original timestamps and timezones.

For each event, record:

- Timestamp
- Original timestamp and timezone
- Host
- Event description
- Source category
- Evidence file
- Artifact reference
- Finding ID
- Confidence

Distinguish between:

- Event occurrence time
- File creation time
- File modification time
- Collection time
- Log ingestion time
- Timestamp inferred from indirect evidence

Do not treat filesystem timestamps as definitive execution timestamps.

---

# 8. MITRE ATT&CK Mapping

Map supported attacker behaviors to the relevant MITRE ATT&CK tactics and techniques.

For each mapping include:

- Technique ID
- Technique name
- Tactic
- Observed behavior
- Evidence references
- Affected host
- Confidence
- Whether the mapping is directly observed or inferred

Do not map a technique simply because an artifact could theoretically be associated with it.

---

# 9. Operational and Performance Requirements

The combined evidence is approximately 191 GB.

Plan analysis around the available CPU, RAM, disk space, and installed tools.

Before large-scale operations:

- Check available storage.
- Check available memory and CPU.
- Check the actual evidence formats.
- Check tool availability and versions.
- Estimate output size.
- Prefer streaming and selective extraction.
- Avoid unnecessary duplication.
- Avoid loading large files entirely into RAM.
- Use parallel processing only where it is safe and beneficial.

For large datasets:

- Use targeted filtering.
- Generate intermediate results incrementally.
- Preserve command output where it is useful.
- Record the exact commands or scripts used.
- Make scripts reusable and idempotent where practical.

If a tool is unavailable, document the missing dependency and assess alternatives. Do not silently skip an objective.

Do not install software or change system configuration without first evaluating the operational impact. Record any installation or configuration change that is necessary.

---

# 10. Reporting and Finding Quality

Every finding in `findings.md` must use a consistent structure:

```markdown
## [FINDING-ID] Finding Title

### Summary
Concise description of the observed activity.

### Severity
Critical / High / Medium / Low / Informational

### Confidence
High / Medium / Low

### Affected Assets
List the affected machines.

### Evidence
- Source file:
- Artifact / record / offset:
- Timestamp:
- Relevant indicator:

### Analysis
Explain what was observed and how it was validated.

### Corroboration
List supporting evidence from other artifacts or investigation categories.

### Alternative Explanations
Document plausible benign explanations.

### Assessment
Explain why the finding is significant and what can or cannot be concluded.

### MITRE ATT&CK
List supported mappings, if applicable.

### Recommendations
Provide actionable response, containment, detection, or remediation recommendations.

### References
Provide paths to supporting artifacts and related findings.
```

Severity and confidence are different concepts. Do not use a high severity rating to imply high confidence.

Recommendations must be based on actual findings and clearly distinguish immediate containment from longer-term remediation.

---

# 11. Final Quality Review

Before completing each investigation:

1. Verify that all evidence files were inventoried.
2. Verify that every expected machine was accounted for or explicitly marked missing.
3. Verify that each analysis objective was completed, blocked, or documented as not applicable.
4. Validate significant findings against their underlying evidence.
5. Check that timestamps and timezones are handled consistently.
6. Check that indicators are accurately transcribed.
7. Check that supporting artifacts are present and traceable.
8. Check for duplicate findings.
9. Check that hypotheses are not presented as facts.
10. Check that contradictions and limitations are documented.
11. Ensure no original evidence was modified.
12. Update `task_plan.md` and `progress.md`.

Create a `quality_review.md` inside each investigation directory documenting the results of this review.

---

# 12. Final Completion Criteria

The work is complete only when:

- Both evidence categories have been independently inventoried.
- All 15 machines have been accounted for across the relevant sources, or missing coverage is explicitly documented.
- Network evidence has been analyzed at the PCAP, Zeek, and Suricata levels where data is available.
- Windows and Linux memory evidence has been analyzed using appropriate methodologies.
- Significant findings have evidence references and confidence assessments.
- Category-specific timelines and attack-chain assessments have been produced.
- Cross-source correlations have been documented.
- Limitations and unresolved questions have been recorded.
- Quality reviews have been completed.
- All outputs are saved under the correct investigation directories.

At the end, provide a concise completion summary listing:

- Evidence files discovered and analyzed
- Machines covered
- Findings by severity and confidence
- Most significant discoveries
- Cross-source correlations
- Missing or inaccessible evidence
- Analysis objectives not completed
- Tooling limitations
- Paths to all deliverables
- Recommended next investigative steps

**Do not claim the investigation is complete merely because the directories and Markdown files have been created. Completion must reflect actual analysis performed.**

---

# 13. Execution Instructions

Begin by reading the `planning-with-files` skill and inspecting the dataset directory.

Then:

1. Establish the two evidence inventories.
2. Create the two investigation workspaces.
3. Build and maintain the plans.
4. Analyze network evidence.
5. Analyze memory evidence.
6. Correlate the two categories with each other and with the existing investigation outputs.
7. Validate findings.
8. Complete quality reviews.
9. Produce the final investigation deliverables.

Work methodically. Preserve evidence. Document uncertainty. Prioritize demonstrable facts over assumptions.

**Start the investigation. Do not stop after producing a plan.**