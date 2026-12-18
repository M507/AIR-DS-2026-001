# Findings Consolidation Matrix — AIR-DS-2026-001

Every significant finding from the existing investigation, with its original identity, evidence,
validation status and destination in the final report (`../../IR_Report.md`). Finding IDs are preserved
verbatim from `../../findings.md`.

Legend for **Validation**: DIRECT = directly observed · CORR = corroborated (≥2 sources) · INFER =
analytical inference · UNCONF = unconfirmed · CONTRA = contradicted.
Legend for **Incl.**: Y = incorporated in the report (section shown in *Dest.*).

| ID | Original title (abridged) | Source file | Related objective | Supporting evidence (report EVID) | Contradicting | Conf. | Validation | Dest. | Incl. |
|----|---------------------------|-------------|--------------------------|-----------------------------------|---------------|-------|------------|-------|-------|
| F0 | Incident framing | findings.md | 1 | C2 IP/domain; window; source set | — | High | CORR | §1,§2 | Y |
| F1 | Initial access — WAF→IIS→upload→webshell | findings.md | 2 | EVID-010..016 | — | High | CORR | §4.1 | Y |
| F2 | web01 compromise & credential theft | findings.md | 2,6 | EVID-020..024 | — | High | CORR | §4.1 | Y |
| F3 | Kubernetes compromise & first domain credential | findings.md | 3 | EVID-030..036 | — | High | CORR | §4.2 | Y |
| F4 | AD compromise — DCSync, refused/partial, ESC1 | findings.md | 4 | EVID-040..046 | — | High | CORR | §4.3 | Y |
| F5 | Azure Run Command abuse & domain hash acquisition | findings.md | 5 | EVID-050..055 | — | High | CORR | §4.4 | Y |
| F6 | ws01 credential theft & lateral movement | findings.md | 6 | EVID-060..063 | — | High | CORR | §4.5 | Y |
| F7 | Entra ID Global Administrator escalation | findings.md | 7 | EVID-070..073 | — | High | CORR | §4.6 | Y |
| F8 | Sensitive data access & exfiltration | findings.md | 8 | EVID-080..086 | — | High | CORR | §4.8 | Y |
| F9 | Detection coverage & incident timeline | findings.md | 9 | EVID-090..092 | — | High | CORR | §10,§11 | Y |
| F10 | Scope & impact summary | findings.md | 10 | EVID-010..086 (roll-up) | — | High | CORR | §3,§9 | Y |
| F11 | Evidence gaps / limitations | findings.md | 10 | EVID-100..106 | — | High | CORR | §12 | Y |
| F12 | Azure Run Command — fleet-wide playbook | findings.md | 5 | EVID-050,051,110 | — | High | CORR | §4.4 | Y |
| F13 | Microsoft Defender for Endpoint detections & (absent) blocks | findings.md | 9 | EVID-090,130..133 | — | High | CORR | §4.9,§10 | Y |
| F14 | Fleet-wide browser/DPAPI credential theft | findings.md | 6 | EVID-140..142 | — | High | CORR | §4.5 | Y |
| F15 | Attacker tool execution confirmed on-disk | findings.md | 9 | EVID-150..152 | — | High | CORR | §4.5 | Y |
| F16 | Exfil staging reconstructed from MFT/USN | findings.md | 8 | EVID-160..162 | — | High | CORR | §4.8 | Y |
| F17 | Defender detected dc01 tooling — and did not act | findings.md | 9 | EVID-170,171 | — | High | DIRECT | §10 | Y |
| F18 | Host event-log corroboration; dc01 .evtx gap | findings.md | 9 | EVID-180..182 | — | High | CORR | §4.3,§12 | Y |
| F19 | No on-host persistence; no attacker listener | findings.md | 4,6 | EVID-190,192 | — | High | CORR | §4.9,§9 | Y |
| F20 | ca01 host logs = verbatim Kerberos chain (krbtgt DCSync) | findings.md | 4 | EVID-200,201 | — | High | DIRECT+CORR | §4.3 | Y |
| F21 | fs01 Sysmon: cloudadmin ROPC, k8s pivot, share sweep | findings.md | 6 | EVID-210..213 | EVID-213a (Entra sign-in 50126) | High | **CONTRA** (ROPC validity) | §4.5,§12 | Y |
| F22 | Container-registry image poisoning (settlement-engine:1.4.0) | findings.md | 3 | EVID-220..223 | — | High | CORR | §4.2,§9 | Y |
| F23 | WAF/upload edge evidence of initial access | findings.md | 2 | EVID-010,011,230 | — | High | CORR | §4.1 | Y |
| F24 | Azure control-plane validation of Run Command | findings.md | 5 | EVID-051,240,241 | — | High | CORR | §4.4 | Y |
| F25 | Entra recon, spray/lockout, GA grants, second backdoor app | findings.md | 7 | EVID-070,072,250..253 | — | High | CORR | §4.6 | Y |
| F26 | Key Vault / Storage / M365 secret access & egress | findings.md | 8 | EVID-260..264 | — | High | CORR | §4.7,§4.8 | Y |
| F27 | Defender XDR corroboration & cloud detection posture | findings.md | 3,8 | EVID-270,271 | — | High | CORR | §4.9,§10 | Y |
| F28 | Cloud scope, impact, ATT&CK, notable negatives | findings.md | 10 | EVID-070..271 (roll-up) | — | High | CORR | §3,§8,§9 | Y |

## Notes on validation

- **F21 is the single contradiction.** The fs01 Sysmon command line (a `cloudadmin` ROPC with
  `password=Welcome1!`) is directly observed, but the Entra sign-in logs show **every** `cloudadmin`
  password-grant attempt returning `50126 (invalid credentials)`. Conclusion: intent observed, credential
  validity **CONTRADICTED**; the Entra escalation actually used `adm.r.cruz`. Preserved, not silently resolved.
- **F17 / F13** are the on-host and cloud halves of the same "detected-not-blocked" conclusion; reported
  together in §10 without duplication.
- **F0, F10, F11, F28** are framing/roll-up findings; they are distributed into overview, scope/impact, gaps
  and conclusion rather than reproduced as standalone findings.
- No finding was omitted; every ID maps to at least one report section.
