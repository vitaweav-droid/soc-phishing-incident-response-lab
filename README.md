# SOC Phishing Incident Response Lab

A controlled SOC / Incident Response lab that documents an end-to-end investigation of a simulated Microsoft 365 phishing incident progressing from user interaction to suspicious endpoint execution and Registry-based persistence.

> **Lab integrity note:** This repository is based on synthetic evidence created for training. It demonstrates investigation methodology, detection logic, and incident-response documentation. It is not presented as production incident experience.

## Case Overview

| Field | Value |
|---|---|
| Case ID | `SOC-LAB-PHISH-001` |
| Incident type | Phishing / suspected endpoint compromise |
| Severity | High |
| Status | Contained - escalated to N2 / Incident Response |
| Environment | Controlled Windows SOC simulation |

## Scenario

A user receives a Microsoft 365-themed phishing email and opens the HTML attachment `Microsoft365_Update.html`.

The supplied telemetry shows the following sequence:

```text
Phishing email
    ↓
User opens malicious HTML attachment
    ↓
mshta.exe
    ↓
powershell.exe
    ↓
Hidden / encoded PowerShell
    ↓
Outbound connection
    ↓
update.ps1 created and executed
    ↓
Registry Run persistence
```

## Investigation Workflow

```text
Alert qualification
    ↓
Verdict and severity
    ↓
IOC / behavior extraction
    ↓
Timeline reconstruction
    ↓
Scope assessment
    ↓
MITRE ATT&CK mapping
    ↓
Containment and evidence preservation
    ↓
Eradication / recovery planning
    ↓
Threat hunting
    ↓
Detection engineering
    ↓
N1 → N2 / IR escalation
```

## Key Findings

- Email authentication: `SPF fail`, `DKIM none`, `DMARC fail`.
- Lookalike sender domain: `micros0ft-security[.]com`.
- Suspicious process chain: `mshta.exe → powershell.exe`.
- PowerShell launched with hidden and encoded-command indicators.
- Outbound connection to `45.148.10[.]25:443`.
- Script created and executed: `C:\Users\Public\update.ps1`.
- Registry Run persistence observed under `HKCU`.

## Severity Assessment

The incident is rated **High** because the evidence supports malicious code execution, outbound communication, script execution, and persistence.

The supplied evidence does **not** establish lateral movement, privileged/domain compromise, ransomware, data exfiltration, multiple affected hosts, or critical-service impact. Those gaps are intentionally not inferred.

## MITRE ATT&CK Mapping

| Technique | Description |
|---|---|
| `T1566.001` | Phishing: Spearphishing Attachment |
| `T1204.002` | User Execution: Malicious File |
| `T1218.005` | System Binary Proxy Execution: Mshta |
| `T1059.001` | Command and Scripting Interpreter: PowerShell |
| `T1547.001` | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder |

`T1071.001 - Web Protocols` is intentionally not claimed from destination port `443` alone because no application-layer protocol evidence is available.

## Detection Engineering

Three experimental Sigma detections are included:

1. `mshta.exe` spawning PowerShell.
2. PowerShell with encoded-command and hidden-window indicators.
3. Registry Run / RunOnce persistence referencing PowerShell or a `.ps1` script.

These rules are **not production-ready by default**. They require SIEM field mapping, testing, tuning, and false-positive analysis in the target environment.

## Repository Structure

```text
soc-phishing-incident-response-lab/
├── 01_Evidence/
│   ├── EVIDENCE_NOTE.md
│   ├── endpoint_telemetry.csv
│   └── simulated_alert.txt
├── 02_Analysis/
│   ├── analyst_findings.md
│   ├── incident_timeline.csv
│   ├── ioc_table.csv
│   ├── mitre_mapping.csv
│   └── mitre_mapping.md
├── 03_Detection/
│   ├── README.md
│   ├── sigma_01_mshta_spawns_powershell.yml
│   ├── sigma_02_encoded_hidden_powershell.yml
│   └── sigma_03_powershell_registry_run_persistence.yml
├── 04_Response/
│   ├── hunting_plan.md
│   ├── response_plan.md
│   └── soc_ticket_fr.md
└── 05_Report/
    ├── executive_summary_fr.md
    └── incident_report.pdf
```

## What This Lab Demonstrates

- Phishing triage and incident qualification
- IOC vs. behavior/TTP separation
- Windows process-tree analysis
- PowerShell investigation
- Timeline reconstruction
- Scope determination
- MITRE ATT&CK mapping
- Evidence-preservation planning
- Containment / eradication / recovery reasoning
- Threat-hunting pivots
- Sigma detection engineering
- SOC escalation and ticket writing in French
- Technical incident reporting

## Evidence and Limitations

The evidence in this repository is synthetic and intentionally limited.

Not provided or not claimed:

- Production SIEM/EDR telemetry
- Full encoded PowerShell payload
- File hashes
- Packet capture
- Identity-provider logs
- Confirmed credential theft
- Lateral movement
- Data exfiltration
- Ransomware activity

This boundary is preserved throughout the analysis to avoid unsupported conclusions.

## Main Deliverables

- [Incident timeline](02_Analysis/incident_timeline.csv)
- [IOC table](02_Analysis/ioc_table.csv)
- [MITRE ATT&CK mapping](02_Analysis/mitre_mapping.md)
- [SOC N1 → N2 escalation ticket](04_Response/soc_ticket_fr.md)
- [Response plan](04_Response/response_plan.md)
- [Threat-hunting plan](04_Response/hunting_plan.md)
- [Sigma detection rules](03_Detection/)
- [Incident Response Report](05_Report/incident_report.pdf)

## Interview Summary (FR)

> J'ai réalisé un laboratoire SOC simulé portant sur un incident de phishing ayant conduit à une chaîne `mshta.exe → PowerShell`, une communication sortante et un mécanisme de persistance via une clé Registry Run. J'ai reconstruit la chronologie, défini le périmètre confirmé, mappé les comportements avec MITRE ATT&CK, préparé le plan de réponse et de threat hunting, puis développé trois règles Sigma expérimentales. Le cas est explicitement présenté comme une simulation et non comme une expérience de production.

## Next Step

The next lab in this series focuses on **Windows endpoint compromise investigation using Windows Event Logs and Sysmon**, with deeper correlation, authentication analysis, persistence investigation, and host scoping.
