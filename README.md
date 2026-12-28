# 🛡️ Cyberion ThreatShield

### Detection Engineering & Threat Hunting

Cyberion ThreatShield is a four-week defensive cybersecurity project focused on detection engineering, hypothesis-driven threat hunting and incident investigation.

The project analyses three types of security telemetry—Linux OpenSSH authentication logs, CTU-13 network metadata and Windows Sysmon events—to identify suspicious activity, develop Sigma detection rules, investigate findings and document incident response procedures.

The work emphasizes evidence-based conclusions, MITRE ATT&CK mapping, false-positive analysis and transparent documentation of investigative limitations.

---

## Project Objectives

- Analyse heterogeneous security telemetry from Linux, network and Windows sources.
- Develop and validate Sigma detection rules.
- Identify suspicious authentication, network and endpoint behaviour.
- Conduct structured, hypothesis-driven threat hunts.
- Map detection capabilities to MITRE ATT&CK Enterprise.
- Document investigation findings through incident case reports.
- Develop practical incident response playbooks.
- Evaluate detection thresholds and false-positive scenarios.

## Telemetry Sources

| Source | Description | Investigation Focus |
|---|---|---|
| LogHub OpenSSH | Linux SSH authentication logs | Brute force, password spraying and authentication correlation |
| CTU-13 Botnet-42 (Neris) | HTTP and network metadata | Executable transfers and suspicious URL/file-type mismatches |
| Windows Sysmon | Process creation and process-access events | Suspicious process lineage and possible privilege escalation |

## Key Detection Findings

### 1. SSH Authentication Analysis

The parsed OpenSSH dataset contained:

- 197,394 failed authentication events.
- 182 successful password-authentication events.
- 1,007 unique source IPs among failed events.
- 175 source IPs meeting the configured threshold of 10 failures within five minutes.

A separate password-spraying analysis identified 70 source IPs attempting authentication against at least 10 distinct usernames within five minutes.

A failure-to-success correlation hunt examined suspicious authentication sequences.

These findings identify suspicious patterns, not confirmed account compromises.

### 2. HTTP Executable-Disguise Analysis

The CTU-13 analysis examined 786 HTTP metadata records and identified seven records where executable file metadata was associated with URLs that did not use an `.exe` extension.

Observed URL extensions included `.php`, `.gif`, `.txt` and `.jpg`.

The identified mismatches require investigation and do not independently prove that a file was malicious or executed.

### 3. Windows Process-Lineage Analysis

The Windows Sysmon sample contained seven records, including two process-creation events and five process-access events.

The observed process relationship was:

`Akagi_64.exe → Taskmgr.exe → cmd.exe`

The process chain provides investigative context for possible UAC bypass activity. The limited sample does not independently establish successful privilege escalation or process injection.

---

## Detection Engineering

The project contains **16 Sigma rules** distributed across four rule files.

| Rule family | Rules | Detection focus |
|---|---:|---|
| OpenSSH authentication | 4 | Failed authentication, brute force and failure-to-success correlation |
| SSH password spraying | 2 | Multiple usernames targeted by one source |
| CTU-13 HTTP metadata | 5 | Executable content and file metadata |
| Windows Sysmon | 5 | Process creation, lineage and process access |
| **Total** | **16** | |

The library includes three correlation-style detections:

- SSH brute-force correlation.
- SSH password-spraying correlation.
- SSH failed-authentication followed by successful authentication.

Rules include ATT&CK mappings, severity levels and false-positive considerations.

## MITRE ATT&CK Coverage

The project assesses 20 unique ATT&CK Enterprise techniques.

| Coverage status | Technique count |
|---|---:|
| Covered | 0 |
| Partially Covered | 7 |
| Not Covered | 13 |
| **Total** | **20** |

No technique is marked fully Covered because the available telemetry and validation scope do not justify that classification.

See:

- `coverage_matrix/attack_coverage_matrix.csv`
- `coverage_matrix/attack_coverage.md`
- `coverage_matrix/coverage_methodology.md`

## Threat Hunting and Incident Investigation

### Structured hunts

The repository includes:

- SSH brute-force investigation.
- SSH failure-to-success correlation hunt.
- HTTP executable-disguise investigation.
- Windows Sysmon suspicious process-lineage hunt.

### Incident case reports

- `incident_cases/CASE-001-ssh-brute-force.md`
- `incident_cases/CASE-002-ssh-failure-success.md`

### Incident response playbooks

- SSH brute-force and password-spraying response.
- Suspicious SSH authentication-success response.
- Suspicious download and process-lineage response.

### IOC research

`ioc_research/IOC-RESEARCH-NOTES.md` consolidates relevant hashes, domains, server addresses and SSH source-IP observations.

The indicators have not been represented as externally reputation-verified malicious infrastructure.

## Detection Tuning

Three tuning exercises are documented in:

`detection_tuning/detection-rule-tuning-report.md`

They cover:

1. SSH brute-force threshold evaluation.
2. SSH password-spraying threshold evaluation.
3. HTTP executable-disguise detection with an optional analyst-controlled domain allowlist.

The SSH baseline thresholds were retained to avoid unnecessarily losing lower-volume activity.

The HTTP allowlist is empty by default. The tuning change preserved all seven original CTU-13 indicators.

---

## Repository Structure

```text
Cyberion-ThreatShield/
│
├── coverage_matrix/
│   ├── attack_coverage_matrix.csv
│   ├── attack_coverage.md
│   └── coverage_methodology.md
│
├── data_dictionary/
│
├── datasets/
│   ├── openssh.log
│   ├── ctu13_neris_network_metadata.json
│   └── UACME_59_Sysmon.*
│
├── detection_tuning/
│   └── detection-rule-tuning-report.md
│
├── documentation/
│   ├── executive_summary.md
│   ├── dataset_methodology.md
│   ├── project_scope.md
│   └── attack_technique_selection.md
│
├── incident_cases/
│   ├── CASE-001-ssh-brute-force.md
│   └── CASE-002-ssh-failure-success.md
│
├── ioc_research/
│   └── IOC-RESEARCH-NOTES.md
│
├── playbooks/
│   ├── PB-001-ssh-brute-force-password-spraying.md
│   ├── PB-002-suspicious-ssh-authentication-success.md
│   └── PB-003-suspicious-download-and-process-lineage.md
│
├── sigma_rules/
│   ├── openssh/
│   ├── ctu13/
│   └── windows/
│
├── threat_hunting/
│   ├── scripts/
│   ├── ssh_bruteforce_hunt_01.md
│   ├── ssh_bruteforce_hunt_02.md
│   ├── http_executable_disguise_hunt_01.md
│   └── sysmon_uac_process_lineage_hunt_01.md
│
├── tests/
│
├── dashboard/
│   └── app.py
│
├── INCIDENT.md
├── README.md
├── requirements.txt
├── create_final_presentation.py
└── Cyberion_ThreatShield_Final_Presentation.pptx
head -n 8 README.md
