# Cyberion ThreatShield — IOC Research Notes

## 1. Purpose

This document records indicators observed during Cyberion ThreatShield threat hunts, their supporting evidence, confidence, limitations and recommended operational handling.

**Important:** An indicator observed in a historical dataset is not automatically malicious. The indicators below are classified according to the evidence available in this project. No external malware-reputation verdict is claimed.

## 2. Classification and Confidence

| Classification | Meaning |
|---|---|
| Observed | Directly present in the analyzed dataset |
| Suspicious | Behavior warrants investigation but maliciousness is not established |
| Unverified | Insufficient independent evidence to establish maliciousness |
| Confirmed malicious | Supported by reliable independent evidence or validated incident investigation |

Confidence describes confidence in the recorded observation, not confidence that an actor is malicious.

## 3. HTTP Executable-Disguise Indicators

### 3.1 Dataset Context

- Dataset: CTU-13 Botnet-42 Neris HTTP metadata
- Capture date represented: 10 August 2011
- Total HTTP records analyzed: 786
- Executable indicators: 13
- Executable indicators with non-EXE URI extensions: 7
- Unique SHA-256 hashes among those seven records: 5

Detection condition:
- `is_executable = 1`
- `magic_extension = EXE`
- URI path extension is not `exe`

The URI extension is extracted from the URL path, excluding query parameters.

### 3.2 Unique File Hash Register

| IOC ID | SHA-256 | Observed URI extension | Detected type | Classification |
|---|---|---|---|---|
| HTTP-HASH-001 | `94eac895ebbb0d4932d5b4d905729320e88970231369a7750673a76e6e373605` | php | EXE | Suspicious |
| HTTP-HASH-002 | `2bfd57e970852c3589a5fa49e28d2ff33a044311e322da09e6476608a48a549c` | gif | EXE | Suspicious |
| HTTP-HASH-003 | `6fbc4d506f4d4e0a64ca09fd826408d3103c1a258c370553583a07a4cb9a6530` | txt | EXE | Suspicious |
| HTTP-HASH-004 | `03f2eb26d958ade793da344a7c2ec27aaa75d9d1fa26770eef0c753c89d7aa66` | jpg | EXE | Suspicious |
| HTTP-HASH-005 | `76d3d7c35ca21b967c9dcf0125300f56ec74e00e6a3d0a90ff0aa8659b2e3b2b` | jpg | EXE | Suspicious |

These hashes identify file content observed in the dataset. Their presence does not establish that the files are malware.

### 3.3 Seven Supporting HTTP Observations

| Observation | Timestamp (2011) | Domain | Server IP:Port | URI |
|---|---|---|---|---|
| HTTP-OBS-001 | 09:06:36 | ii.ebatmoyhuy.com | 94.63.149.152:80 | `/rus.php` |
| HTTP-OBS-002 | 09:06:44 | hn.yigeyuming.com:82 | 122.224.6.164:82 | `/hn.gif?t=0.9630548` |
| HTTP-OBS-003 | 09:13:23 | hn.yigeyuming.com:82 | 122.224.6.164:82 | `/hn.gif?t=0.9300806` |
| HTTP-OBS-004 | 09:06:43 | nocomcom.com | 195.88.191.59:80 | `/kx4.txt` |
| HTTP-OBS-005 | 09:06:54 | 61.147.99.179:81 | 61.147.99.179:81 | `/gggg_r.jpg?t=0.4343531` |
| HTTP-OBS-006 | 09:13:33 | 61.147.99.179:81 | 61.147.99.179:81 | `/gggg_r.jpg?t=0.7514459` |
| HTTP-OBS-007 | 09:13:18 | 88.perfectexe.com:88 | 60.190.223.75:88 | `/bd.jpg?t=0.9809509` |

### 3.4 Repeated Hash Observations

Two hashes appear in multiple records:

- `2bfd57e970852c3589a5fa49e28d2ff33a044311e322da09e6476608a48a549c` appears in HTTP-OBS-002 and HTTP-OBS-003.
- `03f2eb26d958ade793da344a7c2ec27aaa75d9d1fa26770eef0c753c89d7aa66` appears in HTTP-OBS-005 and HTTP-OBS-006.

These are repeated observations of the same hash, not four unique files.

## 4. Network Indicators from SSH Hunting

The OpenSSH investigation identified source IPs with concentrated failed authentication activity.

### 4.1 Highest Explicit-Event Peaks

| Source IP | Peak failed events in five minutes |
|---|---:|
| 183.63.110.206 | 161 |
| 60.2.12.12 | 160 |
| 183.63.172.52 | 153 |
| 183.62.140.253 | 151 |
| 119.1.109.20 | 151 |

Classification: **Observed suspicious authentication sources.**

These addresses met the project's analytical threshold of 10 failed authentication events within five minutes.

They are not confirmed attacker infrastructure. Shared networks, NAT, proxies and legitimate automated clients remain possible explanations.

### 4.2 Authentication Correlation Source

- Source IP: `123.255.103.142`
- Username: `curi`
- Observed behavior: failed authentication events followed by successful authentication.
- Strongest observed sequence: four parsed failed-event records preceding success at reconstructed timestamp `2016-12-20 17:26:55`.
- ATT&CK context: T1110.001.

Classification: **Suspicious authentication sequence; compromise not established.**

The source IP should be retained as an investigation pivot, not automatically blocked or classified as malicious.

## 5. ATT&CK Context

| Technique | Name | Evidence context |
|---|---|---|
| T1036 | Masquerading | Executable content identified behind non-EXE URI extensions |
| T1105 | Ingress Tool Transfer | HTTP responses containing executable content; endpoint delivery is unverified |
| T1110.001 | Brute Force: Password Guessing | Repeated SSH failed-password authentication |
| T1110.003 | Brute Force: Password Spraying | Multiple distinct usernames targeted from a source IP |

These mappings are behavioral investigation context, not proof of adversary attribution.

## 6. Research and Enrichment Status

The project evidence establishes:
- HTTP file-type and URI-extension mismatches.
- SHA-256 hashes associated with the observed HTTP records.
- Source domains, server IP addresses and ports.
- Concentrated SSH authentication failures.
- SSH failed-to-successful authentication sequences.

The project does not currently establish:
- Independent malware-sandbox verdicts.
- External threat-intelligence reputation for the listed domains or IPs.
- Current ownership or operational status of the historical infrastructure.
- Successful endpoint execution of the HTTP executable objects.
- Confirmed unauthorized access from the SSH source addresses.

No external reputation score or malware verdict is asserted in this document.

## 7. Operationalization Recommendations

### 7.1 File Hashes

- Enrich SHA-256 hashes using an approved malware-analysis or threat-intelligence source.
- Record provider, lookup date, verdict and confidence.
- Search endpoint telemetry for matching hashes.
- Quarantine or block files only when independent evidence and response policy justify the action.

### 7.2 Domains and Server IPs

- Enrich historical domains and IPs using approved passive DNS and threat-intelligence sources.
- Check current ownership, hosting context and historical resolution.
- Correlate with proxy, DNS, firewall and endpoint telemetry.
- Do not automatically block historical infrastructure solely because it appeared in this dataset.

### 7.3 SSH Source IPs

- Correlate failed authentication activity with successful sessions and endpoint events.
- Check whether source addresses belong to shared infrastructure or approved automation.
- Use rate limiting and alerting based on validated operational baselines.
- Escalate when corroborating evidence indicates unauthorized access.

### 7.4 Indicator Lifecycle

For every enriched indicator, record:
- Indicator value and type.
- First and last observed timestamps.
- Dataset or telemetry source.
- Context and associated behavior.
- External enrichment source and lookup date.
- Confidence and classification.
- Expiry or review date.
- Blocking or monitoring decision and its justification.

## 8. Data Quality and Limitations

1. HTTP observations represent a historical capture dated 10 August 2011.
2. HTTP metadata does not prove that a file reached or executed on an endpoint.
3. File-type identification does not establish maliciousness.
4. Repeated HTTP records can represent the same file hash.
5. SSH timestamps use reconstructed placeholder years and lack verified timezone information.
6. Source IP addresses do not independently identify attackers.
7. No external reputation verdicts are included.
8. The indicators require enrichment before operational blocking decisions.

## 9. Reproducibility and Evidence References

HTTP evidence:
- `threat_hunting/http_executable_disguise_hunt_01.md`
- `threat_hunting/http_executable_disguise_alerts.csv`
- `threat_hunting/scripts/detect_http_executable_disguise.py`

SSH evidence:
- `threat_hunting/ssh_bruteforce_hunt_01.md`
- `threat_hunting/ssh_bruteforce_hunt_02.md`
- `threat_hunting/ssh_bruteforce_alerts.csv`
- `threat_hunting/ssh_password_spraying_alerts.csv`

Incident reports:
- `incident_cases/CASE-001-ssh-brute-force.md`
- `incident_cases/CASE-002-ssh-failure-success.md`

**Project:** Cyberion ThreatShield
**Document:** IOC Research Notes
**Version:** 1.0
**Classification:** Historical research indicators; not a confirmed malicious IOC feed
