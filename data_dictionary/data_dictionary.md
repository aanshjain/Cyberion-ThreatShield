# Cyberion ThreatShield — Data Dictionary

## 1. Purpose

This directory contains data dictionaries and inspection reports for the three telemetry sources selected for the Cyberion ThreatShield project.

The reports document the available fields, observed event structures, extraction results, processing methods and dataset limitations.

## 2. Selected Telemetry Sources

| No. | Telemetry Source | Dataset | Format | Inspection Report |
|---|---|---|---|---|
| 1 | Windows Endpoint Telemetry | EVTX-ATTACK-SAMPLES (Sysmon) | EVTX | [EVTX Sample Inspection](evtx_sample_inspection.md) |
| 2 | Network Telemetry | CTU-13 Neris | JSON network metadata | [CTU-13 Neris Inspection](ctu13_neris_inspection.md) |
| 3 | Authentication Telemetry | LogHub OpenSSH | Syslog text | [OpenSSH Inspection](openssh_inspection.md) |

## 3. Report Coverage

### 3.1 Windows Sysmon

The inspection report documents:
- Sysmon Event ID 1 — Process Creation.
- Sysmon Event ID 10 — Process Access.
- Process identifiers and parent-child relationships.
- Process images, command lines and integrity levels.
- Available process-access information.

### 3.2 CTU-13 Neris

The inspection report documents:
- HTTP methods and requested URIs.
- Domains and server IP:port values.
- Request and response metadata.
- Timestamps and response information.
- Binary and executable indicators.
- MD5 and SHA-256 hashes.

### 3.3 LogHub OpenSSH

The inspection report documents:
- SSH authentication messages.
- Failed and accepted password events.
- Invalid username activity.
- Source IP addresses and usernames.
- Connection and disconnection messages.
- Syslog timestamp structure.

## 4. Data Handling Principles

- Preserve original datasets without modifying source records.
- Document extraction and parsing methods.
- Distinguish raw message counts from unique authentication attempts.
- Record missing fields and parsing limitations.
- Treat dataset labels and indicators as evidence requiring investigation, not automatic proof of malicious activity.
- Keep raw datasets and large derived data exports outside the public Git repository.

## 5. Source References

- Windows EVTX samples: https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
- CTU-13: https://www.stratosphereips.org/datasets-ctu13/
- LogHub: https://github.com/logpai/loghub
