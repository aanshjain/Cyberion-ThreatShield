# MITRE ATT&CK Coverage Matrix Methodology

## 1. Purpose

This document explains how Cyberion ThreatShield assesses its
initial set of 20 MITRE ATT&CK Enterprise techniques.

The matrix records telemetry availability, investigation potential,
evidence gaps and current assessment status.

Assessment does not automatically indicate successful detection.

## 2. Data Sources

Three telemetry sources are included:

1. Windows Sysmon EVTX sample.
2. CTU-13 Botnet-42 (Neris) network metadata.
3. LogHub OpenSSH authentication logs.

Each technique is associated with the data source that offers
potentially relevant evidence.

## 3. Coverage Status Definitions

| Status | Meaning |
|---|---|
| Planned | Technique selected for assessment, but relevant evidence or detection logic has not been sufficiently established. |
| Partial | Some relevant telemetry or investigation evidence exists, but detection implementation or validation is incomplete. |
| Validated | Detection logic has been tested against suitable evidence and its results have been reviewed. |

No techniques are currently marked Validated.

## 4. Assessment Criteria

Each technique is assessed using:

- ATT&CK technique ID and name.
- Associated ATT&CK tactic.
- Relevant telemetry source.
- Required log fields.
- Evidence available in the selected dataset.
- Potential detection or hunting approach.
- Evidence gaps and limitations.
- Investigation priority.

## 5. Assessment Results

The initial matrix contains 20 unique ATT&CK techniques.

| Status | Technique Count |
|---|---:|
| Partial | 9 |
| Planned | 11 |
| Validated | 0 |
| Total | 20 |

All 20 records contain values in the required matrix columns.
No duplicate ATT&CK IDs were identified during validation.

## 6. Important Interpretation Rules

- Log-message counts must not be treated as unique security events.
- Available telemetry does not automatically prove malicious activity.
- A technique may be relevant for investigation even when the
  current dataset does not establish that it occurred.
- Network metadata does not independently prove endpoint execution.
- Process access does not independently prove process injection.
- Successful authentication does not independently prove
  compromised credentials.
- Technique coverage must be distinguished from detection validation.

## 7. Validation Process

A technique may be upgraded to Validated only after:

1. Required telemetry fields are confirmed.
2. Detection logic is implemented.
3. The rule is tested against suitable records.
4. Expected false positives are reviewed.
5. Results and limitations are documented.
6. ATT&CK mapping is checked.

## 8. Future Work

- Expand telemetry coverage and sample diversity.
- Develop and test Sigma detection rules.
- Investigate source-IP and username relationships in OpenSSH.
- Examine HTTP communication and file-transfer indicators.
- Investigate Sysmon process relationships and privilege escalation.
- Update the coverage matrix as detection rules are implemented
  and validated.

## 9. Official Reference

MITRE ATT&CK Enterprise:
https://attack.mitre.org/
