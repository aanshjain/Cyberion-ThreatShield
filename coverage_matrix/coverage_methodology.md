# MITRE ATT&CK Coverage Matrix Methodology

## 1. Purpose

This document explains how Cyberion ThreatShield assesses
20 MITRE ATT&CK Enterprise techniques.

The matrix records telemetry availability, detection implementation,
investigation potential, evidence gaps and current coverage status.

Assessment does not automatically establish that a technique
occurred or that a detection is effective in production.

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
| Covered | Relevant telemetry and detection logic are implemented and validated for the assessed scope. |
| Partially Covered | Some relevant telemetry or detection logic exists, but coverage is incomplete, limited or lacks sufficient validation. |
| Not Covered | Required telemetry or detection logic is absent or the available evidence does not support the technique's detection requirements. |

Coverage status describes the assessed detection capability.
It does not establish that adversary activity occurred.

## 4. Assessment Criteria

Each technique is assessed using:

- ATT&CK technique ID and name.
- Associated ATT&CK tactic.
- Relevant telemetry source.
- Required log fields.
- Evidence available in the selected dataset.
- Detection rule IDs, where applicable.
- Detection or hunting approach.
- Evidence gaps and limitations.
- Investigation priority.

## 5. Assessment Results

The matrix contains 20 unique ATT&CK techniques.

| Status | Technique Count |
|---|---:|
| Covered | 0 |
| Partially Covered | 7 |
| Not Covered | 13 |
| Total | 20 |

Detection rule IDs are recorded in the matrix to make
implemented detection logic traceable.

A technique without a direct rule reference is not considered
covered merely because related telemetry is available.

## 6. Important Interpretation Rules

- Log-message counts must not be treated as unique security events.
- Available telemetry does not automatically prove malicious activity.
- A technique may be relevant for investigation even when the
  current dataset does not establish that it occurred.
- Network metadata does not independently prove endpoint execution.
- Process access does not independently prove process injection.
- Successful authentication does not independently prove
  compromised credentials or malicious use of valid accounts.
- Multiple rules matching the same event do not represent
  multiple independent incidents.
- Custom CTU-13 metadata rules must not be represented as
  standard endpoint or web-server telemetry coverage.
- Detection coverage must be distinguished from detection validation.

## 7. Validation Process

A technique may be upgraded to Covered only after:

1. Required telemetry fields are confirmed.
2. Detection logic is implemented and mapped correctly.
3. The rule is tested against suitable records.
4. Expected false positives are reviewed.
5. Results and limitations are documented.
6. ATT&CK mapping is checked.
7. The validation scope and data limitations are recorded.

A successful match on a small or deliberately selected dataset
does not establish broad production detection effectiveness.

## 8. Future Work

- Expand telemetry coverage and sample diversity.
- Validate detection rules against representative datasets.
- Improve SSH authentication correlation and baseline analysis.
- Investigate HTTP communication and executable-transfer indicators.
- Expand Sysmon process relationship and privilege-escalation analysis.
- Review false positives and tune detection thresholds.
- Update the coverage matrix as detection capabilities mature.

## 9. Official Reference

MITRE ATT&CK Enterprise:

https://attack.mitre.org/
