# Threat Hunt 04: Suspicious Windows Process Lineage

## 1. Hunt Overview

**Dataset:** UACME-59 Sysmon structured event sample
**Records analysed:** 7
**Event types:** Sysmon Event ID 1 and Event ID 10
**Date:** 5 October 2020

## 2. Hypothesis

A suspicious executable associated with UACME/Akagi may initiate an unusual process chain involving elevated Windows processes.

The investigation focuses on process creation and process-access telemetry.

## 3. Methodology

The investigation examined:

- `event_id`
- `timestamp`
- `computer`
- `Image`
- `CommandLine`
- `ParentImage`
- `User`
- `IntegrityLevel`
- `SourceImage`
- `TargetImage`
- `GrantedAccess`

Seven records were available:

- Two Event ID 1 process-creation records.
- Five Event ID 10 process-access records.

## 4. Findings

One process-creation event matched the Akagi parent-image indicator.

Observed lineage:

`Akagi_64.exe → Taskmgr.exe → cmd.exe`

The first process-creation record showed:

- Parent: `Akagi_64.exe`
- Child: `Taskmgr.exe`
- User: `LAPTOP-JU4M3I0E\bouss`
- Integrity level: High

The second process-creation record showed:

- Parent: `Taskmgr.exe`
- Child: `cmd.exe`
- User: `LAPTOP-JU4M3I0E\bouss`
- Integrity level: High

One Event ID 10 record also showed process access from `Akagi_64.exe` to `cmd.exe`.

## 5. Detection Result

The custom process-lineage detector identified one matching process-creation event.

Output:

`threat_hunting/sysmon_suspicious_lineage_alerts.csv`

The detection is based on an Akagi-related parent image.

## 6. MITRE ATT&CK Context

**Primary investigative context:** T1548.002 - Bypass User Account Control

The process lineage and high-integrity context justify investigating possible UAC-bypass behaviour.

**Related investigation:** T1055 - Process Injection

Event ID 10 records process access, but process access alone does not establish injection.

## 7. Limitations

- Only seven Sysmon events are available.
- No registry telemetry is available to establish the exact UAC-bypass mechanism.
- No complete process execution history is available.
- High integrity alone does not prove privilege escalation.
- Process access does not establish successful process injection.
- The dataset does not establish the final impact or compromise scope.

## 8. Conclusion

The investigation identified a suspicious process lineage involving an Akagi-related executable, Task Manager and Command Prompt.

The observed activity warrants further investigation, but the available sample does not independently establish the exact UAC-bypass mechanism or its impact.
