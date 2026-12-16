# EVTX Sample Inspection Report

## Dataset
- File: UACME_59_Sysmon.evtx
- Provider: Microsoft-Windows-Sysmon
- Channel: Microsoft-Windows-Sysmon/Operational
- Total records: 7
- Collection date: 2020-10-05

## Event Distribution

| Event ID | Event Type | Count |
|---|---|---:|
| 1 | Process Creation | 2 |
| 10 | Process Access | 5 |

## Event ID 1 - Process Creation

Observed fields:
- ProcessGuid
- ProcessId
- Image
- CommandLine
- User
- IntegrityLevel
- Hashes
- ParentProcessGuid
- ParentProcessId
- ParentImage
- ParentCommandLine

## Event ID 10 - Process Access

Observed fields:
- SourceProcessGUID
- SourceProcessId
- SourceImage
- TargetProcessGUID
- TargetProcessId
- TargetImage
- GrantedAccess
- CallTrace

## Investigation Relevance

Event ID 1 provides process execution and parent-child process context.

Event ID 10 provides process access relationships and access-right information.

These event types can be correlated using process GUIDs for further investigation.

## Limitations

- Only seven records were available.
- Only two event IDs were observed.
- The sample is insufficient for broad detection-rule validation.
- Observed events do not independently establish malicious intent.
- Additional telemetry and contextual analysis are required.

## Processing

- Original EVTX retained.
- XML extraction completed using python-evtx.
- Structured JSON extraction completed using Python ElementTree.
