# PB-003: Suspicious Executable Download and Windows Process Lineage Response Playbook

## 1. Purpose

Define a structured response for investigating suspicious executable downloads, executable content disguised with misleading file extensions, and unusual Windows process creation or process-access activity.

## 2. Scope

Applies to HTTP metadata monitoring and Windows systems collecting Sysmon telemetry.

Related detections:
- CTU13 HTTP Response Contains Executable Content.
- CTU13 HTTP Response Contains PE Metadata.
- CTU13 Executable Delivered With Generic Content Type.
- Sysmon Process Creation With Akagi Parent.
- High Integrity Windows Command Shell Creation.
- Command Shell Spawned by Task Manager.

MITRE ATT&CK context:
- T1036 — Masquerading.
- T1105 — Ingress Tool Transfer.
- T1548.002 — Abuse Elevation Control Mechanism: Bypass User Account Control.
- T1059.003 — Windows Command Shell.

These mappings describe investigative context. File metadata or process lineage alone does not prove malicious execution or successful privilege escalation.

## 3. Trigger Conditions

Initiate investigation when one or more of the following conditions occur:

### HTTP telemetry
- An HTTP response contains executable content.
- PE metadata is identified in a downloaded object.
- Executable content is delivered with a misleading URL extension.
- Executable content is served using a generic or unexpected content type.
- A downloaded file has a suspicious hash or source.

### Windows Sysmon telemetry
- A process is created by an unusual or suspicious parent process.
- A command shell is spawned by an unexpected application.
- A high-integrity process is created in suspicious circumstances.
- Process-access activity warrants further investigation when correlated with process creation or other endpoint evidence.

## 4. Initial Triage

Record:
- Alert and incident identifiers.
- Hostname and affected endpoint.
- User account and integrity level.
- Event timestamp and timezone.
- Source domain, server IP and URL, if available.
- File name, URL extension and detected file type.
- File hash, including SHA256 where available.
- Process image and parent image.
- Process GUID and parent process GUID.
- Detection rule and ATT&CK context.

Preserve original HTTP and Sysmon event records.

## 5. Investigation Procedure

### 5.1 Suspicious HTTP Executable Content

1. Review the original URI and HTTP response metadata.
2. Compare the URL extension with the detected file type.
3. Inspect response content type and file metadata.
4. Record available SHA256 and MD5 hashes.
5. Determine whether the object contains PE metadata.
6. Review the source domain, server IP and surrounding HTTP activity.
7. Check whether the same hash appears in other observed records.
8. Obtain the actual file for controlled analysis if available and authorized.

A mismatch between URL extension and detected executable content is suspicious, but does not independently prove maliciousness.

### 5.2 Windows Process Lineage

1. Review Sysmon Event ID 1 process-creation records.
2. Identify the process image and parent image.
3. Reconstruct the parent-child process chain using process GUIDs where available.
4. Review command-line arguments and user context.
5. Examine integrity levels and elevation-related activity.
6. Correlate process creation with relevant Sysmon Event ID 10 process-access records.
7. Review nearby events for file creation, registry changes, network connections and persistence.
8. Determine whether the process behavior is consistent with approved software or expected administrative activity.

Process-access events alone do not establish process injection. A high-integrity process alone does not establish successful UAC bypass.

### 5.3 Correlation and Validation

Where telemetry is available, correlate:
- HTTP download records.
- Endpoint file-creation events.
- File hashes and reputation information.
- Process creation and parent-child relationships.
- Process-access events.
- Network connections.
- User logon and privilege changes.
- Security product alerts.

Distinguish observed facts from inferred behavior and external reputation assessments.

## 6. Severity Guidance

| Severity | Example condition |
|---|---|
| Critical | Confirmed malicious executable execution with active compromise or privilege escalation |
| High | Suspicious executable delivery with corroborating endpoint execution evidence |
| Medium | Executable content disguised by a misleading extension or unusual process lineage without confirmed malicious execution |
| Low | Metadata anomaly explained by legitimate software or expected administrative activity |

Final severity should reflect endpoint criticality, user privileges, evidence confidence and confirmed impact.

## 7. Containment

When malicious activity is confirmed or strongly suspected:

1. Preserve relevant HTTP, endpoint and process evidence.
2. Isolate the affected endpoint using approved incident response procedures when justified.
3. Block confirmed malicious URLs or domains where appropriate.
4. Prevent further execution of identified malicious files.
5. Quarantine suspicious files using approved security tooling.
6. Restrict compromised accounts or revoke credentials when necessary.
7. Coordinate containment with endpoint and infrastructure owners.

Avoid deleting suspicious files or terminating processes before collecting required evidence, unless immediate containment is necessary to prevent ongoing harm.

## 8. Eradication

After confirming malicious activity:

1. Remove confirmed malicious files and associated artifacts.
2. Investigate and remove persistence mechanisms.
3. Review unauthorized scheduled tasks, services, startup entries and registry changes.
4. Investigate suspicious child processes and related binaries.
5. Reset credentials if account compromise is established.
6. Patch exploited weaknesses and correct insecure configurations.
7. Review other endpoints for matching hashes or process behavior.

## 9. Recovery

1. Restore the endpoint from a known-good state if required.
2. Re-enable network connectivity after security validation.
3. Verify that malicious artifacts and persistence mechanisms are absent.
4. Confirm endpoint security monitoring is operational.
5. Validate expected user and application functionality.
6. Monitor for repeated download or process-lineage alerts.
7. Obtain system-owner approval before closing the incident.

## 10. Communications

Notify:
- Security operations and incident response teams.
- Affected endpoint owner.
- Endpoint management and infrastructure teams.
- Network security personnel.
- Relevant management when critical systems are affected.

Communications should include:
- Affected endpoints and users.
- File names, hashes, domains and URLs where available.
- Process lineage and event identifiers.
- Evidence confidence and ATT&CK context.
- Confirmed execution or compromise status.
- Containment actions and operational impact.
- Outstanding investigation requirements.

Do not report a suspicious download as confirmed malware or a suspicious process chain as confirmed privilege escalation without corroborating evidence.

## 11. Closure Criteria

Close the investigation when:
- Original HTTP and endpoint evidence has been preserved.
- File type and process lineage have been assessed.
- Relevant hashes and process relationships have been reviewed.
- Execution and compromise status have been documented.
- Required containment, eradication and recovery actions have been verified.
- Detection gaps and tuning opportunities have been recorded.
- Final classification and evidence limitations have been documented.

## 12. Project Evidence and References

HTTP investigation:
- `threat_hunting/http_executable_disguise_hunt_01.md`
- `threat_hunting/http_executable_disguise_alerts.csv`
- `threat_hunting/scripts/detect_http_executable_disguise.py`
- `sigma_rules/ctu13/http_metadata.yml`

Windows process investigation:
- `threat_hunting/sysmon_uac_process_lineage_hunt_01.md`
- `threat_hunting/sysmon_suspicious_lineage_alerts.csv`
- `threat_hunting/scripts/detect_sysmon_suspicious_lineage.py`
- `sigma_rules/windows/sysmon_process_activity.yml`

**Owner:** Cyberion ThreatShield Detection Engineering
**Document ID:** PB-003
**Version:** 1.0
