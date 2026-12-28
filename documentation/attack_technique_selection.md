# MITRE ATT&CK Technique Selection

## 1. Purpose

This document records the initial MITRE ATT&CK Enterprise techniques selected for the Cyberion ThreatShield detection engineering and threat hunting project.

Selection is based on the available Windows Sysmon, CTU-13 Neris and LogHub OpenSSH telemetry.

Technique selection indicates investigation and detection relevance. It does not mean that every technique has been confirmed in the available datasets.

## 2. Initial Technique Selection

| Priority | Technique | ATT&CK ID | Dataset |
|---|---|---|---|
| 1 | Password Guessing | T1110.001 | OpenSSH |
| 2 | Web Protocols | T1071.001 | CTU-13 Neris |
| 3 | Ingress Tool Transfer | T1105 | CTU-13 Neris |
| 4 | Bypass User Account Control | T1548.002 | Windows Sysmon |
| 5 | Valid Accounts | T1078 | OpenSSH |

## 3. Technique Justification

### T1110.001 - Password Guessing

**Relevant telemetry:**
- Failed password messages.
- Invalid user messages.
- Source IP addresses.
- Usernames.
- SSH authentication timestamps.

**Dataset evidence:**
- 197587 Failed password messages.
- 49472 Invalid user messages.
- 1127 unique IPv4 addresses extracted from "from" fields.

**Investigation hypothesis:**

A source IP generating repeated SSH authentication failures against one or more usernames within a short time window may indicate password-guessing activity.

**Limitations:**

Message counts are not unique authentication attempts. Multiple log messages may describe one authentication sequence.

### T1071.001 - Web Protocols

**Relevant telemetry:**
- HTTP methods.
- Requested URIs.
- Domains and server values.
- Request and response headers.
- Timestamps.

**Dataset evidence:**
- 786 extracted URI records.
- 754 GET records.
- 32 POST records.
- 80 unique domains.

**Investigation hypothesis:**

Repeated or unusual HTTP communication with uncommon domains, suspicious request patterns or unusual POST activity may warrant investigation for possible web-protocol command and control.

**Limitations:**

HTTP communication alone does not establish command and control. The selected dataset is historical and represents one scenario.

### T1105 - Ingress Tool Transfer

**Relevant telemetry:**
- HTTP request and response metadata.
- Response type and length.
- Binary and executable indicators.
- PE metadata availability.
- MD5 and SHA-256 hashes.

**Dataset evidence:**
- 13 executable indicators.
- 25 binary indicators.
- 13 records with PE metadata.
- 258 unique SHA-256 hashes.

**Investigation hypothesis:**

HTTP responses identified as executable or binary files may represent transferred tools or payloads and should be investigated using their domains, URIs and file hashes.

**Limitations:**

File indicators do not prove maliciousness or successful installation on a victim endpoint. The network metadata is not correlated with endpoint file-creation events.

### T1548.002 - Bypass User Account Control

**Relevant telemetry:**
- Sysmon Event ID 1 (Process Creation).
- Process image and command line.
- Parent process image and command line.
- User account.
- Integrity level.
- Process creation timestamps.

**Dataset evidence:**

Two Event ID 1 records were identified in the inspected EVTX sample.

The observed process sequence was:

1. `Akagi_64.exe` was recorded as the parent of `Taskmgr.exe`.
2. `Taskmgr.exe` was recorded as the parent of `cmd.exe`.
3. Both child processes had High integrity.
4. The events occurred within approximately one millisecond.
5. The executable path contains the directory `UACME-3.2.6`.

**Investigation hypothesis:**

An unusual process chain involving a suspicious executable launching a high-integrity Windows process may indicate an attempt to bypass User Account Control.

**Limitations:**

The observed process sequence is consistent with a possible UAC bypass scenario, but the available records alone do not establish the exact bypass mechanism or conclusively prove the technique. Additional registry, process and security telemetry would strengthen validation.

### T1078 - Valid Accounts

**Relevant telemetry:**
- Accepted password authentication messages.
- Username.
- Source IP address.
- Authentication timestamp.
- Related failed authentication events.

**Dataset evidence:**
- 182 accepted-password messages were identified in the OpenSSH inspection.
- Source IP and username fields are available for authentication-event analysis.

**Investigation hypothesis:**

A successful SSH password authentication following repeated failures, or an unusual successful login involving an account, source IP or time period, may warrant investigation for possible misuse of valid credentials.

**Limitations:**

A successful login does not independently establish malicious access. Additional context, such as normal login patterns, account ownership, session activity and endpoint telemetry, is required.

## 4. Secondary Technique Candidates

### T1059 - Command and Scripting Interpreter

Sysmon Event ID 1 provides process creation information, including Image, CommandLine, ParentImage and User.

The inspected sample contains two process creation events, including a `cmd.exe` process.

This supports investigation of command interpreter execution and unusual parent-child process relationships.

However, the observed command line contains no additional arguments. The available evidence is insufficient to establish malicious command execution.

### T1055 - Process Injection

Sysmon Event ID 10 (Process Access) provides:
- Source process image.
- Target process image.
- Source and target process identifiers.
- GrantedAccess.
- CallTrace.

This event can support investigation of suspicious process interactions, but process access alone does not prove code injection.

T1055 remains a secondary candidate pending closer inspection of the available event records and access patterns.

## 5. Initial Coverage Summary

| Data Source | Primary Techniques | Secondary Candidates |
|---|---|---|
| Windows Sysmon | T1548.002 | T1059, T1055 |
| CTU-13 Neris | T1071.001, T1105 | Additional techniques pending investigation |
| LogHub OpenSSH | T1110.001, T1078 | Additional techniques pending investigation |

## 6. Validation Approach

Before implementing a Sigma rule or marking a technique as covered:

1. Identify the required telemetry fields.
2. Verify that the fields exist in the selected source.
3. Inspect representative records.
4. Define a hypothesis and detection logic.
5. Document expected false positives.
6. Map the rule to the correct ATT&CK technique.
7. Validate the rule against available sample data.

Technique selection, telemetry availability, detection implementation and successful validation must be tracked separately.

## 7. Official MITRE ATT&CK References

- T1110.001: https://attack.mitre.org/techniques/T1110/001/
- T1071.001: https://attack.mitre.org/techniques/T1071/001/
- T1105: https://attack.mitre.org/techniques/T1105/
- T1548.002: https://attack.mitre.org/techniques/T1548/002/
- T1078: https://attack.mitre.org/techniques/T1078/
- T1059: https://attack.mitre.org/techniques/T1059/
- T1055: https://attack.mitre.org/techniques/T1055/
