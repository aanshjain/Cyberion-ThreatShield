# Incident Case 002: SSH Authentication Failure Followed by Success

## 1. Case Information

- Case ID: CYB-IR-002
- Detection: SSH failed authentication followed by successful authentication
- Dataset: LogHub OpenSSH
- Account observed: `curi`
- Source IP: `123.255.103.142`
- ATT&CK context: T1110.001 — Brute Force: Password Guessing
- Classification: True Positive — suspicious authentication sequence detected
- Compromise status: Not established
- Evidence confidence: Moderate for the observed event sequence; insufficient for compromise attribution

## 2. Executive Summary

An investigation of OpenSSH authentication records identified a sequence of failed password authentication events followed by successful authentication for the same username and source IP.

The strongest observed sequence involved username `curi` and source IP `123.255.103.142`. Four parsed failed-event records preceded a successful authentication at reconstructed timestamp `2016-12-20 17:26:55`.

The successful event shared the same SSH process ID and source port as the final preceding failed event.

This sequence triggered investigation because repeated authentication failures followed by success can indicate suspicious password-guessing activity. However, the available records do not establish whether the successful login was unauthorized or whether an attacker obtained access.

## 3. Detection Trigger and Hypothesis

**Hypothesis:** A source IP generating failed SSH password authentication attempts against an account may subsequently authenticate successfully to that same account.

The detection correlates:
- Failed password authentication events.
- Successful password authentication events.
- Matching source IP addresses.
- Matching usernames.
- A configured correlation window of 30 minutes.

The correlation identifies suspicious authentication sequences; it does not independently establish compromise.

## 4. Evidence Sources

- Parsed event data: `threat_hunting/openssh_parsed_events.jsonl`
- Timestamp-normalized event data: `threat_hunting/openssh_sigma_events.jsonl`
- Hunt report: `threat_hunting/ssh_bruteforce_hunt_02.md`
- Analysis script: `threat_hunting/scripts/analyze_failed_then_success.py`
- Sigma rules: `sigma_rules/openssh/ssh_brute_force.yml`

Relevant event fields:
- `timestamp`
- `username`
- `src_ip`
- `event_type`
- `message`

## 5. Evidence Timeline

All timestamps below use reconstructed placeholder year 2016. The original Syslog records do not independently establish the year or timezone.

| Reconstructed timestamp | Event | Evidence |
|---|---|---|
| 2016-12-20 17:24:51 | FAILED | `curi`, source IP `123.255.103.142`, PID 15992, source port 35777 |
| 2016-12-20 17:25:58 | FAILED | Repeated failed-password message, PID 15992, source port 35777 |
| 2016-12-20 17:26:15 | FAILED | `curi`, PID 15994, source port 60538 |
| 2016-12-20 17:26:22 | FAILED | `curi`, PID 15994, source port 60538 |
| 2016-12-20 17:26:55 | SUCCESS | `Accepted password`, PID 15994, source port 60538 |
| 2016-12-20 19:11:59 | SUCCESS | Later successful authentication for `curi` from the same IP |
| 2016-12-21 08:54:47 | FAILED | `curi`, source port 3385 |
| 2016-12-21 08:54:53 | SUCCESS | Successful authentication, same PID and source port as preceding failure |
| 2016-12-21 17:49:31 | FAILED | `curi`, source port 9954 |
| 2016-12-21 17:49:35 | SUCCESS | Successful authentication, same PID and source port as preceding failure |
| 2016-12-22 21:17:06 | FAILED | `curi`, source port 39635 |
| 2016-12-22 21:17:12 | SUCCESS | Successful authentication, same PID and source port as preceding failure |

**Log compression caveat:** The 17:25:58 failed event contains the message `message repeated 2 times`. It represents compressed/repeated log information. The four failed-event records in the parsed sequence should not be interpreted as an independently verified count of exactly four underlying password attempts.

## 6. Investigation Findings

The broader hunt identified:

- 8 source IP addresses with both failed and successful authentication events.
- 33 possible failed-to-successful event pairs within 30 minutes.
- 32 same-username pairs.
- 23 successful events preceded by same-user failures within five minutes.
- One event with at least three preceding failures.
- No events with at least five preceding failures in the strict five-minute same-user analysis.

For the investigated source IP and account, additional failed-to-successful sequences occurred on the following reconstructed dates.

The repeated pattern merits investigation, but ordinary password retries remain a plausible explanation.

## 7. MITRE ATT&CK Mapping

**T1110.001 — Brute Force: Password Guessing**

The failed authentication behavior is consistent with password-guessing investigation context.

This mapping describes observed behavior, not confirmed attacker attribution.

No separate claim of successful lateral movement or unauthorized account use is made from these records.

## 8. Root Cause Assessment

The available evidence establishes repeated failed SSH authentication events followed by successful authentication for the same username and source IP.

The underlying reason for these events cannot be determined from the available authentication logs.

Possible explanations include:
- Legitimate password-entry mistakes followed by successful authentication.
- Password guessing followed by successful authentication.
- Other authentication activity originating from shared infrastructure.

No endpoint, user verification, session activity, or account-owner confirmation is available to distinguish these explanations.

## 9. Potential Impact

A successful authentication event is present in the logs.

However, the evidence does not establish:
- Whether the authentication was unauthorized.
- Whether credentials were compromised.
- Whether the resulting session performed malicious actions.
- Whether sensitive data or systems were accessed.

The potential impact is therefore undetermined.

## 10. Closure Classification

**True Positive — suspicious authentication-sequence detection.**

Justification:
- The required failed and successful authentication events are present.
- The events share the same source IP and username.
- The sequence falls within the configured correlation window.
- The observed records support the detection logic.

This classification applies to the detection of the suspicious sequence, not to a confirmed security breach.

**Compromise determination: Inconclusive / Not established.**

## 11. Recommended Response Actions

1. Verify whether the account owner recognizes the authentication activity.
2. Review SSH session activity and command history, if available.
3. Correlate the source IP with firewall, VPN, and endpoint telemetry.
4. Review authentication activity for the account outside this dataset.
5. If unauthorized activity is confirmed, rotate credentials and revoke active sessions.
6. Consider MFA and SSH key-based authentication.
7. Review rate limiting and authentication monitoring thresholds.

These are recommended investigative actions, not actions confirmed to have been performed in this dataset exercise.

## 12. Limitations

- Syslog timestamps do not contain explicit years or timezone information.
- The year 2016 is reconstructed and is not independently verified.
- Repeated-message compression complicates exact attempt counting.
- Source IP addresses do not independently identify an attacker.
- Failed authentication followed by success does not prove that the failures caused or enabled the success.
- No endpoint or post-authentication activity is available.
- The dataset is historical, not live production telemetry.

## 13. Conclusion

The investigation successfully identified a suspicious SSH authentication sequence involving repeated failed authentication events followed by successful authentication for the same account and source IP.

The event sequence is a true positive for the implemented correlation detection. However, the available evidence is insufficient to establish unauthorized access or account compromise.

The case demonstrates how authentication correlation can enrich brute-force monitoring while preserving the distinction between a detected behavior and a confirmed security incident.

**Project:** Cyberion ThreatShield
**Case:** CYB-IR-002
**Status:** Investigation documented; compromise not established
