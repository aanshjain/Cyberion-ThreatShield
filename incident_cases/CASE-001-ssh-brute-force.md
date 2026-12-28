# Incident Case 001: Concentrated SSH Authentication Failures

## 1. Case Information

- Case ID: CYB-IR-001
- Detection: SSH password guessing / brute-force-like activity
- Dataset: LogHub OpenSSH
- Detection threshold: 10 failed events
- Detection window: Five-minute rolling window
- Grouping field: Source IP
- ATT&CK mapping: T1110.001 — Brute Force: Password Guessing
- Classification: True Positive — suspicious authentication activity detected
- Compromise status: Not established

## 2. Executive Summary

Analysis of the LogHub OpenSSH authentication dataset identified concentrated failed password authentication activity originating from multiple source IP addresses.

The explicit-event detection engine identified 175 source IP addresses meeting the configured threshold of at least 10 failed authentication events within a five-minute rolling window.

The highest observed peak was 161 failed authentication events from source IP `183.63.110.206`.

A separate analysis of compressed Syslog messages identified 36,967 compressed failed-password records representing 184,011 additional repetitions across 296 source IP addresses.

These findings are consistent with password-guessing or brute-force-like behavior. However, the available evidence does not establish attacker identity, malicious intent for every source IP, or successful account compromise.

## 3. Detection Trigger and Hypothesis

**Hunting hypothesis:** A subset of source IP addresses may generate disproportionately high volumes of failed SSH password authentication attempts, potentially indicating automated password guessing or brute-force behavior.

The detection triggers when a source IP reaches or exceeds 10 failed authentication events within a rolling five-minute window.

Compressed Syslog repetitions are analyzed separately because their individual event timestamps are unavailable.

## 4. Evidence Sources

- Original dataset: `datasets/openssh.log`
- Parsed events: `threat_hunting/openssh_parsed_events.jsonl`
- Normalized events: `threat_hunting/openssh_sigma_events.jsonl`
- Alert output: `threat_hunting/ssh_bruteforce_alerts.csv`
- Compressed failure analysis: `threat_hunting/compressed_ssh_failures_by_ip.csv`
- Hunt report: `threat_hunting/ssh_bruteforce_hunt_01.md`
- Parser: `threat_hunting/scripts/parse_openssh.py`
- Detector: `threat_hunting/scripts/detect_ssh_bruteforce.py`

## 5. Dataset Overview

| Metric | Observed Result |
|---|---:|
| Approximate original log lines | 655,147 |
| Total parsed authentication events | 197,576 |
| Failed authentication events | 197,394 |
| Successful authentication events | 182 |
| Unique source IPs in explicit failed events | 1,007 |
| Source IPs meeting threshold | 175 |
| Detection threshold | 10 failures |
| Detection window | 5 minutes |

## 6. Detection Methodology

The detection pipeline:

1. Parses SSH authentication records.
2. Extracts timestamps, usernames, source IP addresses, event types, and original messages.
3. Separates FAILED and SUCCESS events.
4. Groups failed events by source IP.
5. Sorts events using reconstructed timestamps.
6. Applies a rolling five-minute window.
7. Generates an alert when the count reaches at least 10 failures.

Compressed Syslog repetition messages are excluded from this exact rolling-window detector because the individual represented attempts do not have independent timestamps.

## 7. Key Findings

### 7.1 Explicit-event detection

A total of 175 source IP addresses met the configured threshold.

The highest observed peaks were:

| Source IP | Peak failed attempts |
|---|---:|
| `183.63.110.206` | 161 |
| `60.2.12.12` | 160 |
| `183.63.172.52` | 153 |
| `183.62.140.253` | 151 |
| `119.1.109.20` | 151 |
| `14.116.171.251` | 150 |
| `183.238.178.195` | 149 |
| `183.129.154.138` | 140 |
| `183.129.173.73` | 138 |
| `183.57.42.19` | 138 |

These are peak event counts within qualifying windows, not necessarily unique attack campaigns.

### 7.2 Compressed Syslog findings

| Metric | Observed Result |
|---|---:|
| Compressed failed-password records | 36,967 |
| Represented repetitions | 184,011 |
| Unique source IPs | 296 |

Leading source IPs by represented repetitions:

| Source IP | Represented repetitions |
|---|---:|
| `59.63.188.30` | 71,910 |
| `58.242.83.25` | 35,955 |
| `218.65.30.30` | 20,913 |
| `218.87.109.156` | 17,806 |
| `182.100.67.120` | 15,420 |
| `182.100.67.52` | 8,486 |

The six leading IPs account for approximately 92.7% of the represented compressed repetitions.

These figures are a separate evidence stream and must not be added to the explicit-event rolling-window counts as though they were independently timestamped events.

## 8. Incident Timeline and Timestamp Caveats

The original Syslog timestamps do not include explicit years or timezone information.

The parser reconstructs placeholder years beginning in 2016 and advances the year at a detected December-to-January transition.

The detector also observed six out-of-order timestamp records during parsing.

Consequently, reconstructed calendar dates are approximate and are not independently verified.

The strongest detection peak belongs to source IP `183.63.110.206`, with 161 failed events inside a reconstructed five-minute window.

The exact window recorded by the existing incident summary is:

- Window start: `2017-01-03 01:49:53`
- Window end: `2017-01-03 01:54:53`
- Peak failed attempts: 161
- Configured threshold: 10

This is a reconstructed timeline, not a verified real-world incident date.

## 9. MITRE ATT&CK Mapping

**T1110.001 — Brute Force: Password Guessing**

Repeated failed SSH password authentication attempts provide behavioral context for this technique.

The mapping is a detection hypothesis based on observed authentication failures. It does not independently prove malicious intent or successful access.

## 10. Root Cause Assessment

The available records establish high-volume failed SSH password authentication activity from multiple source IP addresses.

The underlying cause cannot be conclusively determined from the authentication dataset alone.

Possible explanations include:
- Automated password guessing.
- Brute-force attempts against exposed SSH services.
- Legitimate users or automated clients generating repeated failures.
- Shared infrastructure, proxies, or NAT gateways concentrating multiple users' activity.

Additional network, endpoint, and account telemetry would be required to establish the source and intent of the activity.

## 11. Potential Security Impact

Repeated authentication attempts can increase authentication service load and indicate attempts to gain access using guessed or reused credentials.

The dataset contains 182 successful authentication events overall, but this case does not establish that any of those successes resulted from the detected brute-force activity.

No confirmed account compromise, unauthorized session, data access, or service disruption is established.

## 12. Closure Classification

**True Positive — brute-force-like authentication activity detected.**

Justification:
- 175 source IPs crossed the configured detection threshold.
- The detector identified concentrated failed authentication activity.
- The findings are reproducible from the explicit-event dataset and generated alert output.

This classification applies to the detection of the defined suspicious behavior, not to confirmed malicious attribution or account compromise.

**Compromise determination: Not established.**

## 13. Recommended Response Actions

1. Investigate high-volume source IPs using network and endpoint telemetry.
2. Correlate failed authentication events with successful logins and subsequent account activity.
3. Introduce appropriate SSH rate limiting and progressive delays.
4. Apply temporary account lockout controls while considering denial-of-service risks.
5. Enable MFA for remote and privileged access.
6. Restrict SSH exposure through firewall rules and trusted network allowlists where practical.
7. Prefer SSH key-based authentication and disable password authentication where operationally feasible.
8. Tune thresholds using normal authentication baselines before production deployment.

These are recommendations. The dataset does not establish that these controls were implemented.

## 14. Limitations

- Source Syslog timestamps do not contain explicit years or timezone information.
- Placeholder-year reconstruction is approximate.
- Six out-of-order timestamp records were observed.
- Compressed repetitions do not preserve individual timestamps.
- Compressed repetitions are excluded from exact five-minute detection.
- Source IP addresses do not independently identify attackers.
- Failed authentication does not prove successful compromise.
- Historical dataset behavior may not represent modern production traffic.
- The threshold is an analytical starting point, not a production-validated baseline.

## 15. Conclusion

The investigation identified 175 source IP addresses meeting the explicit-event brute-force detection threshold and a separate compressed Syslog evidence stream representing 184,011 additional failed-password repetitions.

The evidence supports a true-positive classification for concentrated SSH authentication failure detection.

However, the available records do not establish attacker identity, successful unauthorized access, or account compromise.

The case demonstrates a reproducible SSH authentication detection workflow while preserving the distinction between suspicious behavior and a confirmed security incident.

**Project:** Cyberion ThreatShield
**Case:** CYB-IR-001
**Status:** Investigation documented; compromise not established
