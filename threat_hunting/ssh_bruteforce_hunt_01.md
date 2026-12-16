# Threat Hunt 01: SSH Password Guessing and Concentrated Authentication Failures

## 1. Executive Summary

This investigation analyzes SSH authentication activity in the LogHub OpenSSH dataset to identify potential password-guessing and brute-force behavior.

The analysis uses two evidence streams:

1. Explicit SSH authentication events with individual timestamps.
2. Compressed Syslog message records representing repeated authentication failures.

The explicit-event detector identified 175 source IP addresses with at least 10 failed password events in a five-minute rolling window. The highest observed peak was 161 failures from a single source IP.

A separate analysis identified 36,967 compressed failed-password records representing 184,011 additional repetitions across 296 source IP addresses.

These findings indicate concentrated SSH authentication failure activity. They do not independently establish attacker identity, successful compromise, or malicious intent for every source IP.

## 2. Objective

Identify source IP addresses exhibiting repeated SSH password authentication failures and assess whether the observed activity is consistent with password guessing or brute-force behavior.

## 3. Hunting Hypothesis

A small number of source IP addresses may generate disproportionately high volumes of failed SSH password authentication attempts, potentially indicating automated password guessing or brute-force activity.

The investigation tests this hypothesis using explicit authentication events and separately analyzes compressed Syslog repetitions.

## 4. Dataset Description

- Dataset: LogHub OpenSSH
- Source: https://github.com/logpai/loghub
- Local file: datasets/openssh.log
- Approximate records: 655,147 lines
- Log format: Traditional Syslog-style SSH authentication records.

Relevant event messages include:

- Failed password
- Invalid user
- Accepted password
- Authentication failure
- Connection closed
- Received disconnect
- message repeated N times

The dataset's individual log lines do not contain explicit years or timezone information.

## 5. Methodology

### 5.1 Explicit Event Parsing

A Python parser extracts explicit SSH authentication events and records:

- Timestamp
- Source IP
- Username
- Event type (FAILED or SUCCESS)
- Original message

The parser generated:

- 197,394 explicit FAILED events
- 182 explicit SUCCESS events
- 197,576 parsed authentication events in total

### 5.2 Brute-Force Detection

A Python detection script groups explicit failed authentication events by source IP.

Detection criteria:

- Minimum failures: 10
- Time window: 5 minutes
- Window type: Rolling window
- Grouping: Source IP

For each source IP, events are sorted by their reconstructed timestamps and evaluated using a sliding-window approach.

The detector does not include compressed repetition counts in its five-minute calculation because individual event timestamps are unavailable for those repetitions.

### 5.3 Compressed Syslog Analysis

Syslog may suppress repeated identical messages and represent them using records such as:

message repeated 5 times: [ Failed password for root from 5.36.59.76 port 42393 ssh2]

The investigation separately extracts:

- Source IP
- Number of compressed records
- Number of represented repetitions

The reported repetition count is treated as additional represented occurrences, not as individually timestamped events.

## 6. Findings

### 6.1 Explicit Authentication Event Detection

| Metric | Result |
|---|---:|
| Unique source IPs | 1,007 |
| IPs meeting detection threshold | 175 |
| Threshold | 10 failures |
| Window | 5 minutes |
| Highest observed peak | 161 failures |

Top observed source IPs:

| Source IP | Peak failures |
|---|---:|
| 183.63.110.206 | 161 |
| 60.2.12.12 | 160 |
| 183.63.172.52 | 153 |
| 183.62.140.253 | 151 |
| 119.1.109.20 | 151 |
| 14.116.171.251 | 150 |
| 183.238.178.195 | 149 |
| 183.129.154.138 | 140 |
| 183.129.173.73 | 138 |
| 183.57.42.19 | 138 |

Evidence file:

threat_hunting/ssh_bruteforce_alerts.csv

### 6.2 Compressed Authentication Failure Analysis

| Metric | Result |
|---|---:|
| Compressed failed-password records | 36,967 |
| Represented repetitions | 184,011 |
| Unique source IPs | 296 |

Top source IPs by represented repetitions:

| Source IP | Represented repetitions |
|---|---:|
| 59.63.188.30 | 71,910 |
| 58.242.83.25 | 35,955 |
| 218.65.30.30 | 20,913 |
| 218.87.109.156 | 17,806 |
| 182.100.67.120 | 15,420 |
| 182.100.67.52 | 8,486 |

The six leading source IPs account for approximately 92.7% of represented compressed repetitions.

Evidence file:

threat_hunting/compressed_ssh_failures_by_ip.csv

### 6.3 Interpretation

The explicit-event results demonstrate repeated SSH authentication failures concentrated among a subset of source IP addresses.

The compressed-event results independently show substantial repetition volume concentrated among a small number of source IPs.

Together, these findings support the hunting hypothesis that the dataset contains concentrated SSH password-guessing-like activity.

However, source IP concentration alone does not prove that all activity originated from distinct attackers or that any account was compromised.

## 7. MITRE ATT&CK Mapping

Potential mapping:

- T1110.001 — Brute Force: Password Guessing

This mapping is based on repeated failed password authentication attempts. It is a behavioral hypothesis, not definitive attribution.

Reference: https://attack.mitre.org/techniques/T1110/001/

## 8. Limitations and Data Quality

1. The dataset does not provide explicit years in individual Syslog timestamps.
2. The detector uses inferred placeholder years, beginning with December 2016 and applying one December-to-January transition to January 2017.
3. The reconstructed dates are not independently verified calendar dates.
4. Six out-of-order timestamp records were observed during parsing.
5. Compressed repetition records do not preserve individual timestamps for each represented occurrence.
6. The compressed repetitions are therefore excluded from exact five-minute rolling-window detection.
7. The analysis is based on a historical dataset and may not represent modern SSH traffic.
8. A failed authentication attempt does not establish a successful compromise.
9. The initial threshold is an analytical starting point, not a production-validated detection threshold.
10. Source IP addresses may represent shared infrastructure, proxies, or NAT gateways.

## 9. Recommendations

1. Investigate high-volume source IP addresses using additional network and endpoint telemetry.
2. Correlate failed authentication activity with successful logins and subsequent account activity.
3. Consider account lockout policies and rate limiting where operationally appropriate.
4. Deploy SSH key-based authentication and disable password authentication where feasible.
5. Monitor repeated authentication failures across multiple usernames and source IP addresses.
6. Tune thresholds against normal authentication baselines to reduce false positives.
7. Preserve raw Syslog records and parsing metadata for reproducibility.

## 10. Reproducibility

Scripts:

- threat_hunting/scripts/parse_openssh.py
- threat_hunting/scripts/detect_ssh_bruteforce.py

Generated evidence:

- threat_hunting/openssh_parsed_events.jsonl
- threat_hunting/ssh_bruteforce_alerts.csv
- threat_hunting/compressed_ssh_failures_by_ip.csv

The raw dataset remains local and is not intended for Git version control.

## 11. Conclusion

The investigation identified substantial SSH authentication failure activity, including 175 source IP addresses meeting the explicit-event detection threshold and 184,011 represented repetitions in compressed Syslog records.

The findings are consistent with password-guessing or brute-force-like behavior. Additional telemetry and correlation are required to establish compromise, attribution, and operational impact.
