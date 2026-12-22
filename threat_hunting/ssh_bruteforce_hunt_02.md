# Threat Hunt 02: SSH Authentication Failure and Success Correlation

## 1. Executive Summary

This investigation examines SSH authentication events in the LogHub OpenSSH dataset to determine whether failed password attempts are followed by successful authentication from the same source IP and username.

The analysis identified eight source IP addresses with both failed and successful authentication events.

A thirty-minute correlation analysis produced 33 failed-to-successful event pairs. Of these, 32 involved the same username.

A stricter five-minute analysis identified 23 successful authentication events preceded by failures for the same source IP and username. Only one event had at least three preceding failures, and none had five or more.

The findings provide authentication context for further investigation but do not establish that any account was compromised.

## 2. Objective

Investigate whether failed SSH password authentication events are followed by successful authentication from the same source IP and username.

The investigation aims to distinguish ordinary authentication retries from potentially suspicious authentication sequences.

## 3. Hunting Hypothesis

A source IP generating repeated failed password authentication attempts against an account may subsequently authenticate successfully to that same account.

Such a sequence may warrant investigation, particularly when the number of preceding failures is high.

However, a small number of failures followed by success may simply represent legitimate password entry mistakes.

## 4. Dataset and Event Fields

- Dataset: LogHub OpenSSH
- Parsed input: `threat_hunting/openssh_parsed_events.jsonl`
- Event types: FAILED and SUCCESS

Relevant fields:

- `timestamp`
- `username`
- `src_ip`
- `event_type`
- `message`

The source Syslog timestamps do not contain explicit years or timezone information.

## 5. Methodology

### 5.1 Timestamp Reconstruction

The investigation uses the same December-to-January placeholder-year reconstruction approach as the existing brute-force detector.

The analysis sorts reconstructed events chronologically before evaluating authentication sequences.

The resulting dates are inferred and should not be treated as independently verified calendar timestamps.

### 5.2 IP-Level Co-occurrence

The first analysis identifies source IP addresses with at least one FAILED event and at least one SUCCESS event.

This establishes co-occurrence only; it does not establish event order.

### 5.3 Thirty-Minute Failed-to-Successful Correlation

For each successful authentication event, the analysis searches for preceding failed events from the same source IP within 30 minutes.

It also compares the failed and successful usernames.

The output counts possible event pairs. A single successful event may match multiple preceding failed events.

### 5.4 Five-Minute Same-User Analysis

A stricter analysis counts failed events for the same source IP and username during the five minutes preceding each successful authentication event.

The analysis reports the number of successful events with preceding failures and counts events meeting thresholds of 3, 5, and 10 failures.

## 6. Findings

### 6.1 IP-Level Co-occurrence

| Metric | Result |
|---|---:|
| Source IPs with both FAILED and SUCCESS events | 8 |

### 6.2 Thirty-Minute Correlation

| Metric | Result |
|---|---:|
| Failed-to-successful event pairs | 33 |
| Same-username pairs | 32 |
| Different-username pairs | 1 |
| Correlation window | 30 minutes |

### 6.3 Five-Minute Same-User Analysis

| Metric | Result |
|---|---:|
| Successful events preceded by failures | 23 |
| Events with at least 3 failures | 1 |
| Events with at least 5 failures | 0 |
| Events with at least 10 failures | 0 |

The strongest observed event involved:

- Source IP: `123.255.103.142`
- Username: `curi`
- Previous failed attempts: 4
- Successful authentication: `2016-12-20 17:26:55` (reconstructed timestamp)

### 6.4 Distinct SSH Sessions

Two successful authentication records from `61.187.54.9` were found at the same timestamp for username `curi`.

The records had different SSH process IDs and source ports:

- PID 8198, source port 15988.
- PID 8223, source port 17206.

These represent distinct SSH sessions, not duplicate records.

## 7. Interpretation

The dataset contains multiple cases where failed authentication is followed by successful authentication from the same source IP and username.

However, the five-minute analysis shows that most successful events had only one or two preceding failures.

Only one event had at least three preceding failures, and no event had five or more.

This pattern is compatible with ordinary password retries as well as other possible explanations. The available evidence is insufficient to classify these events as confirmed successful brute-force attacks.

## 8. MITRE ATT&CK Context

The investigation is related to:

- T1110.001 — Brute Force: Password Guessing.

Reference:

https://attack.mitre.org/techniques/T1110/001/

This is a behavioral context for repeated password failures, not a confirmed attribution.

Successful SSH authentication alone does not establish malicious use of SSH or lateral movement.

## 9. Limitations

1. Source timestamps do not contain explicit years or timezone information.
2. Placeholder-year reconstruction is used.
3. The analysis depends on chronological sorting of reconstructed timestamps.
4. A thirty-minute correlation pair is not necessarily a distinct successful session.
5. A failed authentication followed by success does not prove that the failures caused or enabled the success.
6. Source IP addresses may represent shared infrastructure or NAT gateways.
7. The historical dataset does not provide sufficient endpoint or session context to establish compromise.

## 10. Reproducibility

Analysis script:

`threat_hunting/scripts/analyze_failed_then_success.py`

Input:

`threat_hunting/openssh_parsed_events.jsonl`

The raw dataset and parsed JSONL are retained locally and are not intended for Git version control.

## 11. Conclusion

The investigation identified 33 possible failed-to-successful authentication pairs within 30 minutes, including 32 same-username pairs.

The stricter five-minute analysis identified 23 successful events preceded by same-user failures, but only one event had at least three preceding failures.

The findings are useful for authentication monitoring and correlation, but do not establish successful compromise.

The results support retaining successful SSH authentication visibility as a supporting detection capability rather than creating a high-confidence compromise alert from this evidence alone.
