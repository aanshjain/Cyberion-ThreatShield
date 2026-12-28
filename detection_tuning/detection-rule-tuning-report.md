# Detection Rule Tuning Report

**Project:** Cyberion ThreatShield
**Phase:** Week 4 — Detection Engineering and Threat Hunting
**Date:** 28 December 2026

## 1. Purpose

This report documents three detection-tuning exercises performed against the available OpenSSH and CTU-13 telemetry.

The objective was to assess detection sensitivity, identify plausible false-positive conditions, evaluate alternative logic and thresholds, and document the trade-offs.

The results are based on the supplied datasets. A reduction in matching source IPs is not automatically a reduction in false positives: ground-truth labels were not available to establish that.

---

## 2. Tuning Exercise 1 — SSH Brute-Force Detection

### Detection objective

Identify a source IP generating repeated failed SSH password-authentication events within a five-minute window.

**Baseline configuration:**
- Event: Failed SSH password authentication.
- Grouping: Source IP.
- Window: 5 minutes.
- Threshold: 10 failed events.

### Baseline observations

The existing analysis identified 175 source IPs meeting the baseline threshold.

| Threshold | Source IPs meeting threshold | Retention vs baseline |
|---|---:|---:|
| 10 | 175 | 100% |
| 15 | 148 | 84.6% |
| 20 | 128 | 73.1% |

These figures represent source IPs whose recorded peak window met each threshold. They are not counts of unique attacks or confirmed incidents.

### False-positive scenarios

- Users repeatedly entering an incorrect password.
- Automated services retrying with outdated credentials.
- Shared NAT or proxy infrastructure combining activity from multiple users.
- Misconfigured SSH clients repeatedly attempting authentication.

### Tuning decision

Retain 10 failures within five minutes as the primary detection threshold.

A threshold of 15 can be considered a higher-confidence escalation criterion. The primary threshold was not raised because doing so would exclude source IPs with 10–14 failures in their peak window.

### Trade-off

A higher threshold reduces the number of source IPs surfaced but may miss lower-volume or slower brute-force activity. The available dataset does not establish which excluded IPs are benign.

---

## 3. Tuning Exercise 2 — SSH Password-Spraying Detection

### Detection objective

Identify a source IP attempting failed authentication against multiple distinct usernames within a five-minute window.

**Baseline configuration:**
- Event: Failed SSH password authentication.
- Grouping: Source IP.
- Counted field: Distinct usernames.
- Window: 5 minutes.
- Threshold: 10 distinct usernames.

### Baseline observations

The baseline analysis identified 70 source IPs meeting the threshold.

| Threshold | Source IPs meeting threshold | Retention vs baseline |
|---|---:|---:|
| 10 | 70 | 100% |
| 15 | 54 | 77.1% |
| 20 | 33 | 47.1% |

The detector counts distinct usernames, so repeated attempts against one username do not independently increase the distinct-username count.

### False-positive scenarios

- Shared NAT gateways or proxies serving multiple legitimate users.
- Approved administrative or account-maintenance automation.
- Security testing or authorized vulnerability assessments.
- Infrastructure where multiple legitimate users share a common source IP.

### Tuning decision

Retain the baseline threshold of 10 distinct usernames in five minutes.

A threshold of 15 is a candidate for higher-confidence escalation. Where operational context is available, enrich alerts with asset ownership, VPN/proxy information and approved scanner inventories.

### Trade-off

Increasing the threshold reduces the number of source IPs surfaced, but slower password-spraying activity may fall below the threshold. The dataset does not provide password values, so it cannot prove that the same password was used across accounts.

---

## 4. Tuning Exercise 3 — HTTP Executable-Disguise Detection

### Detection objective

Identify HTTP records where file metadata identifies an executable, but the requested URL does not use an `.exe` extension.

### Baseline logic

The detector:
1. Selects records with `is_executable = 1`.
2. Extracts the URL path extension, ignoring query parameters.
3. Checks whether the detected file extension is `exe`.
4. Flags records where the URL extension is not `exe`, including URLs with no extension.

### False-positive scenarios

- Legitimate software vendors using dynamic or extensionless download URLs.
- CDN or file-delivery infrastructure serving executable content under generic URL paths.
- Legitimate applications using misleading-looking but documented download endpoints.

### Tuning change implemented

Added an optional, analyst-controlled domain allowlist.

The detector now accepts an `allowlisted_domains` argument. Domains supplied in this list are normalized to lowercase and stripped of a trailing dot and simple port suffix before comparison.

The default allowlist is empty. Therefore, no domain is suppressed unless an analyst explicitly supplies it.

### Validation results

| Validation | Result |
|---|---:|
| Unit tests | 8 passed |
| CTU-13 records analysed | 786 |
| Executable-disguise indicators with default empty allowlist | 7 |
| Original indicators lost | 0 |

The seven original findings were preserved after the tuning change.

### Trade-off

An allowlist can reduce repeated alerts from verified legitimate infrastructure. However, an overly broad or stale allowlist could suppress future suspicious activity from a compromised or repurposed domain.

Allowlist entries should therefore be justified, narrowly scoped, periodically reviewed and time-limited where practical.

No CTU-13 domains were allowlisted during validation.

---

## 5. Summary of Tuning Decisions

| Detection | Baseline | Evaluation/change | Final decision |
|---|---|---|---|
| SSH brute force | 10 failures / 5 min | Compared thresholds 15 and 20 | Retain 10; consider 15 for escalation |
| SSH password spraying | 10 distinct usernames / 5 min | Compared thresholds 15 and 20 | Retain 10; consider 15 for escalation |
| HTTP executable disguise | Executable metadata + URL extension mismatch | Added optional domain allowlist | Implemented; empty by default |

## 6. Limitations

- The SSH threshold comparisons use peak-window source-IP counts, not complete alert-volume measurements.
- The available telemetry does not provide ground-truth labels for all suspicious source IPs.
- A lower number of detections does not, by itself, demonstrate improved precision or fewer false positives.
- The CTU-13 allowlist was tested using unit tests and the real dataset with an empty default allowlist. No legitimate domain was suppressed during the real-data validation.
- These findings describe the supplied datasets and should not be interpreted as proof of live-environment detection performance.

## 7. Conclusion

Three tuning exercises were completed across SSH brute-force detection, SSH password-spraying detection and HTTP executable-disguise detection.

The SSH exercises evaluated alternative thresholds and retained the original thresholds to avoid losing potentially meaningful lower-volume activity. The HTTP detector received an implemented optional domain allowlist, with all eight unit tests passing and all seven original CTU-13 indicators preserved.

The tuning decisions prioritize explainability and preserving detection coverage over reducing alert counts without supporting ground truth.
