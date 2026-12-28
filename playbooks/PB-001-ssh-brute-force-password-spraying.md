# PB-001: SSH Brute-Force and Password-Spraying Response Playbook

## 1. Purpose

Provide a repeatable response procedure for detecting and investigating suspicious SSH authentication failures, including brute-force-like activity and password-spraying behavior.

## 2. Scope

Applies to Linux systems exposing SSH authentication services and monitoring pipelines that collect SSH authentication logs.

Related detections:
- SSH Brute Force From Single Source IP.
- SSH Password Spraying from a Single Source IP.
- SSH Failed Password Authentication.

MITRE ATT&CK context:
- T1110.001 — Brute Force: Password Guessing.
- T1110.003 — Brute Force: Password Spraying.

## 3. Trigger Conditions

Initiate investigation when one or more of the following conditions occur:

| Detection | Initial project threshold |
|---|---|
| Repeated failures from one source IP | 10 failed events within 5 minutes |
| Password spraying from one source IP | 10 distinct usernames within 5 minutes |
| Unusual authentication failure volume | Significant deviation from the established baseline |
| Repeated failures followed by success | Correlated failed and successful authentication for the same IP and username |

These are project-specific analytical thresholds, not universally recommended production settings.

## 4. Initial Triage

1. Record the alert ID, detection time, hostname, source IP, destination host, username and event count.
2. Preserve the original authentication log records.
3. Determine whether the activity involves one username or multiple usernames.
4. Identify whether successful authentication events followed the failures.
5. Check whether the source IP belongs to a known VPN, corporate network, monitoring service or approved automation.
6. Compare the activity with historical authentication patterns.
7. Assign an investigation priority based on volume, account sensitivity, asset criticality and evidence of successful access.

## 5. Investigation Procedure

### 5.1 Source Analysis

- Identify the source IP and relevant network ownership information.
- Check whether the address is shared infrastructure, NAT, VPN or proxy infrastructure.
- Review the number and frequency of failed attempts.
- Identify whether multiple usernames were targeted.

### 5.2 Account Analysis

- Identify targeted accounts.
- Determine whether privileged or service accounts were targeted.
- Review recent successful authentication events.
- Check for unexpected authentication locations or access patterns.

### 5.3 Correlation Analysis

Correlate authentication failures with:
- Successful SSH authentication.
- Account changes and privilege changes.
- New SSH keys or authorized_keys modifications.
- Unusual process execution after login.
- Firewall and network connection records.

A successful login following failed attempts is a reason to investigate, not automatic proof of compromise.

## 6. Severity Guidance

| Severity | Example condition |
|---|---|
| Critical | Confirmed unauthorized privileged access or active compromise |
| High | Repeated authentication failures followed by suspicious successful access |
| Medium | Sustained brute-force-like or password-spraying activity without confirmed access |
| Low | Small number of failures consistent with ordinary user mistakes |

Final severity must consider asset criticality and corroborating evidence.

## 7. Containment

When activity is assessed as malicious or ongoing:

1. Apply temporary source-IP restrictions where appropriate and operationally safe.
2. Use rate limiting or progressive authentication delays.
3. Protect targeted accounts with temporary restrictions when justified.
4. If unauthorized access is confirmed, disable or restrict the affected account.
5. Revoke active sessions and credentials where necessary.
6. Preserve logs and relevant evidence before making disruptive changes.

Avoid broad IP blocking or aggressive account lockouts without assessing the risk of blocking legitimate users or causing denial of service.

## 8. Eradication

If compromise is confirmed:

1. Reset affected credentials.
2. Remove unauthorized SSH keys.
3. Review and remove unauthorized accounts.
4. Investigate persistence mechanisms and unauthorized configuration changes.
5. Patch exposed services where applicable.
6. Remove malicious artifacts identified during investigation.

Do not perform destructive remediation until evidence has been preserved and the scope is understood.

## 9. Recovery

1. Restore authorized account access.
2. Re-enable services after security checks.
3. Verify SSH configuration and authentication controls.
4. Confirm that unauthorized keys and accounts have been removed.
5. Monitor the affected system for repeated authentication attempts.
6. Confirm that legitimate users and services can authenticate successfully.

## 10. Communications

Notify:
- Security operations or incident response personnel.
- The affected system owner.
- Identity and access management personnel.
- Relevant infrastructure administrators.
- Management when critical services or sensitive accounts are affected.

Communications should include:
- Alert and incident reference.
- Affected hosts and accounts.
- Observed source IPs.
- Evidence and confidence level.
- Confirmed impact versus unverified suspicion.
- Containment actions and service impact.
- Next investigation steps.

## 11. Closure Criteria

Close the investigation when:
- Relevant evidence has been preserved.
- The source and affected accounts have been assessed.
- Any unauthorized access has been addressed.
- Containment and recovery actions have been verified.
- Detection tuning requirements have been documented.
- The final incident classification is recorded.

## 12. Project Evidence and References

- `threat_hunting/ssh_bruteforce_hunt_01.md`
- `threat_hunting/ssh_bruteforce_hunt_02.md`
- `incident_cases/CASE-001-ssh-brute-force.md`
- `incident_cases/CASE-002-ssh-failure-success.md`
- `threat_hunting/scripts/detect_ssh_bruteforce.py`
- `threat_hunting/scripts/detect_ssh_password_spraying.py`
- `sigma_rules/openssh/ssh_brute_force.yml`

**Owner:** Cyberion ThreatShield Detection Engineering
**Document ID:** PB-001
**Version:** 1.0
