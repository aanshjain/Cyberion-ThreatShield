# PB-002: Suspicious SSH Authentication Success Response Playbook

## 1. Purpose

Define a structured response procedure for investigating successful SSH authentication events that occur after repeated failures or originate from unusual sources.

## 2. Scope

Applies to Linux systems and security monitoring pipelines collecting SSH authentication logs.

Related detections:
- SSH Successful Password Authentication.
- SSH Failed Authentication Followed by Successful Authentication.
- SSH Brute Force From Single Source IP.

MITRE ATT&CK context:
- T1110.001 — Brute Force: Password Guessing.
- T1078 — Valid Accounts.

T1078 is an investigative context when account misuse is suspected. A successful authentication event alone does not establish abuse of a valid account.

## 3. Trigger Conditions

Initiate investigation when:
- A successful SSH authentication follows repeated failures from the same source IP and username.
- A successful login originates from an unusual source or location.
- A privileged account authenticates unexpectedly.
- A successful session is followed by unusual process or network activity.
- Authentication behavior deviates significantly from the account's normal baseline.

The project correlation rule uses a 30-minute window for failed-to-successful authentication sequences. This is an analytical starting point, not a universal production threshold.

## 4. Initial Triage

Record:
- Alert and incident identifiers.
- Source IP and destination hostname.
- Username and account privilege level.
- Authentication method.
- Timestamp and timezone confidence.
- SSH process ID and source port, if available.
- Number of preceding failures.
- Correlation window and detection rule.

Preserve original authentication messages and relevant host logs.

## 5. Investigation Procedure

### 5.1 Validate Authentication

1. Confirm that the event represents successful authentication.
2. Review preceding failed authentication events.
3. Verify whether the source IP and username match across the sequence.
4. Identify whether multiple sessions or SSH processes are involved.
5. Check whether the account owner recognizes the activity.
6. Review known VPN, NAT, bastion and automation infrastructure.

### 5.2 Review Account Context

- Determine whether the account is privileged, personal or service-related.
- Review recent password and SSH-key changes.
- Identify unexpected account creation or group membership changes.
- Review authorized_keys and SSH configuration changes.
- Check for unexpected use of dormant accounts.

### 5.3 Review Post-Authentication Activity

Where endpoint and session telemetry are available, inspect:
- Shell and command execution.
- Privilege escalation.
- File creation and modification.
- New services, scheduled tasks or persistence mechanisms.
- Outbound network connections.
- Access to sensitive files and systems.
- Further authentication attempts from the session.

Authentication logs alone cannot establish what happened after a successful login.

### 5.4 Correlate Supporting Evidence

Correlate with:
- Endpoint detection and response telemetry.
- Process execution records.
- VPN and firewall logs.
- Identity provider events.
- Account management audit records.
- File integrity monitoring.

## 6. Severity Guidance

| Severity | Example condition |
|---|---|
| Critical | Confirmed unauthorized privileged access with ongoing impact |
| High | Successful authentication followed by corroborating suspicious activity |
| Medium | Unusual successful authentication with preceding failures, but no confirmed impact |
| Low | Login explained by legitimate user activity or approved automation |

## 7. Containment

If unauthorized access is suspected or confirmed:

1. Preserve authentication and endpoint evidence.
2. Contact the account owner or responsible administrator through an independent channel.
3. Restrict or disable the affected account when justified.
4. Revoke active SSH sessions.
5. Remove or revoke unauthorized SSH keys.
6. Restrict suspicious source access where appropriate.
7. Protect related privileged credentials.

Avoid disabling critical service accounts without understanding service dependencies and obtaining appropriate authorization.

## 8. Eradication

After confirming unauthorized access:

1. Reset compromised credentials.
2. Remove unauthorized SSH keys and accounts.
3. Investigate persistence and privilege changes.
4. Remove malicious processes, files or configurations.
5. Review other systems accessed using the same credentials.
6. Patch vulnerabilities or correct exposed configurations that enabled access.

## 9. Recovery

1. Restore legitimate account access securely.
2. Reissue credentials and SSH keys where required.
3. Verify SSH access restrictions and MFA controls.
4. Confirm that unauthorized sessions and persistence mechanisms are removed.
5. Monitor subsequent authentication and process activity.
6. Obtain system-owner confirmation before closing the incident.

## 10. Communications

Notify:
- Incident response personnel.
- Account owner and system owner.
- Identity and access management team.
- Infrastructure administrators.
- Management if privileged access or sensitive assets are affected.

Provide the observed authentication sequence, evidence confidence, account scope, confirmed impact, containment actions and outstanding questions.

Do not communicate suspected compromise as confirmed compromise without corroborating evidence.

## 11. Closure Criteria

The case may be closed when:
- The successful authentication has been assessed.
- The account owner or responsible team has been consulted where possible.
- Post-authentication activity has been reviewed to the extent telemetry permits.
- Unauthorized access has been contained if confirmed.
- Credentials and keys have been secured where necessary.
- The incident classification and remaining evidence gaps are documented.

## 12. Project Evidence and References

- `threat_hunting/ssh_bruteforce_hunt_02.md`
- `incident_cases/CASE-002-ssh-failure-success.md`
- `threat_hunting/scripts/analyze_failed_then_success.py`
- `sigma_rules/openssh/ssh_brute_force.yml`

**Owner:** Cyberion ThreatShield Detection Engineering
**Document ID:** PB-002
**Version:** 1.0
