# MITRE ATT&CK Coverage Assessment

**Project:** Cyberion ThreatShield
**Assessment scope:** 20 MITRE ATT&CK Enterprise techniques

## 1. Coverage Summary

| Status | Techniques |
|---|---:|
| Covered | 0 |
| Partially Covered | 7 |
| Not Covered | 13 |
| **Total** | **20** |

## 2. Technique-Level Assessment

| ATT&CK ID | Technique | Tactic | Status | Detection Rule IDs |
|---|---|---|---|---|
| T1110.001 | Password Guessing | Credential Access | Partially Covered | 9f1e4e3a-7b21-4d18-9a42-7d9f31c8a101, 9f1e4e3a-7b21-4d18-9a42-7d9f31c8a102, 9f1e4e3a-7b21-4d18-9a42-7d9f31c8a104 |
| T1110.003 | Password Spraying | Credential Access | Partially Covered | 7b4d9f21-3e6a-4c82-9d15-8f2a6b7c4101, 7b4d9f21-3e6a-4c82-9d15-8f2a6b7c4102 |
| T1078 | Valid Accounts | Initial Access,  Persistence,  Privilege Escalation,  Defense Evasion | Partially Covered | 9f1e4e3a-7b21-4d18-9a42-7d9f31c8a103, 9f1e4e3a-7b21-4d18-9a42-7d9f31c8a104 |
| T1021.004 | SSH | Lateral Movement | Not Covered | None |
| T1071.001 | Web Protocols | Command and Control | Partially Covered | None |
| T1105 | Ingress Tool Transfer | Command and Control | Partially Covered | 6d1a2f40-8b35-4c71-9e20-5a7f3d8c2001, 6d1a2f40-8b35-4c71-9e20-5a7f3d8c2002, 6d1a2f40-8b35-4c71-9e20-5a7f3d8c2003, 6d1a2f40-8b35-4c71-9e20-5a7f3d8c2004, 6d1a2f40-8b35-4c71-9e20-5a7f3d8c2005 |
| T1059.003 | Windows Command Shell | Execution | Partially Covered | 8c2e1f40-6d31-4b75-9a12-3e8f5c7d1002, 8c2e1f40-6d31-4b75-9a12-3e8f5c7d1003 |
| T1548.002 | Bypass User Account Control | Privilege Escalation,  Defense Evasion | Partially Covered | 8c2e1f40-6d31-4b75-9a12-3e8f5c7d1001, 8c2e1f40-6d31-4b75-9a12-3e8f5c7d1004 |
| T1055 | Process Injection | Privilege Escalation,  Defense Evasion | Not Covered | None |
| T1047 | Windows Management Instrumentation | Execution | Not Covered | None |
| T1053.005 | Scheduled Task | Execution,  Persistence,  Privilege Escalation | Not Covered | None |
| T1082 | System Information Discovery | Discovery | Not Covered | None |
| T1033 | System Owner/User Discovery | Discovery | Not Covered | None |
| T1049 | System Network Connections Discovery | Discovery | Not Covered | None |
| T1016 | System Network Configuration Discovery | Discovery | Not Covered | None |
| T1003 | OS Credential Dumping | Credential Access | Not Covered | None |
| T1556.003 | Pluggable Authentication Modules | Credential Access,  Persistence,  Defense Evasion | Not Covered | None |
| T1567 | Exfiltration Over Web Service | Exfiltration | Not Covered | None |
| T1095 | Non-Application Layer Protocol | Command and Control | Not Covered | None |
| T1190 | Exploit Public-Facing Application | Initial Access | Not Covered | None |

## 3. Interpretation

- Covered requires relevant telemetry, implemented detection logic and validation for the assessed scope.
- Partially Covered indicates relevant telemetry or detection logic exists, but evidence or validation remains limited.
- Not Covered indicates the available evidence or detection capability is insufficient for the technique.
- A rule match does not independently prove malicious activity.
- Multiple rules matching the same event do not represent multiple independent incidents.

## 4. Assessment Limitations

This assessment is limited to the selected LogHub OpenSSH, CTU-13 Neris and Windows Sysmon datasets. It does not establish production detection effectiveness or prove that every listed ATT&CK technique occurred.

See `coverage_methodology.md` for the detailed assessment criteria.
