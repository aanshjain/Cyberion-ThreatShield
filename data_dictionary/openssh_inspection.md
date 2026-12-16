# OpenSSH Dataset Inspection Report

## 1. Dataset Overview

- Dataset: LogHub OpenSSH
- Source: LogPAI LogHub
- Source URL: https://github.com/logpai/loghub
- Downloaded archive: SSH.tar.gz
- Extracted file: SSH.log
- Local project file: datasets/openssh.log
- Data type: Linux SSH authentication and system log messages
- Log format: Traditional syslog-style text

## 2. Processing Method

The OpenSSH archive was downloaded and extracted locally.
The extracted SSH.log file was inspected using Python.

The inspection counted selected authentication and connection
message patterns and extracted distinct IPv4 addresses appearing
in fields matching the pattern "from <IPv4 address>".

The analysis was based on message-level counts. These counts
should not be interpreted as unique authentication attempts.

## 3. Extraction Results

| Metric | Result |
|---|---:|
| Total log lines | 655147 |
| Unique source IPs in from fields | 1127 |

## 4. Event Distribution

| Event Pattern | Count |
|---|---:|
| Failed password | 197587 |
| Invalid user | 49472 |
| Accepted password | 182 |
| Accepted publickey | 0 |
| Authentication failure | 230673 |
| PAM check pass | 175273 |
| Connection closed | 68958 |
| Received disconnect | 48705 |
| Possible break-in warning | 19406 |

These are pattern-match counts. One authentication sequence may
generate multiple log messages.

## 5. Observed Log Structure

Example:

Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2

| Field | Example | Description |
|---|---|---|
| Timestamp | Dec 10 06:55:48 | Log timestamp |
| Hostname | LabSZ | Host generating the message |
| Process | sshd | SSH daemon |
| PID | 24200 | Process identifier |
| Event message | Failed password... | SSH event details |
| Username | webmaster | Account involved, when present |
| Source IP | 173.234.31.186 | Remote address, when present |
| Source port | 38926 | Remote port, when present |
| Protocol | ssh2 | SSH protocol version, when present |

## 6. Relevant Event Types

- Failed password: unsuccessful password authentication.
- Invalid user: authentication attempt using an unrecognized account.
- Accepted password: successful password authentication.
- Accepted publickey: successful public-key authentication.
- Authentication failure: PAM authentication failure message.
- PAM check pass: PAM authentication-related message.
- Connection closed: SSH connection termination.
- Received disconnect: remote disconnect message.
- Possible break-in warning: reverse DNS mapping warning.

## 7. Relevance to Threat Hunting

This dataset can support investigation of:

- Repeated failed SSH authentication attempts.
- Password-guessing activity from individual source IPs.
- Attempts involving invalid usernames.
- Successful authentication following repeated failures.
- Repeated activity across multiple source IP addresses.
- SSH connection and authentication event sequences.

These patterns are investigation leads, not confirmed detections.

## 8. Limitations

- The dataset is historical and should not be treated as representative
  of current enterprise SSH traffic.
- Message counts are not equivalent to unique authentication attempts.
- Multiple messages may describe a single authentication sequence.
- The initial IP extraction only counts IPv4 addresses matching
  the "from" pattern; it does not cover every possible address field.
- The inspected sample does not yet establish the complete
  authentication timeline or source-IP activity distribution.
- The log timestamps do not include an explicit year in each entry.
- Successful authentication does not independently establish
  malicious access.

## 9. Output Files

- Original extracted log: datasets/openssh.log
- Inspection report: data_dictionary/openssh_inspection.md

The raw log file is retained locally and should not be committed
to the public Git repository.
