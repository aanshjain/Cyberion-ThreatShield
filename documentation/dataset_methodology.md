# Dataset Selection and Methodology

## 1. Objective
Select three complementary telemetry sources for detection engineering and threat hunting.

## 2. Selected Telemetry Sources

### Source 1: Windows Event Logs
- Dataset: EVTX-ATTACK-SAMPLES
- Repository: https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
- Format: Windows EVTX files
- Purpose: Examine Windows security and Sysmon events, including process activity, logons and suspicious system behaviour.
- Limitation: Samples are associated with attack techniques and may not represent a balanced production environment.

### Source 2: Network Telemetry
- Dataset: CTU-13
- Official source: https://www.stratosphereips.org/datasets-ctu13/
- Format: PCAP and labelled network flow data
- Purpose: Examine network communication and botnet-related behaviour against normal and background traffic.
- Limitation: The captures date from 2011 and should not be treated as representative of all modern network environments.

### Source 3: Authentication Logs
- Dataset: LogHub OpenSSH
- Repository: https://github.com/logpai/loghub
- Format: OpenSSH server logs
- Collection period: More than 28 days
- Purpose: Examine SSH authentication activity, login failures, successful logins and related events.
- Limitation: The dataset is not labelled as a dedicated attack dataset. Suspicious behaviour must be investigated rather than assumed.

## 3. Selection Rationale
The three sources provide complementary visibility:
- Endpoint telemetry: activity on Windows systems.
- Network telemetry: communication between hosts.
- Authentication telemetry: remote access and login behaviour.

Together, they support investigation across endpoint, network and identity-related activity.

## 4. Handling and Validation
Before analysis:
- Record the original source and download date.
- Preserve original dataset files.
- Inspect file formats and sample records.
- Identify available timestamps, event identifiers, host details and network fields.
- Document missing, inconsistent or unavailable fields.
- Do not treat an event as malicious without supporting evidence.

## 5. Dataset References
- EVTX-ATTACK-SAMPLES: https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
- CTU-13: https://www.stratosphereips.org/datasets-ctu13/
- LogHub: https://github.com/logpai/loghub

LogHub datasets are provided for research and academic use. Cite the LogHub publication when using its data.
