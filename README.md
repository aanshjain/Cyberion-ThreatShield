🛡️ Cyberion ThreatShield

SSH Authentication Monitoring and Brute-Force Detection System

Cyberion ThreatShield is a Python-based cybersecurity project designed to analyse authentication logs, identify suspicious repeated login failures, and generate security alerts. It combines log parsing, detection engineering, Sigma rules, automated reporting and an interactive Streamlit dashboard.

Project Overview

The project follows a four-stage workflow:

Log Analysis and Preparation: Inspect authentication datasets and extract structured events.

Detection Engineering: Identify repeated failed SSH logins using a configurable rolling time window and Sigma rules.

Real Log Formats and Alert Reports: Support authentication log formats and export security findings.

Dashboard and Incident Summary: Visualise authentication activity and document security findings.

Features

OpenSSH authentication log parsing.

Structured authentication event extraction.

SSH brute-force detection using configurable thresholds.

Rolling five-minute detection window by default.

Source-IP-based detection.

Sigma detection rules mapped to MITRE ATT&CK.

CSV and JSON alert reporting.

Interactive Streamlit dashboard.

Failed-login activity visualisation.

Suspicious source-IP identification.

Incident summary with defensive recommendations.

Automated tests using pytest.

Technology Stack

Technology

Purpose

Python

Core implementation

Regular Expressions

Log parsing

Pandas

Data processing

Streamlit

Interactive dashboard

Plotly

Data visualisation

Sigma

Detection rule definitions

pytest

Automated testing

JSON / CSV

Structured data and alert exports

Repository Structure

Cyberion-ThreatShield/
│
├── coverage_matrix/
├── data_dictionary/
├── datasets/
├── documentation/
├── sigma_rules/
│   └── openssh/
│       └── ssh_brute_force.yml
│
├── dashboard/
│   └── app.py
│
├── threat_hunting/
│   ├── scripts/
│   ├── ssh_bruteforce_hunt_01.md
│   ├── ssh_bruteforce_hunt_02.md
│   └── ssh_bruteforce_alerts.csv
│
├── tests/
│   ├── test_sigma_rules.py
│   └── test_ssh_bruteforce.py
│
├── INCIDENT.md
├── requirements.txt
└── README.md

Installation

Clone the repository:

git clone https://github.com/aanshjain/Cyberion-ThreatShield.git
cd Cyberion-ThreatShield

Create a virtual environment:

python3 -m venv .venv
source .venv/bin/activate

Install dependencies:

pip install -r requirements.txt

Running the Dashboard

Start the Streamlit application:

streamlit run dashboard/app.py

Open the local URL displayed in the terminal.

Upload either:

A Linux/OpenSSH authentication log (.log or .txt).

A parsed JSONL authentication event file (.jsonl).

The dashboard displays:

Total authentication events.

Failed and successful logins.

Brute-force detection alerts.

Failed authentication activity over time.

Flagged source IP addresses.

Downloadable CSV and JSON alert reports.

Detection Logic

The default SSH brute-force detection configuration is:

Parameter

Default

Failed login threshold

10

Time window

5 minutes

Grouping

Source IP

Detection type

Rolling-window analysis

An alert is generated when a source IP records at least 10 failed authentication attempts within a rolling five-minute period.

Testing

Run the automated test suite:

python3 -m pytest -v

The existing test suite validates detection thresholds, time-window behaviour, independent source-IP grouping, successful-login exclusion, timestamp rollover and Sigma rule parsing.

Incident Analysis

Refer to INCIDENT.md for:

Dataset statistics.

Highest-volume suspicious source IPs.

Detection timeline.

Potential security impact.

Defensive recommendations.

Analysis limitations.

Ethical and Legal Notice

This project is intended for educational and defensive cybersecurity purposes.

Only analyse authentication logs from systems you own or have explicit permission to inspect. Do not use the project to access, attack or monitor systems without authorisation.

The included datasets are used for security research and detection-engineering exercises. Avoid committing real usernames, sensitive authentication records or personally identifiable information.

Project Status

Cyberion ThreatShield — Four-Week Cybersecurity Internship Project

The project covers authentication log analysis, detection engineering, alert reporting, dashboard visualisation and incident documentation.

Developed by Aansh Jain
B.Tech Computer Science and Engineering
Jaypee University of Information Technology