
import csv
import io
import json
import re
from collections import defaultdict, deque
from datetime import datetime, timedelta

import pandas as pd
import plotly.express as px
import streamlit as st


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="Cyberion ThreatShield",
    page_icon="🛡️",
    layout="wide",
)

DEFAULT_THRESHOLD = 10
DEFAULT_WINDOW = 5

SYSLOG_TIMESTAMP = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)

LOG_PATTERNS = {
    "FAILED": re.compile(
        r"Failed password for (?:invalid user )?"
        r"(?P<username>\S+) from (?P<src_ip>\S+) port \d+ ssh2"
    ),
    "SUCCESS": re.compile(
        r"Accepted password for (?P<username>\S+) "
        r"from (?P<src_ip>\S+) port \d+ ssh2"
    ),
}


# --------------------------------------------------
# PARSING
# --------------------------------------------------

def parse_raw_logs(content):
    events = []
    malformed = 0
    other = 0

    for line in content.splitlines():
        timestamp_match = SYSLOG_TIMESTAMP.search(line)

        if not timestamp_match:
            malformed += 1
            continue

        matched = False

        for event_type, pattern in LOG_PATTERNS.items():
            match = pattern.search(line)

            if match:
                events.append({
                    "timestamp": timestamp_match.group("timestamp"),
                    "username": match.group("username"),
                    "src_ip": match.group("src_ip"),
                    "event_type": event_type,
                    "message": line.strip(),
                })
                matched = True
                break

        if not matched:
            other += 1

    return events, malformed, other


def parse_jsonl(content):
    events = []
    malformed = 0

    for line in content.splitlines():
        if not line.strip():
            continue

        try:
            event = json.loads(line)

            required = ["timestamp", "username", "src_ip", "event_type"]

            if not all(key in event for key in required):
                malformed += 1
                continue

            if event["event_type"] not in ("FAILED", "SUCCESS"):
                malformed += 1
                continue

            events.append(event)

        except (json.JSONDecodeError, TypeError):
            malformed += 1

    return events, malformed, 0


# --------------------------------------------------
# TIMESTAMP RECONSTRUCTION
# --------------------------------------------------

def reconstruct_timestamps(events):
    current_year = 2016
    previous_timestamp = None
    reconstructed = []

    for event in events:
        try:
            parsed = datetime.strptime(
                f"{event['timestamp']} 2016",
                "%b %d %H:%M:%S %Y",
            )
        except (ValueError, TypeError):
            continue

        if (
            previous_timestamp is not None
            and previous_timestamp.month == 12
            and parsed.month == 1
            and parsed.day < 15
        ):
            current_year += 1

        timestamp = parsed.replace(year=current_year)
        previous_timestamp = timestamp

        reconstructed.append({
            **event,
            "datetime": timestamp,
        })

    return reconstructed


# --------------------------------------------------
# BRUTE FORCE DETECTION
# --------------------------------------------------

def detect_bruteforce(events, threshold, window_minutes):
    grouped = defaultdict(list)

    for event in events:
        if event["event_type"] == "FAILED":
            grouped[event["src_ip"]].append(event)

    alerts = []
    duration = timedelta(minutes=window_minutes)

    for src_ip, ip_events in grouped.items():
        ip_events.sort(key=lambda x: x["datetime"])

        window = deque()
        peak_count = 0
        peak_start = None
        peak_end = None

        for event in ip_events:
            timestamp = event["datetime"]
            window.append(event)

            while (
                window
                and timestamp - window[0]["datetime"] > duration
            ):
                window.popleft()

            if len(window) > peak_count:
                peak_count = len(window)
                peak_start = window[0]["datetime"]
                peak_end = timestamp

        if peak_count >= threshold:
            alerts.append({
                "source_ip": src_ip,
                "failed_attempts_in_peak_window": peak_count,
                "window_start": peak_start,
                "window_end": peak_end,
                "threshold": threshold,
                "window_minutes": window_minutes,
                "rule_name": "SSH Brute Force Detection",
            })

    alerts.sort(
        key=lambda x: x["failed_attempts_in_peak_window"],
        reverse=True,
    )

    return alerts


# --------------------------------------------------
# DASHBOARD UI
# --------------------------------------------------

st.title("🛡️ Cyberion ThreatShield")
st.caption("SSH Authentication Monitoring & Brute-Force Detection")

st.divider()

with st.sidebar:
    st.header("Detection Settings")

    threshold = st.number_input(
        "Failed login threshold",
        min_value=2,
        max_value=100,
        value=DEFAULT_THRESHOLD,
    )

    window_minutes = st.number_input(
        "Time window (minutes)",
        min_value=1,
        max_value=60,
        value=DEFAULT_WINDOW,
    )

    st.divider()

    st.markdown("### Supported Formats")
    st.markdown("- Linux/OpenSSH auth.log")
    st.markdown("- Parsed JSONL events")

    st.info(
        "Only analyse authentication logs from systems "
        "you own or have permission to inspect."
    )


uploaded_file = st.file_uploader(
    "Upload an authentication log file",
    type=["log", "txt", "jsonl"],
)

if uploaded_file is None:
    st.info("Upload an authentication log or parsed JSONL file to begin.")

    st.markdown("### How it works")
    st.write(
        "Upload → Parse → Analyse → Detect → Visualise → Export"
    )

    st.stop()


# --------------------------------------------------
# FILE PROCESSING
# --------------------------------------------------

try:
    content = uploaded_file.getvalue().decode("utf-8", errors="replace")

    if not content.strip():
        st.error("The uploaded file is empty.")
        st.stop()

    if uploaded_file.name.lower().endswith(".jsonl"):
        events, malformed, other = parse_jsonl(content)
    else:
        events, malformed, other = parse_raw_logs(content)

    if not events:
        st.error("No valid authentication events were found.")
        st.write(f"Malformed records: {malformed}")
        st.write(f"Other records: {other}")
        st.stop()

    reconstructed = reconstruct_timestamps(events)

    if not reconstructed:
        st.error("Could not reconstruct valid event timestamps.")
        st.stop()

except Exception as error:
    st.error(f"Unable to process file: {error}")
    st.stop()


# --------------------------------------------------
# ANALYSIS
# --------------------------------------------------

df = pd.DataFrame(reconstructed)

df["datetime"] = pd.to_datetime(df["datetime"])

total_logins = len(df)
failed_logins = int((df["event_type"] == "FAILED").sum())
successful_logins = int((df["event_type"] == "SUCCESS").sum())

alerts = detect_bruteforce(
    reconstructed,
    int(threshold),
    int(window_minutes),
)

alert_count = len(alerts)


# --------------------------------------------------
# SUMMARY METRICS
# --------------------------------------------------

st.subheader("Security Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Logins", total_logins)
col2.metric("Failed Logins", failed_logins)
col3.metric("Successful Logins", successful_logins)
col4.metric("Brute-Force Alerts", alert_count)

st.caption(
    f"Detection rule: {threshold} or more failed attempts "
    f"within {window_minutes} minutes from one source IP."
)

st.divider()


# --------------------------------------------------
# FAILED LOGIN CHART
# --------------------------------------------------

st.subheader("Failed Login Activity Over Time")

failed_df = df[df["event_type"] == "FAILED"].copy()

if not failed_df.empty:
    failed_df["time_bucket"] = (
        failed_df["datetime"].dt.floor("min")
    )

    chart_data = (
        failed_df.groupby("time_bucket")
        .size()
        .reset_index(name="failed_attempts")
    )

    fig = px.line(
        chart_data,
        x="time_bucket",
        y="failed_attempts",
        markers=True,
        title="Failed Authentication Attempts Per Minute",
        labels={
            "time_bucket": "Time",
            "failed_attempts": "Failed Attempts",
        },
    )

    fig.update_layout(
        template="plotly_dark",
        height=400,
    )

    st.plotly_chart(fig, use_container_width=True)

else:
    st.info("No failed login events found in this file.")


st.divider()


# --------------------------------------------------
# FLAGGED IP TABLE
# --------------------------------------------------

st.subheader("Detected Suspicious IP Addresses")

if alerts:
    alert_df = pd.DataFrame(alerts)

    display_df = alert_df.copy()

    display_df["window_start"] = (
        display_df["window_start"].astype(str)
    )

    display_df["window_end"] = (
        display_df["window_end"].astype(str)
    )

    st.dataframe(
        display_df,
        use_container_width=True,
        hide_index=True,
    )

    csv_buffer = io.StringIO()

    alert_df.to_csv(csv_buffer, index=False)

    json_data = json.dumps(
        alerts,
        indent=4,
        default=str,
    )

    col1, col2 = st.columns(2)

    col1.download_button(
        "Download Alerts CSV",
        data=csv_buffer.getvalue(),
        file_name="alerts.csv",
        mime="text/csv",
    )

    col2.download_button(
        "Download Alerts JSON",
        data=json_data,
        file_name="alerts.json",
        mime="application/json",
    )

else:
    st.success("No source IPs crossed the configured threshold.")


st.divider()


# --------------------------------------------------
# DATA QUALITY
# --------------------------------------------------

st.subheader("Data Quality")

col1, col2, col3 = st.columns(3)

col1.metric("Valid Events", len(reconstructed))
col2.metric("Malformed Records", malformed)
col3.metric("Other Records", other)

st.caption(
    "Note: Syslog timestamps do not contain a year or timezone. "
    "The dashboard reconstructs years from December-to-January "
    "transitions using 2016 as the starting year. Treat the resulting "
    "timeline as an approximation, not authoritative incident time."
)

st.divider()

st.caption(
    "Cyberion ThreatShield | Educational Cybersecurity Project"
)
