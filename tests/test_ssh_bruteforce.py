import unittest
from datetime import datetime, timedelta

from threat_hunting.scripts.detect_ssh_bruteforce import (
    detect_bruteforce,
    reconstruct_timestamps,
)


BASE_TIME = datetime(2016, 12, 10, 10, 0, 0)


def make_event(src_ip, seconds, event_type="FAILED"):
    return {
        "src_ip": src_ip,
        "username": "testuser",
        "event_type": event_type,
        "datetime": BASE_TIME + timedelta(seconds=seconds),
    }


class TestSSHBruteForceDetection(unittest.TestCase):

    def test_below_threshold_no_alert(self):
        events = [
            make_event("192.0.2.1", i * 10)
            for i in range(9)
        ]

        alerts = detect_bruteforce(events)
        self.assertEqual(len(alerts), 0)

    def test_exactly_ten_failures_triggers_alert(self):
        events = [
            make_event("192.0.2.1", i * 20)
            for i in range(10)
        ]

        alerts = detect_bruteforce(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["failed_attempts_in_peak_window"], 10
        )

    def test_failures_spread_beyond_window_no_alert(self):
        events = [
            make_event("192.0.2.1", i * 40)
            for i in range(10)
        ]

        alerts = detect_bruteforce(events)
        self.assertEqual(len(alerts), 0)

    def test_source_ips_are_detected_independently(self):
        events = [
            make_event("192.0.2.1", i * 10)
            for i in range(10)
        ]

        events += [
            make_event("192.0.2.2", i * 10)
            for i in range(10)
        ]

        alerts = detect_bruteforce(events)

        self.assertEqual(len(alerts), 2)
        self.assertEqual(
            {alert["source_ip"] for alert in alerts},
            {"192.0.2.1", "192.0.2.2"}
        )

    def test_successful_logins_are_excluded(self):
        events = [
            make_event("192.0.2.1", i * 10, "SUCCESS")
            for i in range(20)
        ]

        alerts = detect_bruteforce(events)
        self.assertEqual(len(alerts), 0)

    def test_exact_five_minute_boundary_is_inclusive(self):
        seconds = [0, 30, 60, 90, 120, 150, 180, 210, 240, 300]

        events = [
            make_event("192.0.2.1", second)
            for second in seconds
        ]

        alerts = detect_bruteforce(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["failed_attempts_in_peak_window"], 10
        )
        self.assertEqual(
            alerts[0]["window_start"],
            BASE_TIME.isoformat()
        )
        self.assertEqual(
            alerts[0]["window_end"],
            (BASE_TIME + timedelta(minutes=5)).isoformat()
        )

    def test_timestamp_year_rollover(self):
        events = [
            {
                "timestamp": "Dec 31 23:59:00",
                "src_ip": "192.0.2.1",
                "event_type": "FAILED",
                "username": "testuser",
            },
            {
                "timestamp": "Jan 01 00:01:00",
                "src_ip": "192.0.2.1",
                "event_type": "FAILED",
                "username": "testuser",
            },
        ]

        reconstructed, rollovers, out_of_order = (
            reconstruct_timestamps(events)
        )

        self.assertEqual(rollovers, 1)
        self.assertEqual(out_of_order, 0)
        self.assertEqual(
            reconstructed[0]["datetime"].year, 2016
        )
        self.assertEqual(
            reconstructed[1]["datetime"].year, 2017
        )


if __name__ == "__main__":
    unittest.main()

