import unittest

from datetime import datetime, timedelta

from threat_hunting.scripts.detect_ssh_password_spraying import (
    detect_password_spraying,
)


BASE_TIME = datetime(2016, 12, 10, 10, 0, 0)


def make_event(src_ip, username, seconds, event_type="FAILED"):
    return {
        "src_ip": src_ip,
        "username": username,
        "event_type": event_type,
        "datetime": BASE_TIME + timedelta(seconds=seconds),
    }


class TestSSHPasswordSpraying(unittest.TestCase):

    def test_below_threshold_no_alert(self):
        events = [
            make_event("192.0.2.1", f"user{i}", i * 10)
            for i in range(9)
        ]
        self.assertEqual(detect_password_spraying(events), [])

    def test_ten_distinct_usernames_triggers_alert(self):
        events = [
            make_event("192.0.2.1", f"user{i}", i * 10)
            for i in range(10)
        ]
        alerts = detect_password_spraying(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["distinct_usernames"], 10)

    def test_repeated_username_does_not_inflate_count(self):
        events = [
            make_event("192.0.2.1", "alice", i * 10)
            for i in range(20)
        ]
        self.assertEqual(detect_password_spraying(events), [])

    def test_successful_logins_are_excluded(self):
        events = [
            make_event("192.0.2.1", f"user{i}", i * 10, "SUCCESS")
            for i in range(20)
        ]
        self.assertEqual(detect_password_spraying(events), [])

    def test_events_outside_window_do_not_accumulate(self):
        events = [
            make_event("192.0.2.1", f"user{i}", i * 301)
            for i in range(10)
        ]
        self.assertEqual(detect_password_spraying(events), [])

    def test_exact_window_boundary_is_inclusive(self):
        seconds = [0, 30, 60, 90, 120, 150, 180, 210, 240, 300]
        events = [
            make_event("192.0.2.1", f"user{i}", second)
            for i, second in enumerate(seconds)
        ]
        alerts = detect_password_spraying(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["distinct_usernames"], 10)

    def test_source_ips_are_detected_independently(self):
        events = [
            make_event("192.0.2.1", f"user{i}", i * 10)
            for i in range(10)
        ]
        events += [
            make_event("192.0.2.2", f"user{i}", i * 10)
            for i in range(10)
        ]

        alerts = detect_password_spraying(events)
        self.assertEqual(len(alerts), 2)
        self.assertEqual(
            {alert["source_ip"] for alert in alerts},
            {"192.0.2.1", "192.0.2.2"},
        )


if __name__ == "__main__":
    unittest.main()
