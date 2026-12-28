import unittest

from threat_hunting.scripts.detect_sysmon_suspicious_lineage import (
    detect_suspicious_lineage,
)


def make_record(event_id, parent_image=None, image="cmd.exe"):
    return {
        "record_number": 1,
        "event_id": str(event_id),
        "timestamp": "2020-10-05 20:43:58.450239+00:00",
        "computer": "TEST-PC",
        "event_data": {
            "Image": image,
            "CommandLine": image,
            "ParentImage": parent_image,
            "User": "TEST-PC\\user",
            "IntegrityLevel": "High",
        },
    }


class TestSysmonSuspiciousLineage(unittest.TestCase):

    def test_akagi_parent_detected(self):
        records = [
            make_record(
                "1",
                r"C:\Users\test\Akagi_64.exe",
                "Taskmgr.exe",
            )
        ]
        alerts = detect_suspicious_lineage(records)
        self.assertEqual(len(alerts), 1)

    def test_case_insensitive_detection(self):
        records = [
            make_record(
                "1",
                r"C:\Users\test\AKAGI_64.EXE",
                "Taskmgr.exe",
            )
        ]
        self.assertEqual(len(detect_suspicious_lineage(records)), 1)

    def test_unrelated_parent_not_detected(self):
        records = [
            make_record(
                "1",
                r"C:\Windows\explorer.exe",
                "cmd.exe",
            )
        ]
        self.assertEqual(detect_suspicious_lineage(records), [])

    def test_process_access_event_excluded(self):
        records = [
            make_record(
                "10",
                r"C:\Users\test\Akagi_64.exe",
                "cmd.exe",
            )
        ]
        self.assertEqual(detect_suspicious_lineage(records), [])

    def test_missing_parent_not_detected(self):
        records = [make_record("1", None, "cmd.exe")]
        self.assertEqual(detect_suspicious_lineage(records), [])


if __name__ == "__main__":
    unittest.main()
