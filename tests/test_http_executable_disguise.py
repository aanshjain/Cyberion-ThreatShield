import unittest

from threat_hunting.scripts.detect_http_executable_disguise import (
    detect_executable_disguise,
    get_url_extension,
)


def make_record(uri, executable=1, magic_extension="EXE"):
    return {
        "timestamp": "08/10/11 09:06:36",
        "domain": "example.test",
        "server_ip": "192.0.2.10:80",
        "uri": uri,
        "response_type": "application/octet-stream",
        "is_executable": executable,
        "magic_extension": magic_extension,
        "sha256": "test-hash",
    }


class TestHTTPExecutableDisguise(unittest.TestCase):

    def test_jpg_disguised_executable_detected(self):
        alerts = detect_executable_disguise([
            make_record("/download.jpg")
        ])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["url_extension"], "jpg")

    def test_gif_disguised_executable_detected(self):
        alerts = detect_executable_disguise([
            make_record("/image.gif?token=123")
        ])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["url_extension"], "gif")

    def test_normal_exe_download_not_flagged(self):
        alerts = detect_executable_disguise([
            make_record("/download.exe")
        ])
        self.assertEqual(len(alerts), 0)

    def test_non_executable_binary_not_flagged(self):
        alerts = detect_executable_disguise([
            make_record("/document.bin", executable=None,
                        magic_extension="BINARY")
        ])
        self.assertEqual(len(alerts), 0)

    def test_query_parameters_are_ignored(self):
        self.assertEqual(
            get_url_extension("/folder/file.jpg?x=123"),
            "jpg",
        )

    def test_missing_extension_detected(self):
        alerts = detect_executable_disguise([
            make_record("/download")
        ])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["url_extension"], "")


    def test_allowlisted_domain_is_suppressed(self):
        record = make_record("/download.jpg")
        alerts = detect_executable_disguise(
            [record],
            allowlisted_domains={"example.test"}
        )
        self.assertEqual(len(alerts), 0)

    def test_empty_allowlist_preserves_detection(self):
        record = make_record("/download.jpg")
        alerts = detect_executable_disguise(
            [record],
            allowlisted_domains=set()
        )
        self.assertEqual(len(alerts), 1)


if __name__ == "__main__":
    unittest.main()
