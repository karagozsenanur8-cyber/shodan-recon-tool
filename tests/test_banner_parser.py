import unittest

from src.banner_parser import load_fingerprints, identify_device


class BannerParserTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.fingerprints = load_fingerprints(
            "config/fingerprints.json"
        )

    def test_hikvision_is_identified(self):
        banner = {
            "port": 80,
            "protocol": "http",
            "server_header": "Hikvision-WebServer"
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertTrue(result["matched"])
        self.assertEqual(result["vendor"], "Hikvision")
        self.assertEqual(result["device_type"], "IP Camera")

    def test_dahua_is_identified(self):
        banner = {
            "port": 554,
            "protocol": "rtsp",
            "auth_realm": "DahuaRtsp"
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertTrue(result["matched"])
        self.assertEqual(result["vendor"], "Dahua")

    def test_unknown_device_is_rejected(self):
        banner = {
            "port": 80,
            "protocol": "http",
            "server_header": "Apache"
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertFalse(result["matched"])

    def test_correct_pattern_on_wrong_port_is_rejected(self):
        banner = {
            "port": 8080,
            "protocol": "http",
            "server_header": "Hikvision-WebServer"
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertFalse(result["matched"])


if __name__ == "__main__":
    unittest.main()