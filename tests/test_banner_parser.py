import unittest

from src.banner_parser import (
    get_application_protocol,
    identify_device,
    load_fingerprints
)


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

        result = identify_device(banner, self.fingerprints)

        self.assertTrue(result["matched"])
        self.assertEqual(result["vendor"], "Hikvision")
        self.assertEqual(result["device_type"], "IP Camera")
        self.assertTrue(result["port_match"])
        self.assertEqual(result["confidence"], "high")

    def test_dahua_is_identified(self):
        banner = {
            "port": 554,
            "protocol": "rtsp",
            "auth_realm": "DahuaRtsp"
        }

        result = identify_device(banner, self.fingerprints)

        self.assertTrue(result["matched"])
        self.assertEqual(result["vendor"], "Dahua")
        self.assertTrue(result["port_match"])

    def test_unknown_device_is_rejected(self):
        banner = {
            "port": 80,
            "protocol": "http",
            "server_header": "Apache"
        }

        result = identify_device(banner, self.fingerprints)

        self.assertFalse(result["matched"])

    def test_correct_pattern_on_changed_port_is_identified(self):
        banner = {
            "port": 8080,
            "protocol": "http",
            "server_header": "Hikvision-WebServer"
        }

        result = identify_device(banner, self.fingerprints)

        self.assertTrue(result["matched"])
        self.assertEqual(result["vendor"], "Hikvision")
        self.assertFalse(result["port_match"])
        self.assertEqual(result["confidence"], "medium")

    def test_pattern_on_wrong_protocol_is_rejected(self):
        banner = {
            "port": 554,
            "protocol": "rtsp",
            "data": "Server: Hikvision-WebServer"
        }

        result = identify_device(banner, self.fingerprints)

        self.assertFalse(result["matched"])

    def test_hikvision_is_identified_from_raw_shodan_data(self):
        banner = {
            "port": 80,
            "transport": "tcp",
            "_shodan": {
                "module": "http"
            },
            "data": (
                "HTTP/1.1 200 OK\r\n"
                "Server: Hikvision-WebServer\r\n"
                "Content-Type: text/html\r\n"
            )
        }

        result = identify_device(banner, self.fingerprints)

        self.assertTrue(result["matched"])
        self.assertEqual(result["vendor"], "Hikvision")

    def test_nested_http_server_field_is_supported(self):
        banner = {
            "port": 443,
            "protocol": "https",
            "http": {
                "server": "Hikvision-WebServer"
            }
        }

        result = identify_device(banner, self.fingerprints)

        self.assertTrue(result["matched"])
        self.assertEqual(result["vendor"], "Hikvision")
        self.assertTrue(result["port_match"])

    def test_incomplete_banner_is_rejected_without_error(self):
        result = identify_device(
            {"port": 80},
            self.fingerprints
        )

        self.assertFalse(result["matched"])

    def test_rtsp_tcp_module_is_normalized(self):
        protocol = get_application_protocol(
            {
                "_shodan": {
                    "module": "rtsp-tcp"
                }
            }
        )

        self.assertEqual(protocol, "rtsp")

    def test_https_is_normalized_to_http(self):
        protocol = get_application_protocol(
            {"protocol": "https"}
        )

        self.assertEqual(protocol, "http")


if __name__ == "__main__":
    unittest.main()