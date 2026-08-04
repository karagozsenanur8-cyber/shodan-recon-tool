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
            "server_header": (
                "Hikvision-WebServer"
            )
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertEqual(
            result["vendor"],
            "Hikvision"
        )

        self.assertEqual(
            result["device_type"],
            "IP Camera"
        )

        self.assertTrue(
            result["port_match"]
        )

        self.assertEqual(
            result["confidence"],
            "high"
        )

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

        self.assertTrue(
            result["matched"]
        )

        self.assertEqual(
            result["vendor"],
            "Dahua"
        )

        self.assertTrue(
            result["port_match"]
        )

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

        self.assertFalse(
            result["matched"]
        )

    def test_correct_pattern_on_changed_port_is_identified(self):
        banner = {
            "port": 8080,
            "protocol": "http",
            "server_header": (
                "Hikvision-WebServer"
            )
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertEqual(
            result["vendor"],
            "Hikvision"
        )

        self.assertFalse(
            result["port_match"]
        )

        self.assertEqual(
            result["confidence"],
            "medium"
        )

    def test_pattern_on_wrong_protocol_is_rejected(self):
        banner = {
            "port": 554,
            "protocol": "rtsp",
            "data": (
                "Server: Hikvision-WebServer"
            )
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertFalse(
            result["matched"]
        )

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

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertEqual(
            result["vendor"],
            "Hikvision"
        )

    def test_nested_http_server_field_is_supported(self):
        banner = {
            "port": 443,
            "protocol": "https",
            "http": {
                "server": (
                    "Hikvision-WebServer"
                )
            }
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertEqual(
            result["vendor"],
            "Hikvision"
        )

        self.assertTrue(
            result["port_match"]
        )

    def test_incomplete_banner_is_rejected_without_error(self):
        banner = {
            "port": 80
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertFalse(
            result["matched"]
        )

    def test_rtsp_tcp_module_is_normalized(self):
        banner = {
            "_shodan": {
                "module": "rtsp-tcp"
            }
        }

        protocol = get_application_protocol(
            banner
        )

        self.assertEqual(
            protocol,
            "rtsp"
        )

    def test_https_is_normalized_to_http(self):
        banner = {
            "protocol": "https"
        }

        protocol = get_application_protocol(
            banner
        )

        self.assertEqual(
            protocol,
            "http"
        )

    def test_axis_ftp_banner_is_identified(self):
        banner = {
            "port": 21,
            "protocol": "ftp",
            "_shodan": {
                "module": "ftp"
            },
            "data": (
                "220 AXIS M3025 Network Camera "
                "5.50.5.9 ready."
            )
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertEqual(
            result["vendor"],
            "Axis"
        )

        self.assertEqual(
            result["device_type"],
            "IP Camera"
        )

        self.assertTrue(
            result["port_match"]
        )

    def test_axis_word_on_http_service_is_rejected(self):
        banner = {
            "port": 80,
            "protocol": "http",
            "data": (
                "The horizontal axis "
                "is displayed here."
            )
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertFalse(
            result["matched"]
        )

    def test_generic_network_camera_is_not_axis(self):
        banner = {
            "port": 21,
            "protocol": "ftp",
            "data": (
                "220 Generic Network "
                "Camera ready."
            )
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertFalse(
            result["matched"]
        )

    def test_axis_word_without_camera_text_is_rejected(self):
        banner = {
            "port": 21,
            "protocol": "ftp",
            "data": (
                "220 AXIS file server ready."
            )
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertFalse(
            result["matched"]
        )

    def test_vivotek_product_is_identified(self):
        banner = {
            "port": 80,
            "protocol": "http",
            "product": (
                "Vivotek Network Camera"
            ),
            "_shodan": {
                "module": "http"
            }
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertEqual(
            result["vendor"],
            "VIVOTEK"
        )

        self.assertEqual(
            result["confidence"],
            "high"
        )

        self.assertEqual(
            result["matched_pattern"],
            "Vivotek Network Camera"
        )

    def test_vivotek_raw_http_banner_is_identified(self):
        banner = {
            "port": 443,
            "protocol": "https",
            "_shodan": {
                "module": "https"
            },
            "data": (
                "HTTP/1.1 200 OK\r\n"
                "X-Device-Vendor: "
                "VIVOTEK INC.\r\n"
                "Content-Type: text/html\r\n\r\n"
            )
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertEqual(
            result["vendor"],
            "VIVOTEK"
        )

        self.assertEqual(
            result["confidence"],
            "high"
        )

        self.assertEqual(
            result["matched_pattern"],
            "VIVOTEK INC."
        )

        self.assertTrue(
            result["port_match"]
        )

    def test_vivotek_video_server_header_is_identified(self):
        banner = {
            "port": 80,
            "protocol": "http",
            "_shodan": {
                "module": "http"
            },
            "data": (
                "HTTP/1.1 401 Unauthorized\r\n"
                "WWW-Authenticate: "
                'Basic realm="ELSY_VIDEOSERVER"\r\n'
                "Content-Type: text/html\r\n"
                "Server: Vivotek Video Server\r\n"
                "Connection: close\r\n\r\n"
            )
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertEqual(
            result["vendor"],
            "VIVOTEK"
        )

        self.assertEqual(
            result["confidence"],
            "high"
        )

        self.assertEqual(
            result["matched_pattern"],
            "Vivotek Video Server"
        )

    def test_vivotek_csp_domain_is_identified(self):
        banner = {
            "port": 80,
            "protocol": "http",
            "product": "nginx",
            "_shodan": {
                "module": "http"
            },
            "data": (
                "HTTP/1.1 200 OK\r\n"
                "Server: nginx\r\n"
                "Content-Security-Policy: "
                "default-src 'self'; "
                "connect-src 'self' "
                "https://*.vivotek.com blob:;\r\n\r\n"
            )
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertEqual(
            result["vendor"],
            "VIVOTEK"
        )

        self.assertEqual(
            result["confidence"],
            "medium"
        )

        self.assertEqual(
            result["matched_pattern"],
            "https://*.vivotek.com"
        )

    def test_generic_nginx_is_not_vivotek(self):
        banner = {
            "port": 80,
            "protocol": "http",
            "product": "nginx",
            "_shodan": {
                "module": "http"
            },
            "data": (
                "HTTP/1.1 200 OK\r\n"
                "Server: nginx\r\n"
                "Content-Type: text/html\r\n\r\n"
            )
        }

        result = identify_device(
            banner,
            self.fingerprints
        )

        self.assertFalse(
            result["matched"]
        )


if __name__ == "__main__":
    unittest.main()