import unittest
from unittest.mock import Mock, patch

from src.shodan_client import (
    get_host_information,
    search_hosts
)


class ShodanClientTests(unittest.TestCase):

    @patch("src.shodan_client.requests.get")
    def test_search_hosts_requests_selected_page(self, mock_get):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {
            "total": 329,
            "matches": [{"ip_str": "192.0.2.10", "port": 554}]
        }
        mock_get.return_value = response

        result = search_hosts(
            "fake-test-key",
            '"Dahua" port:554 country:TR',
            page=2
        )

        mock_get.assert_called_once_with(
            "https://api.shodan.io/shodan/host/search",
            params={
                "key": "fake-test-key",
                "query": '"Dahua" port:554 country:TR',
                "page": 2,
                "minify": "true"
            },
            timeout=20
        )
        self.assertEqual(result["total"], 329)
        self.assertEqual(result["page"], 2)
        self.assertEqual(len(result["matches"]), 1)

    @patch("src.shodan_client.requests.get")
    def test_invalid_page_is_rejected_without_request(self, mock_get):
        with self.assertRaises(ValueError):
            search_hosts("fake-test-key", '"Dahua"', page=0)
        mock_get.assert_not_called()

    @patch("src.shodan_client.requests.get")
    def test_non_integer_page_is_rejected(self, mock_get):
        with self.assertRaises(TypeError):
            search_hosts("fake-test-key", '"Dahua"', page="2")
        mock_get.assert_not_called()

    @patch("src.shodan_client.requests.get")
    def test_public_host_information_is_requested(self, mock_get):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {
            "ip_str": "8.8.8.8",
            "ports": [53, 443],
            "hostnames": ["dns.google"],
            "org": "Google LLC",
            "last_update": "2026-08-01T10:00:00.000000",
            "data": [
                {
                    "ip_str": "8.8.8.8",
                    "port": 443,
                    "transport": "tcp"
                }
            ]
        }
        mock_get.return_value = response

        result = get_host_information("fake-test-key", " 8.8.8.8 ")

        mock_get.assert_called_once_with(
            "https://api.shodan.io/shodan/host/8.8.8.8",
            params={
                "key": "fake-test-key",
                "history": "false",
                "minify": "false"
            },
            timeout=20
        )
        self.assertTrue(result["visible"])
        self.assertEqual(result["ports"], [53, 443])
        self.assertEqual(len(result["data"]), 1)

    @patch("src.shodan_client.requests.get")
    def test_private_ip_is_rejected_without_request(self, mock_get):
        with self.assertRaises(ValueError):
            get_host_information("fake-test-key", "192.168.1.10")
        mock_get.assert_not_called()

    @patch("src.shodan_client.requests.get")
    def test_invalid_ip_is_rejected_without_request(self, mock_get):
        with self.assertRaises(ValueError):
            get_host_information("fake-test-key", "not-an-ip")
        mock_get.assert_not_called()

    @patch("src.shodan_client.requests.get")
    def test_missing_host_is_reported_as_not_visible(self, mock_get):
        response = Mock()
        response.status_code = 404
        mock_get.return_value = response

        result = get_host_information("fake-test-key", "8.8.4.4")

        self.assertFalse(result["visible"])
        self.assertEqual(result["ip"], "8.8.4.4")
        self.assertEqual(result["data"], [])

    @patch("src.shodan_client.requests.get")
    def test_host_rate_limit_has_clear_error(self, mock_get):
        response = Mock()
        response.status_code = 429
        mock_get.return_value = response

        with self.assertRaisesRegex(RuntimeError, "istek sınırına"):
            get_host_information("secret-key", "8.8.8.8")

    @patch("src.shodan_client.requests.get")
    def test_host_response_requires_data_list(self, mock_get):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {
            "ip_str": "8.8.8.8",
            "data": "not-a-list"
        }
        mock_get.return_value = response

        with self.assertRaisesRegex(RuntimeError, "'data' listesi"):
            get_host_information("fake-test-key", "8.8.8.8")

    @patch("src.shodan_client.requests.get")
    def test_api_key_is_not_exposed_in_host_error(self, mock_get):
        response = Mock()
        response.status_code = 500
        mock_get.return_value = response
        secret_key = "super-secret-test-key"

        with self.assertRaises(RuntimeError) as context:
            get_host_information(secret_key, "8.8.8.8")

        self.assertNotIn(secret_key, str(context.exception))


if __name__ == "__main__":
    unittest.main()