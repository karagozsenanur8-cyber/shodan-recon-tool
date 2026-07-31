import unittest
from unittest.mock import Mock, patch

from src.shodan_client import search_hosts


class ShodanClientTests(unittest.TestCase):

    @patch("src.shodan_client.requests.get")
    def test_search_hosts_requests_selected_page(
        self,
        mock_get
    ):
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "total": 329,
            "matches": [
                {
                    "ip_str": "192.0.2.10",
                    "port": 554
                }
            ]
        }

        mock_get.return_value = mock_response

        result = search_hosts(
            api_key="fake-test-key",
            query='"Dahua" port:554 country:TR',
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

        self.assertEqual(
            result["total"],
            329
        )

        self.assertEqual(
            result["page"],
            2
        )

        self.assertEqual(
            len(result["matches"]),
            1
        )

    @patch("src.shodan_client.requests.get")
    def test_invalid_page_is_rejected_without_request(
        self,
        mock_get
    ):
        with self.assertRaises(ValueError):
            search_hosts(
                api_key="fake-test-key",
                query='"Dahua"',
                page=0
            )

        mock_get.assert_not_called()

    @patch("src.shodan_client.requests.get")
    def test_non_integer_page_is_rejected(
        self,
        mock_get
    ):
        with self.assertRaises(TypeError):
            search_hosts(
                api_key="fake-test-key",
                query='"Dahua"',
                page="2"
            )

        mock_get.assert_not_called()


if __name__ == "__main__":
    unittest.main()