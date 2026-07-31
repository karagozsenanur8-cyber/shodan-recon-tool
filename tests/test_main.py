import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from src.main import (
    build_queries,
    main,
    remove_duplicate_rows,
    run_queries
)


class MainCLITests(unittest.TestCase):

    def test_build_queries_creates_port_country_combinations(self):
        queries = build_queries(
            vendor="Dahua",
            ports=[80, 554],
            countries=["TR", "DE"]
        )

        self.assertEqual(
            queries,
            [
                '"Dahua" port:80 country:TR',
                '"Dahua" port:80 country:DE',
                '"Dahua" port:554 country:TR',
                '"Dahua" port:554 country:DE'
            ]
        )

    def test_duplicate_rows_are_removed(self):
        rows = [
            {
                "ip": "192.0.2.10",
                "port": 554,
                "transport": "tcp"
            },
            {
                "ip": "192.0.2.10",
                "port": 554,
                "transport": "tcp"
            },
            {
                "ip": "192.0.2.10",
                "port": 80,
                "transport": "tcp"
            }
        ]

        unique_rows = remove_duplicate_rows(
            rows
        )

        self.assertEqual(
            len(unique_rows),
            2
        )

        self.assertEqual(
            unique_rows[0]["port"],
            554
        )

        self.assertEqual(
            unique_rows[1]["port"],
            80
        )

    @patch("src.main.load_api_key")
    def test_preview_does_not_load_api_key(
        self,
        mock_load_api_key
    ):
        test_arguments = [
            "shodan-recon",
            "--vendor",
            "Dahua",
            "--ports",
            "554",
            "--countries",
            "TR",
            "--pages",
            "2"
        ]

        terminal_output = io.StringIO()

        with patch(
            "sys.argv",
            test_arguments
        ):
            with redirect_stdout(
                terminal_output
            ):
                main()

        mock_load_api_key.assert_not_called()

        output = terminal_output.getvalue()

        self.assertIn(
            "Shodan API isteği gönderilmedi.",
            output
        )

        self.assertIn(
            "Olası en yüksek search isteği: 2",
            output
        )

    @patch("src.main.build_report_rows")
    @patch("src.main.search_hosts")
    def test_run_queries_uses_first_page(
        self,
        mock_search_hosts,
        mock_build_report_rows
    ):
        mock_search_hosts.return_value = {
            "total": 1,
            "page": 1,
            "matches": [
                {
                    "ip_str": "192.0.2.10",
                    "port": 554,
                    "transport": "tcp"
                }
            ]
        }

        mock_build_report_rows.return_value = [
            {
                "ip": "192.0.2.10",
                "port": 554,
                "transport": "tcp",
                "matched": "TRUE",
                "cve_match_status": "candidate"
            }
        ]

        terminal_output = io.StringIO()

        with redirect_stdout(
            terminal_output
        ):
            result = run_queries(
                api_key="fake-test-key",
                queries=[
                    '"Dahua" port:554 country:TR'
                ],
                fingerprints=[],
                cves=[],
                pages=1
            )

        mock_search_hosts.assert_called_once_with(
            "fake-test-key",
            '"Dahua" port:554 country:TR',
            page=1
        )

        self.assertEqual(
            result["successful_query_count"],
            1
        )

        self.assertEqual(
            result["failed_query_count"],
            0
        )

        self.assertEqual(
            result["requested_page_count"],
            1
        )

        self.assertEqual(
            len(result["rows"]),
            1
        )

        first_row = result["rows"][0]

        self.assertEqual(
            first_row["returned_count"],
            1
        )

        self.assertTrue(
            first_row["run_id"]
        )

        self.assertTrue(
            first_row["collected_at"]
        )

    @patch("src.main.build_report_rows")
    @patch("src.main.search_hosts")
    def test_run_queries_requests_multiple_pages(
        self,
        mock_search_hosts,
        mock_build_report_rows
    ):
        first_page_matches = [
            {
                "ip_str": f"192.0.2.{index}",
                "port": 554,
                "transport": "tcp"
            }
            for index in range(1, 101)
        ]

        second_page_matches = [
            {
                "ip_str": f"198.51.100.{index}",
                "port": 554,
                "transport": "tcp"
            }
            for index in range(1, 21)
        ]

        mock_search_hosts.side_effect = [
            {
                "total": 120,
                "page": 1,
                "matches": first_page_matches
            },
            {
                "total": 120,
                "page": 2,
                "matches": second_page_matches
            }
        ]

        def create_test_rows(
            matches,
            fingerprints,
            cves,
            query,
            shodan_total
        ):
            return [
                {
                    "ip": match["ip_str"],
                    "port": match["port"],
                    "transport": match["transport"]
                }
                for match in matches
            ]

        mock_build_report_rows.side_effect = (
            create_test_rows
        )

        terminal_output = io.StringIO()

        with redirect_stdout(
            terminal_output
        ):
            result = run_queries(
                api_key="fake-test-key",
                queries=[
                    '"Dahua" port:554 country:TR'
                ],
                fingerprints=[],
                cves=[],
                pages=3
            )

        self.assertEqual(
            mock_search_hosts.call_count,
            2
        )

        mock_search_hosts.assert_any_call(
            "fake-test-key",
            '"Dahua" port:554 country:TR',
            page=1
        )

        mock_search_hosts.assert_any_call(
            "fake-test-key",
            '"Dahua" port:554 country:TR',
            page=2
        )

        self.assertEqual(
            result["successful_query_count"],
            1
        )

        self.assertEqual(
            result["failed_query_count"],
            0
        )

        self.assertEqual(
            result["requested_page_count"],
            2
        )

        self.assertEqual(
            len(result["rows"]),
            120
        )

        run_ids = {
            row["run_id"]
            for row in result["rows"]
        }

        collected_times = {
            row["collected_at"]
            for row in result["rows"]
        }

        returned_counts = {
            row["returned_count"]
            for row in result["rows"]
        }

        self.assertEqual(
            len(run_ids),
            1
        )

        self.assertEqual(
            len(collected_times),
            1
        )

        self.assertEqual(
            returned_counts,
            {120}
        )

        self.assertEqual(
            result["run_id"],
            next(iter(run_ids))
        )

        self.assertEqual(
            result["collected_at"],
            next(iter(collected_times))
        )


if __name__ == "__main__":
    unittest.main()