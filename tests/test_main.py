import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src.main import (
    build_queries,
    main,
    remove_duplicate_rows,
    run_queries,
    write_requested_reports
)


class MainCLITests(unittest.TestCase):
    def test_build_queries_creates_port_country_combinations(self):
        self.assertEqual(
            build_queries("Dahua", [80, 554], ["TR", "DE"]),
            [
                '"Dahua" port:80 country:TR',
                '"Dahua" port:80 country:DE',
                '"Dahua" port:554 country:TR',
                '"Dahua" port:554 country:DE'
            ]
        )

    def test_duplicate_rows_are_removed(self):
        rows = [
            {"ip": "192.0.2.10", "port": 554, "transport": "tcp"},
            {"ip": "192.0.2.10", "port": 554, "transport": "tcp"},
            {"ip": "192.0.2.10", "port": 80, "transport": "tcp"}
        ]
        unique = remove_duplicate_rows(rows)
        self.assertEqual(len(unique), 2)
        self.assertEqual([row["port"] for row in unique], [554, 80])

    @patch("src.main.load_api_key")
    def test_preview_does_not_load_api_key(self, mock_load_api_key):
        arguments = [
            "shodan-recon", "--vendor", "Dahua", "--ports", "554",
            "--countries", "TR", "--pages", "2"
        ]
        output = io.StringIO()
        with patch("sys.argv", arguments), redirect_stdout(output):
            main()
        mock_load_api_key.assert_not_called()
        self.assertIn("Shodan API isteği gönderilmedi.", output.getvalue())
        self.assertIn("Olası en yüksek search isteği: 2", output.getvalue())

    @patch("src.main.build_report_rows")
    @patch("src.main.search_hosts")
    def test_run_queries_uses_first_page(self, mock_search, mock_build):
        mock_search.return_value = {
            "total": 1, "page": 1,
            "matches": [{"ip_str": "192.0.2.10", "port": 554, "transport": "tcp"}]
        }
        mock_build.return_value = [{
            "ip": "192.0.2.10", "port": 554, "transport": "tcp",
            "matched": "TRUE", "cve_match_status": "candidate"
        }]

        with redirect_stdout(io.StringIO()):
            result = run_queries(
                "fake-test-key", ['"Dahua" port:554 country:TR'], [], [], 1
            )

        mock_search.assert_called_once_with(
            "fake-test-key", '"Dahua" port:554 country:TR', page=1
        )
        self.assertEqual(result["successful_query_count"], 1)
        self.assertEqual(result["requested_page_count"], 1)
        self.assertEqual(result["rows"][0]["returned_count"], 1)
        self.assertTrue(result["rows"][0]["run_id"])

    @patch("src.main.build_report_rows")
    @patch("src.main.search_hosts")
    def test_run_queries_requests_multiple_pages(self, mock_search, mock_build):
        first = [
            {"ip_str": f"192.0.2.{i}", "port": 554, "transport": "tcp"}
            for i in range(1, 101)
        ]
        second = [
            {"ip_str": f"198.51.100.{i}", "port": 554, "transport": "tcp"}
            for i in range(1, 21)
        ]
        mock_search.side_effect = [
            {"total": 120, "page": 1, "matches": first},
            {"total": 120, "page": 2, "matches": second}
        ]
        mock_build.side_effect = lambda matches, **kwargs: [
            {"ip": item["ip_str"], "port": item["port"],
             "transport": item["transport"]}
            for item in matches
        ]

        with redirect_stdout(io.StringIO()):
            result = run_queries(
                "fake-test-key", ['"Dahua" port:554 country:TR'], [], [], 3
            )

        self.assertEqual(mock_search.call_count, 2)
        self.assertEqual(result["requested_page_count"], 2)
        self.assertEqual(len(result["rows"]), 120)
        self.assertEqual(len({row["run_id"] for row in result["rows"]}), 1)
        self.assertEqual({row["returned_count"] for row in result["rows"]}, {120})

    @patch("src.main.write_html_report")
    @patch("src.main.write_summary_csv_report")
    @patch("src.main.write_csv_report")
    def test_all_format_creates_three_reports(
        self, mock_detailed, mock_summary, mock_html
    ):
        mock_detailed.return_value = Path("output/detailed.csv")
        mock_summary.return_value = Path("output/summary.csv")
        mock_html.return_value = Path("output/report.html")

        reports = write_requested_reports([], "all")

        mock_detailed.assert_called_once()
        mock_summary.assert_called_once()
        mock_html.assert_called_once()
        self.assertEqual([name for name, _ in reports], [
            "Ayrıntılı CSV", "Özet CSV", "HTML"
        ])

    @patch("src.main.write_html_report")
    @patch("src.main.write_summary_csv_report")
    @patch("src.main.write_csv_report")
    def test_html_format_creates_only_html(
        self, mock_detailed, mock_summary, mock_html
    ):
        mock_html.return_value = Path("output/report.html")
        reports = write_requested_reports([], "html")
        mock_detailed.assert_not_called()
        mock_summary.assert_not_called()
        mock_html.assert_called_once()
        self.assertEqual(reports[0][0], "HTML")


if __name__ == "__main__":
    unittest.main()