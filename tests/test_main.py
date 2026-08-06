import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src.main import (
    build_queries,
    main,
    remove_duplicate_rows,
    run_fingerprint_mode,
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

    @patch(
        "src.main.load_api_key"
    )
    @patch(
        "src.main."
        "build_fingerprint_query_plan"
    )
    @patch(
        "src.main."
        "load_fingerprint_document"
    )
    def test_fingerprint_preview_does_not_load_api_key(
        self,
        mock_load_document,
        mock_build_plan,
        mock_load_api_key
    ):
        mock_load_document.return_value = {
            "organization": (
                "Test Company"
            ),
            "description": (
                "Test fingerprints"
            ),
            "fingerprints": [
                {
                    "id": "camera_one"
                }
            ]
        }

        mock_build_plan.return_value = {
            "organization": (
                "Test Company"
            ),
            "total_fingerprint_count": 1,
            "enabled_fingerprint_count": 1,
            "disabled_fingerprint_count": 0,
            "generated_query_count": 1,
            "unique_query_count": 1,
            "countries": [
                "TR"
            ],
            "queries": [
                {
                    "query": (
                        'port:80 '
                        '"VendorX Web Server" '
                        "country:TR"
                    ),
                    "fingerprint_ids": [
                        "camera_one"
                    ]
                }
            ]
        }

        arguments = [
            "shodan-recon",
            "--fingerprint-file",
            "fingerprints.json",
            "--countries",
            "TR"
        ]

        output = io.StringIO()

        with patch(
            "sys.argv",
            arguments
        ):
            with redirect_stdout(
                output
            ):
                main()

        mock_load_api_key.assert_not_called()

        self.assertIn(
            "Fingerprint dosyası yüklendi",
            output.getvalue()
        )

        self.assertIn(
            "Shodan API isteği gönderilmedi",
            output.getvalue()
        )

    @patch(
        "src.main.write_requested_reports"
    )
    @patch(
        "src.main.run_fingerprint_query_plan"
    )
    @patch(
        "src.main.load_cves"
    )
    @patch(
        "src.main.load_api_key"
    )
    @patch(
        "src.main."
        "build_fingerprint_query_plan"
    )
    @patch(
        "src.main."
        "load_fingerprint_document"
    )
    def test_fingerprint_execute_runs_and_reports(
        self,
        mock_load_document,
        mock_build_plan,
        mock_load_api_key,
        mock_load_cves,
        mock_run_plan,
        mock_write_reports
    ):
        document = {
            "organization": (
                "Test Company"
            ),
            "description": "",
            "fingerprints": [
                {
                    "id": "camera_one"
                }
            ]
        }

        plan = {
            "organization": (
                "Test Company"
            ),
            "total_fingerprint_count": 1,
            "enabled_fingerprint_count": 1,
            "disabled_fingerprint_count": 0,
            "generated_query_count": 1,
            "unique_query_count": 1,
            "countries": [],
            "queries": [
                {
                    "query": (
                        'port:80 "VendorX"'
                    ),
                    "fingerprint_ids": [
                        "camera_one"
                    ]
                }
            ]
        }

        rows = [
            {
                "ip": "192.0.2.10",
                "port": 80,
                "matched": True,
                "fingerprint_id": (
                    "camera_one"
                ),
                "cve_match_status": (
                    "none"
                )
            }
        ]

        mock_load_document.return_value = (
            document
        )

        mock_build_plan.return_value = plan

        mock_load_api_key.return_value = (
            "fake-key"
        )

        mock_load_cves.return_value = []

        mock_run_plan.return_value = {
            "rows": rows,
            "successful_query_count": 1,
            "failed_query_count": 0,
            "requested_page_count": 1,
            "returned_count": 1,
            "recognized_count": 1,
            "rejected_count": 0,
            "candidate_cve_count": 0
        }

        mock_write_reports.return_value = [
            (
                "HTML",
                Path(
                    "output/report.html"
                )
            )
        ]

        arguments = [
            "shodan-recon",
            "--fingerprint-file",
            "fingerprints.json",
            "--format",
            "all",
            "--execute"
        ]

        output = io.StringIO()

        with patch(
            "sys.argv",
            arguments
        ):
            with redirect_stdout(
                output
            ):
                main()

        mock_run_plan.assert_called_once_with(
            api_key="fake-key",
            query_plan=plan,
            fingerprints=(
                document[
                    "fingerprints"
                ]
            ),
            cves=[],
            pages=1
        )

        mock_write_reports.assert_called_once_with(
            rows,
            "all"
        )

        self.assertIn(
            "Bulunan benzersiz public IP: 1",
            output.getvalue()
        )

        self.assertIn(
            "Fingerprint ile doğrulanan: 1",
            output.getvalue()
        )

    def test_vendor_inventory_and_fingerprint_are_mutually_exclusive(
        self
    ):
        arguments = [
            "shodan-recon",
            "--vendor",
            "Dahua",
            "--fingerprint-file",
            "fingerprints.json"
        ]

        with patch(
            "sys.argv",
            arguments
        ):
            with self.assertRaises(
                SystemExit
            ):
                main()

    def test_ports_are_rejected_in_fingerprint_mode(
        self
    ):
        arguments = [
            "shodan-recon",
            "--fingerprint-file",
            "fingerprints.json",
            "--ports",
            "80"
        ]

        with patch(
            "sys.argv",
            arguments
        ):
            with self.assertRaises(
                SystemExit
            ):
                main()
if __name__ == "__main__":
    unittest.main()