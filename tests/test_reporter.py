import csv
import tempfile
import unittest
from pathlib import Path

from src.reporter import (
    SUMMARY_FIELDS,
    build_report_rows,
    write_csv_report,
    write_summary_csv_report
)


class ReporterTests(unittest.TestCase):

    def setUp(self):
        self.fingerprints = [
            {
                "id": "dahua_port_554",
                "vendor": "Dahua",
                "device_type": "IP Camera",
                "port": 554,
                "protocol": "rtsp",
                "match_patterns": [
                    {
                        "type": "auth_realm",
                        "pattern": "DahuaRtsp",
                        "confidence": "high"
                    }
                ]
            }
        ]

        self.cves = [
            {
                "id": "CVE-2025-31700",
                "vendor": "Dahua",
                "severity": "CRITICAL",
                "cvss_score": 8.1,
                "description": "Test CVE description",
                "source_url": "https://example.com/cve",
                "recommendation": "Update firmware"
            }
        ]

        self.dahua_match = {
            "ip_str": "192.0.2.10",
            "port": 554,
            "transport": "tcp",
            "data": (
                "RTSP/1.0 401 Unauthorized\r\n"
                'WWW-Authenticate: '
                'Digest realm="DahuaRtsp"\r\n'
            ),
            "product": None,
            "org": "Example Organization",
            "isp": "Example ISP",
            "asn": "AS64500",
            "hostnames": [
                "camera.example.test"
            ],
            "domains": [
                "example.test"
            ],
            "timestamp": (
                "2026-07-29T10:00:00.000000"
            ),
            "location": {
                "country_code": "TR",
                "city": "Ankara"
            },
            "_shodan": {
                "module": "rtsp-tcp"
            }
        }

    def test_dahua_result_contains_device_and_cve_data(self):
        rows = build_report_rows(
            matches=[self.dahua_match],
            fingerprints=self.fingerprints,
            cves=self.cves,
            query='"Dahua" port:554 country:TR',
            shodan_total=323
        )

        self.assertEqual(
            len(rows),
            1
        )

        row = rows[0]

        self.assertEqual(
            row["ip"],
            "192.0.2.10"
        )
        self.assertEqual(
            row["port"],
            554
        )
        self.assertEqual(
            row["vendor"],
            "Dahua"
        )
        self.assertEqual(
            row["device_type"],
            "IP Camera"
        )
        self.assertTrue(
            row["matched"]
        )

        self.assertEqual(
            row["cve_match_status"],
            "candidate"
        )
        self.assertEqual(
            row["cve_count"],
            1
        )
        self.assertEqual(
            row["cve_ids"],
            "CVE-2025-31700"
        )
        self.assertEqual(
            row["highest_severity"],
            "CRITICAL"
        )
        self.assertEqual(
            row["max_cvss"],
            8.1
        )

    def test_unknown_device_has_no_candidate_cves(self):
        unknown_match = {
            "ip_str": "192.0.2.20",
            "port": 80,
            "transport": "tcp",
            "data": "Server: Apache",
            "_shodan": {
                "module": "http"
            }
        }

        rows = build_report_rows(
            matches=[unknown_match],
            fingerprints=self.fingerprints,
            cves=self.cves,
            query="test query",
            shodan_total=1
        )

        row = rows[0]

        self.assertFalse(
            row["matched"]
        )

        self.assertEqual(
            row["cve_match_status"],
            "unmatched_device"
        )

        self.assertEqual(
            row["cve_count"],
            0
        )

        self.assertEqual(
            row["cve_ids"],
            ""
        )

    def test_csv_file_is_created_and_readable(self):
        rows = build_report_rows(
            matches=[self.dahua_match],
            fingerprints=self.fingerprints,
            cves=self.cves,
            query='"Dahua" port:554 country:TR',
            shodan_total=323
        )

        with tempfile.TemporaryDirectory() as temp_directory:
            report_path = write_csv_report(
                rows=rows,
                output_directory=temp_directory,
                filename="test_report.csv"
            )

            self.assertTrue(
                report_path.exists()
            )

            with Path(report_path).open(
                "r",
                encoding="utf-8-sig",
                newline=""
            ) as csv_file:
                saved_rows = list(
                    csv.DictReader(
                        csv_file,
                        delimiter=";"
                    )
                )

            self.assertEqual(
                len(saved_rows),
                1
            )

            saved_row = saved_rows[0]

            self.assertEqual(
                saved_row["vendor"],
                "Dahua"
            )

            self.assertEqual(
                saved_row["cve_ids"],
                "CVE-2025-31700"
            )

            self.assertEqual(
                saved_row["max_cvss"],
                "8,1"
            )

            self.assertIn(
                "\\r\\n",
                saved_row["raw_data"]
            )

    def test_summary_csv_contains_only_summary_fields(self):
        rows = build_report_rows(
            matches=[self.dahua_match],
            fingerprints=self.fingerprints,
            cves=self.cves,
            query='"Dahua" port:554 country:TR',
            shodan_total=323
        )

        with tempfile.TemporaryDirectory() as temp_directory:
            report_path = write_summary_csv_report(
                rows=rows,
                output_directory=temp_directory,
                filename="test_summary.csv"
            )

            self.assertTrue(
                report_path.exists()
            )

            with Path(report_path).open(
                "r",
                encoding="utf-8-sig",
                newline=""
            ) as csv_file:
                reader = csv.DictReader(
                    csv_file,
                    delimiter=";"
                )

                saved_rows = list(
                    reader
                )

            self.assertEqual(
                reader.fieldnames,
                SUMMARY_FIELDS
            )

            self.assertEqual(
                len(saved_rows),
                1
            )

            saved_row = saved_rows[0]

            self.assertEqual(
                saved_row["ip"],
                "192.0.2.10"
            )

            self.assertEqual(
                saved_row["vendor"],
                "Dahua"
            )

            self.assertEqual(
                saved_row["cve_ids"],
                "CVE-2025-31700"
            )

            self.assertEqual(
                saved_row["max_cvss"],
                "8,1"
            )

            self.assertNotIn(
                "raw_data",
                saved_row
            )

            self.assertNotIn(
                "organization",
                saved_row
            )


if __name__ == "__main__":
    unittest.main()