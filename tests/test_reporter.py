import csv
import tempfile
import unittest
from pathlib import Path

from src.reporter import (
    CSV_FIELDS,
    SUMMARY_FIELDS,
    build_report_rows,
    write_csv_report,
    write_html_report,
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
                "severity": "HIGH",
                "cvss_score": 8.1,
                "description": "Test CVE description",
                "affected_series": ["IPC-2*"],
                "affected_build_before": "2025-04-16",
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
                'WWW-Authenticate: Digest realm="DahuaRtsp"\r\n'
            ),
            "product": "IPC-2ABC",
            "version": "V1.0",
            "org": "Example Organization",
            "isp": "Example ISP",
            "asn": "AS64500",
            "hostnames": ["camera.example.test"],
            "domains": ["example.test"],
            "timestamp": "2026-07-29T10:00:00.000000",
            "location": {
                "country_code": "TR",
                "city": "Ankara"
            },
            "_shodan": {"module": "rtsp-tcp"}
        }

    def build_rows(self):
        return build_report_rows(
            matches=[self.dahua_match],
            fingerprints=self.fingerprints,
            cves=self.cves,
            query='"Dahua" port:554 country:TR',
            shodan_total=323
        )

    def test_dahua_result_contains_device_and_cve_data(self):
        rows = self.build_rows()
        self.assertEqual(len(rows), 1)
        row = rows[0]

        self.assertEqual(row["ip"], "192.0.2.10")
        self.assertEqual(row["port"], 554)
        self.assertEqual(row["vendor"], "Dahua")
        self.assertTrue(row["matched"])
        self.assertEqual(row["cve_match_status"], "candidate")
        self.assertEqual(row["cve_match_levels"], "series_candidate")
        self.assertIn("model serisi eşleşti", row["cve_match_reasons"])
        self.assertEqual(row["observed_model"], "IPC-2ABC")
        self.assertEqual(row["cve_count"], 1)
        self.assertEqual(row["cve_ids"], "CVE-2025-31700")
        self.assertEqual(row["highest_severity"], "HIGH")
        self.assertEqual(row["max_cvss"], 8.1)

    def test_unknown_device_has_no_candidate_cves(self):
        unknown_match = {
            "ip_str": "192.0.2.20",
            "port": 80,
            "transport": "tcp",
            "data": "Server: Apache",
            "_shodan": {"module": "http"}
        }

        row = build_report_rows(
            matches=[unknown_match],
            fingerprints=self.fingerprints,
            cves=self.cves,
            query="test query",
            shodan_total=1
        )[0]

        self.assertFalse(row["matched"])
        self.assertEqual(row["cve_match_status"], "unmatched_device")
        self.assertEqual(row["cve_match_levels"], "")
        self.assertEqual(row["cve_count"], 0)
        self.assertEqual(row["cve_ids"], "")

    def test_csv_file_is_created_and_readable(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            report_path = write_csv_report(
                rows=self.build_rows(),
                output_directory=temp_directory,
                filename="test_report.csv"
            )

            with Path(report_path).open(
                "r", encoding="utf-8-sig", newline=""
            ) as csv_file:
                reader = csv.DictReader(csv_file, delimiter=";")
                saved_rows = list(reader)

            self.assertEqual(reader.fieldnames, CSV_FIELDS)
            self.assertEqual(len(saved_rows), 1)
            self.assertEqual(saved_rows[0]["vendor"], "Dahua")
            self.assertEqual(saved_rows[0]["max_cvss"], "8,1")
            self.assertEqual(
                saved_rows[0]["cve_match_levels"],
                "series_candidate"
            )
            self.assertIn("\\r\\n", saved_rows[0]["raw_data"])

    def test_summary_csv_contains_only_summary_fields(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            report_path = write_summary_csv_report(
                rows=self.build_rows(),
                output_directory=temp_directory,
                filename="test_summary.csv"
            )

            with Path(report_path).open(
                "r", encoding="utf-8-sig", newline=""
            ) as csv_file:
                reader = csv.DictReader(csv_file, delimiter=";")
                saved_rows = list(reader)

            self.assertEqual(reader.fieldnames, SUMMARY_FIELDS)
            self.assertEqual(len(saved_rows), 1)
            self.assertEqual(saved_rows[0]["observed_model"], "IPC-2ABC")
            self.assertEqual(
                saved_rows[0]["cve_match_levels"],
                "series_candidate"
            )
            self.assertNotIn("raw_data", saved_rows[0])
            self.assertNotIn("organization", saved_rows[0])

    def test_excel_formula_prefix_is_neutralized(self):
        rows = self.build_rows()
        rows[0]["organization"] = "=HYPERLINK(\"bad\")"

        with tempfile.TemporaryDirectory() as temp_directory:
            report_path = write_csv_report(
                rows=rows,
                output_directory=temp_directory,
                filename="formula_test.csv"
            )

            with Path(report_path).open(
                "r", encoding="utf-8-sig", newline=""
            ) as csv_file:
                saved_row = next(csv.DictReader(csv_file, delimiter=";"))

            self.assertTrue(saved_row["organization"].startswith("'="))

    def test_html_report_is_created_with_summary_metrics(self):
        with tempfile.TemporaryDirectory() as temp_directory:
            report_path = write_html_report(
                rows=self.build_rows(),
                output_directory=temp_directory,
                filename="test_report.html"
            )

            html_text = report_path.read_text(encoding="utf-8")

            self.assertTrue(report_path.exists())
            self.assertIn("Shodan IoT Recon Report", html_text)
            self.assertIn("Benzersiz kayıt", html_text)
            self.assertIn("series_candidate", html_text)
            self.assertIn("CVE-2025-31700", html_text)
            self.assertIn("Kesin zafiyet doğrulaması değildir", html_text)

    def test_html_report_escapes_untrusted_shodan_values(self):
        rows = self.build_rows()
        rows[0]["observed_model"] = '<script>alert("x")</script>'

        with tempfile.TemporaryDirectory() as temp_directory:
            report_path = write_html_report(
                rows=rows,
                output_directory=temp_directory,
                filename="escape_test.html"
            )

            html_text = report_path.read_text(encoding="utf-8")

            self.assertNotIn('<script>alert("x")</script>', html_text)
            self.assertIn(
                '&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;',
                html_text
            )

    def test_fingerprint_evidence_fields_are_written(
        self
    ):
        rows = self.build_rows()

        rows[0].update({
            "product_family": (
                "Network Camera"
            ),
            "fingerprint_model": (
                "Camera-1000"
            ),
            "observed_port": 80,
            "expected_ports": (
                "80 | 8080"
            ),
            "port_match": True,
            "observed_protocol": (
                "http"
            ),
            "expected_protocol": (
                "http"
            ),
            "protocol_match": True,
            "match_score": 100,
            "maximum_score": 100,
            "minimum_score": 80,
            "score_match": True,
            "required_rules_match": True,
            "matched_rule_ids": (
                "vendor_signature | "
                "model_signature"
            ),
            "matched_patterns": (
                "VendorX Web Server | "
                "Camera-1000"
            ),
            "matched_fields": (
                "data | product"
            ),
            "match_explanation": (
                "Port ve iki zorunlu "
                "string eşleşti."
            )
        })

        with tempfile.TemporaryDirectory() as (
            temporary_directory
        ):
            report_path = write_csv_report(
                rows=rows,
                output_directory=(
                    temporary_directory
                ),
                filename=(
                    "fingerprint_evidence.csv"
                )
            )

            with Path(report_path).open(
                "r",
                encoding="utf-8-sig",
                newline=""
            ) as csv_file:
                saved_row = next(
                    csv.DictReader(
                        csv_file,
                        delimiter=";"
                    )
                )

        self.assertEqual(
            saved_row["match_score"],
            "100"
        )

        self.assertEqual(
            saved_row["port_match"],
            "True"
        )

        self.assertIn(
            "vendor_signature",
            saved_row[
                "matched_rule_ids"
            ]
        )

        self.assertEqual(
            saved_row[
                "match_explanation"
            ],
            (
                "Port ve iki zorunlu "
                "string eşleşti."
            )
        )
if __name__ == "__main__":
    unittest.main()