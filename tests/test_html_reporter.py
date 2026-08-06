import tempfile
import unittest

from src.html_reporter import write_html_report


class HTMLReporterTests(unittest.TestCase):
    def setUp(self):
        self.rows = [{
            "query": '"Dahua" port:554 country:TR', "shodan_total": 325,
            "ip": "192.0.2.10", "port": 554, "application_protocol": "rtsp",
            "matched": True, "vendor": "Dahua", "observed_model": "IPC-2ABC",
            "confidence": "high", "cve_match_status": "candidate",
            "cve_match_levels": "series_candidate", "cve_ids": "CVE-2025-31700",
            "highest_severity": "HIGH", "recommendations": "Update firmware",
            "observed_build_date": ""
        }]

    def test_html_report_is_created(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_html_report(self.rows, directory, "report.html")
            text = path.read_text(encoding="utf-8")
            self.assertIn("Shodan IoT Recon Report", text)
            self.assertIn("series_candidate", text)
            self.assertIn("CVE-2025-31700", text)
            self.assertIn("Kesin zafiyet doğrulaması değildir", text)

    def test_untrusted_values_are_escaped(self):
        self.rows[0]["observed_model"] = '<script>alert("x")</script>'
        with tempfile.TemporaryDirectory() as directory:
            path = write_html_report(self.rows, directory, "safe.html")
            text = path.read_text(encoding="utf-8")
            self.assertNotIn('<script>alert("x")</script>', text)
            self.assertIn("&lt;script&gt;", text)

    def test_empty_rows_create_readable_report(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_html_report([], directory, "empty.html")
            text = path.read_text(encoding="utf-8")
            self.assertIn("Raporlanabilecek kayıt bulunmuyor", text)
    def test_match_explanation_is_visible_and_escaped(
        self
    ):
        self.rows[0].update({
            "match_score": 100,
            "maximum_score": 100,
            "match_explanation": (
                "Port 80 ve "
                "<VendorX> string'i "
                "eşleşti."
            )
        })

        with tempfile.TemporaryDirectory() as (
            directory
        ):
            path = write_html_report(
                self.rows,
                directory,
                "evidence.html"
            )

            text = path.read_text(
                encoding="utf-8"
            )

        self.assertIn(
            "Bu kayıt neden eşleşti?",
            text
        )

        self.assertIn(
            "Skor: 100/100",
            text
        )

        self.assertIn(
            "&lt;VendorX&gt;",
            text
        )

        self.assertNotIn(
            "<VendorX>",
            text
        )

if __name__ == "__main__":
    unittest.main()