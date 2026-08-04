import csv
import tempfile
import unittest
from pathlib import Path

from src.inventory_reporter import (
    INVENTORY_DETAIL_FIELDS,
    INVENTORY_SUMMARY_FIELDS,
    flatten_inventory_assets,
    write_inventory_csv_report,
    write_inventory_html_report,
    write_inventory_summary_csv_report
)


class InventoryReporterTests(unittest.TestCase):

    def analysis(self):
        return {
            "company": "Example <Company>",
            "source_file": "inventory.json",
            "assets": [{
                "asset_id": "CAM-001",
                "location": "Building A",
                "public_ip": "8.8.8.8",
                "public_port": 554,
                "status": "visible_recognized",
                "inventory_valid": True,
                "validation_errors": [],
                "shodan_visible": True,
                "port_visible": True,
                "shodan_last_update": "2026-08-01",
                "organization": "Example ISP",
                "expected_vendor": "Dahua",
                "observed_vendor": "Dahua",
                "vendor_matches_inventory": True,
                "device_matched": True,
                "device_type": "IP Camera",
                "fingerprint_id": "dahua_rtsp",
                "confidence": "high",
                "confidence_score": 90,
                "inventory_model": "IPC-1234",
                "observed_product": "",
                "inventory_firmware_version": "",
                "observed_version": "",
                "inventory_build_date": "",
                "banner_count": 1,
                "candidate_cve_count": 1,
                "candidate_cve_ids": ["CVE-TEST-0001"],
                "candidate_cves": [{
                    "match_level": "series_candidate",
                    "match_reason": "Vendor ve seri eşleşti."
                }],
                "lookup_error": ""
            }],
            "summary": {
                "total_asset_count": 1,
                "unique_public_ip_query_count": 1,
                "shodan_visible_count": 1,
                "port_visible_count": 1,
                "recognized_count": 1,
                "candidate_cve_asset_count": 1
            }
        }

    def test_assets_are_flattened_for_reports(self):
        row = flatten_inventory_assets(self.analysis())[0]
        self.assertEqual(row["candidate_cve_ids"], "CVE-TEST-0001")
        self.assertEqual(row["cve_match_levels"], "series_candidate")
        self.assertEqual(row["status_label"], "Cihaz tanındı")

    def test_detailed_csv_is_created(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_inventory_csv_report(
                self.analysis(), directory, "inventory.csv"
            )
            with Path(path).open(
                "r", encoding="utf-8-sig", newline=""
            ) as file:
                reader = csv.DictReader(file, delimiter=";")
                rows = list(reader)

        self.assertEqual(reader.fieldnames, INVENTORY_DETAIL_FIELDS)
        self.assertEqual(rows[0]["asset_id"], "CAM-001")
        self.assertEqual(rows[0]["candidate_cve_ids"], "CVE-TEST-0001")

    def test_summary_csv_has_reduced_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_inventory_summary_csv_report(
                self.analysis(), directory, "summary.csv"
            )
            with Path(path).open(
                "r", encoding="utf-8-sig", newline=""
            ) as file:
                reader = csv.DictReader(file, delimiter=";")
                rows = list(reader)

        self.assertEqual(reader.fieldnames, INVENTORY_SUMMARY_FIELDS)
        self.assertNotIn("lookup_error", rows[0])

    def test_html_is_created_and_escapes_company_name(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_inventory_html_report(
                self.analysis(), directory, "inventory.html"
            )
            document = Path(path).read_text(encoding="utf-8")

        self.assertIn("Example &lt;Company&gt;", document)
        self.assertIn("CAM-001", document)
        self.assertNotIn("Example <Company>", document)


if __name__ == "__main__":
    unittest.main()