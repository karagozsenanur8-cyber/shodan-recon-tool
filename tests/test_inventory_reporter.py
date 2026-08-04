import csv
import tempfile
import unittest
from pathlib import Path

from src.inventory_reporter import (
    INVENTORY_DETAIL_FIELDS,
    INVENTORY_SUMMARY_FIELDS,
    NVD_NOTICE,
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
            "assets": [
                {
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
                    "expected_vendor": "Uniview",
                    "observed_vendor": "Uniview",
                    "vendor_matches_inventory": True,
                    "device_matched": True,
                    "device_type": "IP Camera",
                    "fingerprint_id": "uniview_camera",
                    "confidence": "medium",
                    "confidence_score": 70,
                    "inventory_model": (
                        "IPC322LB-SF28-A"
                    ),
                    "observed_product": "",
                    "inventory_firmware_version": "",
                    "observed_version": "",
                    "inventory_build_date": "",
                    "banner_count": 1,
                    "candidate_cve_count": 1,
                    "candidate_cve_ids": [
                        "CVE-2023-0773"
                    ],
                    "candidate_cves": [
                        {
                            "id": "CVE-2023-0773",
                            "vendor": "Uniview",
                            "match_level": (
                                "model_candidate"
                            ),
                            "match_status": (
                                "online_cpe_candidate"
                            ),
                            "match_reason": (
                                "NVD CPE vendor ve model "
                                "bilgisiyle eşleşti."
                            ),
                            "evidence_source": (
                                "nvd_cpe_match"
                            ),
                            "cvss_score": 9.8,
                            "severity": "CRITICAL",
                            "cvss_source": (
                                "nvd@nist.gov"
                            )
                        }
                    ],
                    "online_cve_attempted": True,
                    "online_cve_error": "",
                    "lookup_error": ""
                }
            ],
            "summary": {
                "total_asset_count": 1,
                "unique_public_ip_query_count": 1,
                "shodan_visible_count": 1,
                "port_visible_count": 1,
                "recognized_count": 1,
                "candidate_cve_asset_count": 1,
                "online_cve_attempted_count": 1,
                "online_cve_error_count": 0,
                "nvd_request_count": 1
            }
        }

    def local_analysis(self):
        analysis = self.analysis()

        asset = analysis["assets"][0]

        asset["candidate_cves"] = [
            {
                "id": "CVE-LOCAL-0001",
                "match_level": (
                    "vendor_candidate"
                ),
                "match_status": "candidate",
                "match_reason": (
                    "Yerel CVE kaydında vendor "
                    "eşleşti."
                ),
                "evidence_source": (
                    "local_database"
                ),
                "cvss_source": (
                    "local_database"
                )
            }
        ]

        asset["candidate_cve_ids"] = [
            "CVE-LOCAL-0001"
        ]

        asset["online_cve_attempted"] = False

        analysis["summary"][
            "online_cve_attempted_count"
        ] = 0

        analysis["summary"][
            "nvd_request_count"
        ] = 0

        return analysis

    def test_assets_are_flattened_for_reports(self):
        rows = flatten_inventory_assets(
            self.analysis()
        )

        self.assertEqual(
            len(rows),
            1
        )

        row = rows[0]

        self.assertEqual(
            row["candidate_cve_ids"],
            "CVE-2023-0773"
        )

        self.assertEqual(
            row["cve_match_levels"],
            "model_candidate"
        )

        self.assertEqual(
            row["cve_match_statuses"],
            "online_cpe_candidate"
        )

        self.assertEqual(
            row["cve_evidence_sources"],
            "nvd_cpe_match"
        )

        self.assertEqual(
            row["cvss_sources"],
            "nvd@nist.gov"
        )

        self.assertEqual(
            row["status_label"],
            "Cihaz tanındı"
        )

    def test_detailed_csv_is_created(self):
        with tempfile.TemporaryDirectory() as directory:
            path = write_inventory_csv_report(
                analysis=self.analysis(),
                output_directory=directory,
                filename="inventory.csv"
            )

            with Path(path).open(
                "r",
                encoding="utf-8-sig",
                newline=""
            ) as file:
                reader = csv.DictReader(
                    file,
                    delimiter=";"
                )

                rows = list(reader)

        self.assertEqual(
            reader.fieldnames,
            INVENTORY_DETAIL_FIELDS
        )

        self.assertEqual(
            len(rows),
            1
        )

        row = rows[0]

        self.assertEqual(
            row["asset_id"],
            "CAM-001"
        )

        self.assertEqual(
            row["candidate_cve_ids"],
            "CVE-2023-0773"
        )

        self.assertEqual(
            row["cve_match_statuses"],
            "online_cpe_candidate"
        )

        self.assertEqual(
            row["cve_evidence_sources"],
            "nvd_cpe_match"
        )

        self.assertEqual(
            row["cvss_sources"],
            "nvd@nist.gov"
        )

        self.assertEqual(
            row["online_cve_attempted"],
            "True"
        )

        self.assertEqual(
            row["online_cve_error"],
            ""
        )

    def test_summary_csv_has_reduced_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = (
                write_inventory_summary_csv_report(
                    analysis=self.analysis(),
                    output_directory=directory,
                    filename="summary.csv"
                )
            )

            with Path(path).open(
                "r",
                encoding="utf-8-sig",
                newline=""
            ) as file:
                reader = csv.DictReader(
                    file,
                    delimiter=";"
                )

                rows = list(reader)

        self.assertEqual(
            reader.fieldnames,
            INVENTORY_SUMMARY_FIELDS
        )

        self.assertEqual(
            len(rows),
            1
        )

        row = rows[0]

        self.assertEqual(
            row["cve_evidence_sources"],
            "nvd_cpe_match"
        )

        self.assertEqual(
            row["online_cve_attempted"],
            "True"
        )

        self.assertNotIn(
            "lookup_error",
            row
        )

        self.assertNotIn(
            "cve_match_reasons",
            row
        )

    def test_html_is_created_and_escapes_company_name(
        self
    ):
        with tempfile.TemporaryDirectory() as directory:
            path = write_inventory_html_report(
                analysis=self.analysis(),
                output_directory=directory,
                filename="inventory.html"
            )

            document = Path(path).read_text(
                encoding="utf-8"
            )

        self.assertIn(
            "Example &lt;Company&gt;",
            document
        )

        self.assertNotIn(
            "Example <Company>",
            document
        )

        self.assertIn(
            "CAM-001",
            document
        )

        self.assertIn(
            "Uniview",
            document
        )

        self.assertIn(
            "CVE-2023-0773",
            document
        )

        self.assertIn(
            "NVD CPE eşleşmesi",
            document
        )

    def test_html_contains_nvd_notice_when_nvd_is_used(
        self
    ):
        with tempfile.TemporaryDirectory() as directory:
            path = write_inventory_html_report(
                analysis=self.analysis(),
                output_directory=directory,
                filename="nvd_report.html"
            )

            document = Path(path).read_text(
                encoding="utf-8"
            )

        self.assertIn(
            NVD_NOTICE,
            document
        )

        self.assertIn(
            "NVD isteği",
            document
        )

        self.assertIn(
            ">1</strong>",
            document
        )

    def test_local_report_does_not_show_nvd_notice(
        self
    ):
        with tempfile.TemporaryDirectory() as directory:
            path = write_inventory_html_report(
                analysis=self.local_analysis(),
                output_directory=directory,
                filename="local_report.html"
            )

            document = Path(path).read_text(
                encoding="utf-8"
            )

        self.assertNotIn(
            NVD_NOTICE,
            document
        )

        self.assertIn(
            "Yerel CVE kaydı",
            document
        )


if __name__ == "__main__":
    unittest.main()