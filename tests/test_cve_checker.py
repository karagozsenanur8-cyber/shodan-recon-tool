import json
import tempfile
import unittest
from pathlib import Path

from src.cve_checker import (
    find_candidate_cves,
    find_inventory_candidate_cves,
    load_cves
)


class CVECheckerTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cves = load_cves(
            "config/cve_database.json"
        )

    def write_cve_file(
        self,
        directory,
        cves,
        schema_version=3
    ):
        path = (
            Path(directory)
            / "cves.json"
        )

        path.write_text(
            json.dumps(
                {
                    "schema_version": (
                        schema_version
                    ),
                    "cves": cves
                }
            ),
            encoding="utf-8"
        )

        return path

    def test_cve_database_is_loaded(self):
        self.assertIsInstance(
            self.cves,
            list
        )

        self.assertGreater(
            len(self.cves),
            0
        )

    def test_loaded_cves_have_required_fields(self):
        required_fields = {
            "id",
            "vendor",
            "product_family",
            "severity",
            "cvss_score",
            "description",
            "affected_series",
            "recommendation",
            "published_date",
            "source_url"
        }

        for cve in self.cves:
            self.assertTrue(
                required_fields.issubset(
                    cve.keys()
                )
            )

    def test_missing_database_raises_error(self):
        with self.assertRaises(
            FileNotFoundError
        ):
            load_cves(
                "config/does_not_exist.json"
            )

    def test_duplicate_cve_id_is_rejected(self):
        duplicate_data = [
            self.cves[0],
            self.cves[0]
        ]

        with tempfile.TemporaryDirectory() as directory:
            path = self.write_cve_file(
                directory,
                duplicate_data
            )

            with self.assertRaises(
                ValueError
            ):
                load_cves(
                    path
                )

    def test_optional_version_fields_must_be_lists(self):
        invalid_cve = (
            self.cves[0].copy()
        )

        invalid_cve[
            "affected_versions"
        ] = "1.0"

        with tempfile.TemporaryDirectory() as directory:
            path = self.write_cve_file(
                directory,
                [invalid_cve]
            )

            with self.assertRaisesRegex(
                ValueError,
                "affected_versions liste olmalıdır"
            ):
                load_cves(
                    path
                )

    def test_fixed_versions_must_be_list(self):
        invalid_cve = (
            self.cves[0].copy()
        )

        invalid_cve[
            "fixed_versions"
        ] = "2.0"

        with tempfile.TemporaryDirectory() as directory:
            path = self.write_cve_file(
                directory,
                [invalid_cve]
            )

            with self.assertRaisesRegex(
                ValueError,
                "fixed_versions liste olmalıdır"
            ):
                load_cves(
                    path
                )

    def test_affected_models_must_be_list(self):
        invalid_cve = (
            self.cves[0].copy()
        )

        invalid_cve[
            "affected_models"
        ] = "MODEL-1"

        with tempfile.TemporaryDirectory() as directory:
            path = self.write_cve_file(
                directory,
                [invalid_cve]
            )

            with self.assertRaisesRegex(
                ValueError,
                "affected_models liste olmalıdır"
            ):
                load_cves(
                    path
                )

    def test_version_comparison_flag_must_be_boolean(self):
        invalid_cve = (
            self.cves[0].copy()
        )

        invalid_cve[
            "version_comparison_supported"
        ] = "false"

        with tempfile.TemporaryDirectory() as directory:
            path = self.write_cve_file(
                directory,
                [invalid_cve]
            )

            with self.assertRaisesRegex(
                ValueError,
                "version_comparison_supported boolean olmalıdır"
            ):
                load_cves(
                    path
                )

    def test_invalid_advisory_url_is_rejected(self):
        invalid_cve = (
            self.cves[0].copy()
        )

        invalid_cve[
            "advisory_url"
        ] = "not-a-url"

        with tempfile.TemporaryDirectory() as directory:
            path = self.write_cve_file(
                directory,
                [invalid_cve]
            )

            with self.assertRaisesRegex(
                ValueError,
                "geçersiz advisory_url"
            ):
                load_cves(
                    path
                )

    def test_unsupported_schema_version_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_cve_file(
                directory,
                [],
                schema_version=99
            )

            with self.assertRaisesRegex(
                ValueError,
                "Desteklenmeyen CVE schema_version"
            ):
                load_cves(
                    path
                )

    def test_dahua_vendor_only_returns_candidates(self):
        device = {
            "matched": True,
            "vendor": "Dahua",
            "device_type": "IP Camera"
        }

        candidates = find_candidate_cves(
            device,
            self.cves
        )

        self.assertGreater(
            len(candidates),
            0
        )

        for candidate in candidates:
            self.assertEqual(
                candidate["vendor"],
                "Dahua"
            )

            self.assertEqual(
                candidate["match_level"],
                "vendor_candidate"
            )

            self.assertEqual(
                candidate["evidence_source"],
                "shodan_fingerprint"
            )

            self.assertTrue(
                candidate["banner_verified"]
            )

    def test_dahua_series_match_is_stronger(self):
        device = {
            "matched": True,
            "vendor": "Dahua",
            "model": "IPC-2ABC"
        }

        candidates = find_candidate_cves(
            device,
            self.cves
        )

        self.assertGreater(
            len(candidates),
            0
        )

        for candidate in candidates:
            self.assertEqual(
                candidate["match_level"],
                "series_candidate"
            )

    def test_old_dahua_build_is_affected_candidate(self):
        device = {
            "matched": True,
            "vendor": "Dahua",
            "model": "IPC-2ABC",
            "build_date": "2025-04-15"
        }

        candidates = find_candidate_cves(
            device,
            self.cves
        )

        self.assertGreater(
            len(candidates),
            0
        )

        for candidate in candidates:
            self.assertEqual(
                candidate["match_level"],
                "affected_build_candidate"
            )

    def test_new_dahua_build_is_excluded(self):
        device = {
            "matched": True,
            "vendor": "Dahua",
            "model": "IPC-2ABC",
            "build_date": "2025-04-16"
        }

        candidates = find_candidate_cves(
            device,
            self.cves
        )

        self.assertEqual(
            candidates,
            []
        )

    def test_hikvision_series_returns_candidates(self):
        device = {
            "matched": True,
            "vendor": "Hikvision",
            "model": "DS-2CD2143G0"
        }

        candidates = find_candidate_cves(
            device,
            self.cves
        )

        self.assertGreater(
            len(candidates),
            0
        )

        for candidate in candidates:
            self.assertEqual(
                candidate["vendor"],
                "Hikvision"
            )

            self.assertEqual(
                candidate["match_level"],
                "series_candidate"
            )

    def test_unmatched_device_returns_no_candidates(self):
        candidates = find_candidate_cves(
            {
                "matched": False
            },
            self.cves
        )

        self.assertEqual(
            candidates,
            []
        )

    def test_inventory_vendor_creates_low_evidence_candidates(self):
        camera = {
            "expected_vendor": "Dahua",
            "model": "",
            "build_date": ""
        }

        candidates = find_inventory_candidate_cves(
            camera,
            self.cves
        )

        self.assertGreater(
            len(candidates),
            0
        )

        for candidate in candidates:
            self.assertEqual(
                candidate["match_level"],
                "inventory_vendor_candidate"
            )

            self.assertEqual(
                candidate["evidence_source"],
                "inventory_declared"
            )

            self.assertFalse(
                candidate["banner_verified"]
            )

    def test_inventory_model_creates_series_candidate(self):
        test_cves = [
            {
                "id": "CVE-TEST-0001",
                "vendor": "ExampleVendor",
                "affected_series": [
                    "CAM-*"
                ],
                "affected_build_before": (
                    "2026-01-01"
                )
            }
        ]

        camera = {
            "expected_vendor": "ExampleVendor",
            "model": "CAM-100",
            "build_date": ""
        }

        candidates = find_inventory_candidate_cves(
            camera,
            test_cves
        )

        self.assertEqual(
            len(candidates),
            1
        )

        self.assertEqual(
            candidates[0]["match_level"],
            "inventory_series_candidate"
        )

        self.assertEqual(
            candidates[0]["evidence_source"],
            "inventory_declared"
        )

        self.assertFalse(
            candidates[0]["banner_verified"]
        )

    def test_inventory_old_build_creates_build_candidate(self):
        test_cves = [
            {
                "id": "CVE-TEST-0001",
                "vendor": "ExampleVendor",
                "affected_series": [
                    "CAM-*"
                ],
                "affected_build_before": (
                    "2026-01-01"
                )
            }
        ]

        camera = {
            "expected_vendor": "ExampleVendor",
            "model": "CAM-100",
            "build_date": "2025-12-01"
        }

        candidates = find_inventory_candidate_cves(
            camera,
            test_cves
        )

        self.assertEqual(
            len(candidates),
            1
        )

        self.assertEqual(
            candidates[0]["match_level"],
            "inventory_affected_build_candidate"
        )

    def test_inventory_without_vendor_returns_no_candidates(self):
        candidates = find_inventory_candidate_cves(
            {
                "model": "CAM-100"
            },
            [
                {
                    "vendor": "ExampleVendor"
                }
            ]
        )

        self.assertEqual(
            candidates,
            []
        )

    def test_unknown_inventory_vendor_returns_no_candidates(self):
        candidates = find_inventory_candidate_cves(
            {
                "expected_vendor": "UnsupportedVendor",
                "model": "CAM-100"
            },
            self.cves
        )

        self.assertEqual(
            candidates,
            []
        )


if __name__ == "__main__":
    unittest.main()