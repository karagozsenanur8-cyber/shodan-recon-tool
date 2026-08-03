import json
import tempfile
import unittest
from pathlib import Path

from src.cve_checker import find_candidate_cves, load_cves


class CVECheckerTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.cves = load_cves("config/cve_database.json")

    def test_cve_database_is_loaded(self):
        self.assertIsInstance(self.cves, list)
        self.assertEqual(len(self.cves), 6)

    def test_loaded_cves_have_required_fields(self):
        required_fields = {
            "id", "vendor", "product_family", "severity",
            "cvss_score", "description", "affected_series",
            "recommendation", "published_date", "source_url"
        }

        for cve in self.cves:
            self.assertTrue(required_fields.issubset(cve.keys()))

    def test_missing_database_raises_error(self):
        with self.assertRaises(FileNotFoundError):
            load_cves("config/does_not_exist.json")

    def test_duplicate_cve_id_is_rejected(self):
        duplicate_data = {"cves": [self.cves[0], self.cves[0]]}

        with tempfile.TemporaryDirectory() as temp_directory:
            file_path = Path(temp_directory) / "duplicates.json"
            file_path.write_text(
                json.dumps(duplicate_data),
                encoding="utf-8"
            )

            with self.assertRaises(ValueError):
                load_cves(file_path)

    def test_dahua_vendor_only_returns_two_candidates(self):
        device = {
            "matched": True,
            "vendor": "Dahua",
            "device_type": "IP Camera"
        }

        candidates = find_candidate_cves(device, self.cves)

        self.assertEqual(len(candidates), 2)
        self.assertTrue(all(
            item["match_level"] == "vendor_candidate"
            for item in candidates
        ))

    def test_dahua_series_match_is_stronger(self):
        device = {
            "matched": True,
            "vendor": "Dahua",
            "model": "IPC-2ABC"
        }

        candidates = find_candidate_cves(device, self.cves)

        self.assertEqual(len(candidates), 2)
        self.assertTrue(all(
            item["match_level"] == "series_candidate"
            for item in candidates
        ))

    def test_old_dahua_build_is_affected_build_candidate(self):
        device = {
            "matched": True,
            "vendor": "Dahua",
            "model": "IPC-2ABC",
            "build_date": "2025-04-15"
        }

        candidates = find_candidate_cves(device, self.cves)

        self.assertEqual(len(candidates), 2)
        self.assertTrue(all(
            item["match_level"] == "affected_build_candidate"
            for item in candidates
        ))

    def test_new_dahua_build_is_excluded(self):
        device = {
            "matched": True,
            "vendor": "Dahua",
            "model": "IPC-2ABC",
            "build_date": "2025-04-16"
        }

        self.assertEqual(find_candidate_cves(device, self.cves), [])

    def test_hikvision_series_returns_four_candidates(self):
        device = {
            "matched": True,
            "vendor": "Hikvision",
            "model": "DS-2CD2143G0"
        }

        candidates = find_candidate_cves(device, self.cves)

        self.assertEqual(len(candidates), 4)
        self.assertTrue(all(
            item["match_level"] == "series_candidate"
            for item in candidates
        ))

    def test_unmatched_device_returns_no_candidates(self):
        self.assertEqual(
            find_candidate_cves({"matched": False}, self.cves),
            []
        )


if __name__ == "__main__":
    unittest.main()