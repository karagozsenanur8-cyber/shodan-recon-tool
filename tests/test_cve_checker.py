import unittest

from src.cve_checker import find_candidate_cves, load_cves


class CVECheckerTests(unittest.TestCase):

    def test_cve_database_is_loaded(self):
        cves = load_cves(
            "config/cve_database.json"
        )

        self.assertIsInstance(cves, list)
        self.assertGreater(len(cves), 0)

    def test_loaded_cves_have_required_fields(self):
        cves = load_cves(
            "config/cve_database.json"
        )

        required_fields = {
            "id",
            "vendor",
            "severity",
            "cvss_score",
            "description",
            "source_url"
        }

        for cve in cves:
            self.assertTrue(
                required_fields.issubset(cve.keys())
            )

    def test_missing_database_raises_error(self):
        with self.assertRaises(FileNotFoundError):
            load_cves(
                "config/does_not_exist.json"
            )

    def test_dahua_returns_candidate_cves(self):
        cves = load_cves(
            "config/cve_database.json"
        )

        device = {
            "matched": True,
            "vendor": "Dahua",
            "device_type": "IP Camera"
        }

        candidates = find_candidate_cves(
            device,
            cves
        )

        self.assertEqual(len(candidates), 2)

        for candidate in candidates:
            self.assertEqual(
                candidate["vendor"],
                "Dahua"
            )
            self.assertEqual(
                candidate["match_status"],
                "candidate"
            )

    def test_hikvision_returns_no_candidate_cves(self):
        cves = load_cves(
            "config/cve_database.json"
        )

        device = {
            "matched": True,
            "vendor": "Hikvision",
            "device_type": "IP Camera"
        }

        candidates = find_candidate_cves(
            device,
            cves
        )

        self.assertEqual(candidates, [])

    def test_unmatched_device_returns_no_candidates(self):
        cves = load_cves(
            "config/cve_database.json"
        )

        device = {
            "matched": False
        }

        candidates = find_candidate_cves(
            device,
            cves
        )

        self.assertEqual(candidates, [])


if __name__ == "__main__":
    unittest.main()