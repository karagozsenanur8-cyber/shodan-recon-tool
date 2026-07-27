import unittest

from src.banner_parser import identify_device, load_fingerprints
from src.cve_checker import find_candidate_cves, load_cves


class ReconWorkflowTests(unittest.TestCase):

    def test_dahua_banner_produces_candidate_cves(self):
        fingerprints = load_fingerprints(
            "config/fingerprints.json"
        )

        cves = load_cves(
            "config/cve_database.json"
        )

        banner = {
            "port": 554,
            "protocol": "rtsp",
            "transport": "tcp",
            "data": (
                "RTSP/1.0 401 Unauthorized\r\n"
                'WWW-Authenticate: Digest realm="DahuaRtsp"\r\n'
            )
        }

        device = identify_device(
            banner,
            fingerprints
        )

        candidates = find_candidate_cves(
            device,
            cves
        )

        self.assertTrue(device["matched"])
        self.assertEqual(device["vendor"], "Dahua")

        self.assertEqual(len(candidates), 2)

        for candidate in candidates:
            self.assertEqual(
                candidate["match_status"],
                "candidate"
            )


if __name__ == "__main__":
    unittest.main()