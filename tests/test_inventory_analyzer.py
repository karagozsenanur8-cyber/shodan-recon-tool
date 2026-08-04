import unittest

from src.inventory_analyzer import (
    analyze_inventory
)


class InventoryAnalyzerTests(unittest.TestCase):

    def setUp(self):
        self.fingerprints = [
            {
                "id": "dahua_rtsp",
                "vendor": "Dahua",
                "device_type": "IP Camera",
                "expected_ports": [
                    554
                ],
                "protocols": [
                    "rtsp"
                ],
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
                "id": "CVE-TEST-0001",
                "vendor": "Dahua",
                "affected_series": [
                    "IPC-*"
                ],
                "severity": "HIGH",
                "cvss_score": 8.1,
                "description": "Test",
                "source_url": (
                    "https://example.test/cve"
                )
            }
        ]

    def camera(self, **changes):
        value = {
            "asset_id": "CAM-001",
            "public_ip": "8.8.8.8",
            "public_port": 554,
            "expected_vendor": "Dahua",
            "model": "IPC-1234",
            "firmware_version": "",
            "build_date": "",
            "location": "Building A",
            "inventory_valid": True,
            "shodan_searchable": True,
            "validation_errors": []
        }

        value.update(
            changes
        )

        return value

    def inventory(self, cameras):
        return {
            "company": "Test Company",
            "source_file": "inventory.json",
            "cameras": cameras
        }

    def visible_dahua_host(self):
        return {
            "visible": True,
            "ip": "8.8.8.8",
            "ports": [
                554
            ],
            "hostnames": [],
            "organization": "Example ISP",
            "last_update": (
                "2026-08-01T10:00:00"
            ),
            "data": [
                {
                    "ip_str": "8.8.8.8",
                    "port": 554,
                    "_shodan": {
                        "module": "rtsp-tcp"
                    },
                    "data": (
                        "WWW-Authenticate: "
                        'Digest realm="DahuaRtsp"'
                    )
                }
            ]
        }

    def unknown_host(self):
        return {
            "visible": True,
            "ip": "8.8.8.8",
            "ports": [
                554
            ],
            "hostnames": [],
            "organization": "Example ISP",
            "last_update": (
                "2026-08-01T10:00:00"
            ),
            "data": [
                {
                    "ip_str": "8.8.8.8",
                    "port": 554,
                    "_shodan": {
                        "module": "rtsp-tcp"
                    },
                    "data": (
                        "RTSP/1.0 401 Unauthorized"
                    )
                }
            ]
        }

    def test_visible_endpoint_is_recognized_and_gets_candidate_cve(
        self
    ):
        result = analyze_inventory(
            self.inventory(
                [
                    self.camera()
                ]
            ),
            "fake-key",
            self.fingerprints,
            self.cves,
            host_lookup=(
                lambda key, ip:
                self.visible_dahua_host()
            )
        )

        asset = result[
            "assets"
        ][0]

        self.assertEqual(
            asset["status"],
            "visible_recognized"
        )

        self.assertTrue(
            asset["port_visible"]
        )

        self.assertEqual(
            asset["observed_vendor"],
            "Dahua"
        )

        self.assertEqual(
            asset["candidate_cve_ids"],
            [
                "CVE-TEST-0001"
            ]
        )

        self.assertEqual(
            asset["cve_evidence_sources"],
            [
                "shodan_fingerprint"
            ]
        )

    def test_host_not_found_is_not_visible(self):
        host = {
            "visible": False,
            "ip": "8.8.8.8",
            "data": []
        }

        result = analyze_inventory(
            self.inventory(
                [
                    self.camera()
                ]
            ),
            "fake-key",
            self.fingerprints,
            self.cves,
            host_lookup=(
                lambda key, ip: host
            )
        )

        self.assertEqual(
            result[
                "assets"
            ][0][
                "status"
            ],
            "not_visible"
        )

    def test_visible_ip_without_inventory_port_is_not_endpoint_match(
        self
    ):
        host = self.visible_dahua_host()

        host[
            "data"
        ][0][
            "port"
        ] = 80

        result = analyze_inventory(
            self.inventory(
                [
                    self.camera()
                ]
            ),
            "fake-key",
            self.fingerprints,
            self.cves,
            host_lookup=(
                lambda key, ip: host
            )
        )

        self.assertEqual(
            result[
                "assets"
            ][0][
                "status"
            ],
            "port_not_visible"
        )

    def test_visible_unknown_banner_uses_inventory_cve_evidence(
        self
    ):
        result = analyze_inventory(
            self.inventory(
                [
                    self.camera()
                ]
            ),
            "fake-key",
            self.fingerprints,
            self.cves,
            host_lookup=(
                lambda key, ip:
                self.unknown_host()
            )
        )

        asset = result[
            "assets"
        ][0]

        self.assertEqual(
            asset["status"],
            "visible_unrecognized"
        )

        self.assertEqual(
            asset["candidate_cve_count"],
            1
        )

        self.assertEqual(
            asset["cve_evidence_sources"],
            [
                "inventory_declared"
            ]
        )

        self.assertFalse(
            asset[
                "candidate_cves"
            ][0][
                "banner_verified"
            ]
        )

    def test_private_camera_is_not_looked_up(self):
        call_count = 0

        def lookup(key, ip):
            nonlocal call_count
            call_count += 1

        result = analyze_inventory(
            self.inventory(
                [
                    self.camera(
                        public_ip=(
                            "192.168.1.10"
                        ),
                        shodan_searchable=False
                    )
                ]
            ),
            "fake-key",
            self.fingerprints,
            self.cves,
            host_lookup=lookup
        )

        self.assertEqual(
            call_count,
            0
        )

        self.assertEqual(
            result[
                "assets"
            ][0][
                "status"
            ],
            "not_searchable"
        )

    def test_invalid_camera_does_not_stop_other_assets(
        self
    ):
        cameras = [
            self.camera(
                asset_id="BAD",
                inventory_valid=False,
                shodan_searchable=False,
                validation_errors=[
                    "invalid"
                ]
            ),
            self.camera(
                asset_id="GOOD"
            )
        ]

        result = analyze_inventory(
            self.inventory(
                cameras
            ),
            "fake-key",
            self.fingerprints,
            self.cves,
            host_lookup=(
                lambda key, ip:
                self.visible_dahua_host()
            )
        )

        self.assertEqual(
            result[
                "assets"
            ][0][
                "status"
            ],
            "invalid_inventory"
        )

        self.assertEqual(
            result[
                "assets"
            ][1][
                "status"
            ],
            "visible_recognized"
        )

    def test_same_public_ip_is_queried_once(self):
        call_count = 0

        def lookup(key, ip):
            nonlocal call_count
            call_count += 1

            return self.visible_dahua_host()

        cameras = [
            self.camera(
                asset_id="CAM-001",
                public_port=554
            ),
            self.camera(
                asset_id="CAM-002",
                public_port=80
            )
        ]

        result = analyze_inventory(
            self.inventory(
                cameras
            ),
            "fake-key",
            self.fingerprints,
            self.cves,
            host_lookup=lookup
        )

        self.assertEqual(
            call_count,
            1
        )

        self.assertEqual(
            result[
                "summary"
            ][
                "unique_public_ip_query_count"
            ],
            1
        )

    def test_lookup_failure_is_recorded_without_exposing_key(
        self
    ):
        def lookup(key, ip):
            raise RuntimeError(
                "Shodan host isteği gönderilemedi."
            )

        result = analyze_inventory(
            self.inventory(
                [
                    self.camera()
                ]
            ),
            "super-secret-key",
            self.fingerprints,
            self.cves,
            host_lookup=lookup
        )

        asset = result[
            "assets"
        ][0]

        self.assertEqual(
            asset["status"],
            "lookup_failed"
        )

        self.assertNotIn(
            "super-secret-key",
            asset["lookup_error"]
        )

    def test_online_cve_is_used_when_local_database_has_no_result(
        self
    ):
        nvd_call_count = 0

        def nvd_lookup(
            vendor,
            model,
            api_key=None,
            max_results=20
        ):
            nonlocal nvd_call_count
            nvd_call_count += 1

            return {
                "total_results": 1,
                "cves": [
                    {
                        "id": "CVE-ONLINE-0001",
                        "vendor": vendor,
                        "product_family": model,
                        "severity": "HIGH",
                        "cvss_score": 8.0,
                        "description": "Online test",
                        "source_url": (
                            "https://nvd.nist.gov/"
                            "vuln/detail/"
                            "CVE-ONLINE-0001"
                        ),
                        "match_status": (
                            "online_cpe_candidate"
                        ),
                        "evidence_source": (
                            "nvd_cpe_match"
                        ),
                        "banner_verified": False
                    }
                ]
            }

        result = analyze_inventory(
            self.inventory(
                [
                    self.camera(
                        expected_vendor=(
                            "Uniview"
                        ),
                        model=(
                            "IPC322LB-SF28-A"
                        )
                    )
                ]
            ),
            "fake-key",
            self.fingerprints,
            [],
            host_lookup=(
                lambda key, ip:
                self.unknown_host()
            ),
            online_cve=True,
            nvd_api_key=(
                "fake-nvd-key"
            ),
            nvd_lookup=nvd_lookup
        )

        asset = result[
            "assets"
        ][0]

        self.assertEqual(
            nvd_call_count,
            1
        )

        self.assertTrue(
            asset[
                "online_cve_attempted"
            ]
        )

        self.assertEqual(
            asset["candidate_cve_ids"],
            [
                "CVE-ONLINE-0001"
            ]
        )

        self.assertEqual(
            asset["cve_evidence_sources"],
            [
                "nvd_cpe_match"
            ]
        )

    def test_online_cve_is_not_called_without_flag(
        self
    ):
        nvd_call_count = 0

        def nvd_lookup(
            vendor,
            model,
            **kwargs
        ):
            nonlocal nvd_call_count
            nvd_call_count += 1

            return {
                "cves": []
            }

        analyze_inventory(
            self.inventory(
                [
                    self.camera(
                        expected_vendor="Uniview",
                        model="IPC322LB-SF28-A"
                    )
                ]
            ),
            "fake-key",
            self.fingerprints,
            [],
            host_lookup=(
                lambda key, ip:
                self.unknown_host()
            ),
            online_cve=False,
            nvd_lookup=nvd_lookup
        )

        self.assertEqual(
            nvd_call_count,
            0
        )

    def test_local_cve_prevents_online_request(
        self
    ):
        nvd_call_count = 0

        def nvd_lookup(
            vendor,
            model,
            **kwargs
        ):
            nonlocal nvd_call_count
            nvd_call_count += 1

            return {
                "cves": []
            }

        result = analyze_inventory(
            self.inventory(
                [
                    self.camera()
                ]
            ),
            "fake-key",
            self.fingerprints,
            self.cves,
            host_lookup=(
                lambda key, ip:
                self.visible_dahua_host()
            ),
            online_cve=True,
            nvd_lookup=nvd_lookup
        )

        self.assertEqual(
            nvd_call_count,
            0
        )

        self.assertEqual(
            result[
                "assets"
            ][0][
                "cve_evidence_sources"
            ],
            [
                "shodan_fingerprint"
            ]
        )

    def test_nvd_failure_does_not_stop_inventory_analysis(
        self
    ):
        def nvd_lookup(
            vendor,
            model,
            **kwargs
        ):
            raise RuntimeError(
                "NVD unavailable"
            )

        result = analyze_inventory(
            self.inventory(
                [
                    self.camera(
                        expected_vendor="Uniview",
                        model="IPC322LB-SF28-A"
                    )
                ]
            ),
            "fake-key",
            self.fingerprints,
            [],
            host_lookup=(
                lambda key, ip:
                self.unknown_host()
            ),
            online_cve=True,
            nvd_lookup=nvd_lookup
        )

        asset = result[
            "assets"
        ][0]

        self.assertEqual(
            asset["status"],
            "visible_unrecognized"
        )

        self.assertEqual(
            asset["candidate_cve_count"],
            0
        )

        self.assertIn(
            "NVD unavailable",
            asset["online_cve_error"]
        )

        self.assertEqual(
            result[
                "summary"
            ][
                "online_cve_error_count"
            ],
            1
        )

    def test_same_vendor_and_model_use_one_nvd_request(
        self
    ):
        nvd_call_count = 0

        def nvd_lookup(
            vendor,
            model,
            **kwargs
        ):
            nonlocal nvd_call_count
            nvd_call_count += 1

            return {
                "total_results": 0,
                "cves": []
            }

        cameras = [
            self.camera(
                asset_id="CAM-001",
                expected_vendor="Uniview",
                model="IPC322LB-SF28-A"
            ),
            self.camera(
                asset_id="CAM-002",
                expected_vendor="Uniview",
                model="IPC322LB-SF28-A"
            )
        ]

        result = analyze_inventory(
            self.inventory(
                cameras
            ),
            "fake-key",
            self.fingerprints,
            [],
            host_lookup=(
                lambda key, ip:
                self.unknown_host()
            ),
            online_cve=True,
            nvd_lookup=nvd_lookup
        )

        self.assertEqual(
            nvd_call_count,
            1
        )

        self.assertEqual(
            result[
                "summary"
            ][
                "nvd_request_count"
            ],
            1
        )

        self.assertEqual(
            result[
                "summary"
            ][
                "online_cve_attempted_count"
            ],
            2
        )


if __name__ == "__main__":
    unittest.main()