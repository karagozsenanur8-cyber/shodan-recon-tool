import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from src.fingerprint_discovery import (
    build_fingerprint_discovery_row,
    run_fingerprint_query_plan
)
from src.fingerprint_matcher import (
    match_fingerprint
)


class FingerprintDiscoveryTests(
    unittest.TestCase
):

    def fingerprint(self):
        return {
            "id": (
                "vendorx_camera_http"
            ),
            "enabled": True,
            "vendor": "VendorX",
            "product_family": (
                "Network Camera"
            ),
            "model": "Camera-1000",
            "device_type": "IP Camera",
            "service": {
                "protocol": "http",
                "ports": [
                    80
                ],
                "shodan_modules": [
                    "http"
                ]
            },
            "discovery": {
                "terms": [
                    (
                        "VendorX "
                        "Web Server"
                    )
                ],
                "term_mode": "any"
            },
            "match_policy": {
                "minimum_score": 100,
                "required_rule_ids": [
                    "vendor_signature"
                ]
            },
            "match_rules": [
                {
                    "id": (
                        "vendor_signature"
                    ),
                    "description": "",
                    "fields": [
                        "data",
                        "product"
                    ],
                    "operator": (
                        "contains"
                    ),
                    "value": (
                        "VendorX "
                        "Web Server"
                    ),
                    "case_sensitive": (
                        False
                    ),
                    "score": 60
                },
                {
                    "id": (
                        "model_signature"
                    ),
                    "description": "",
                    "fields": [
                        "data",
                        "product"
                    ],
                    "operator": (
                        "contains"
                    ),
                    "value": (
                        "Camera-1000"
                    ),
                    "case_sensitive": (
                        False
                    ),
                    "score": 40
                }
            ],
            "notes": "",
            "reference_urls": []
        }

    def matching_banner(self):
        return {
            "ip_str": "192.0.2.10",
            "port": 80,
            "transport": "tcp",
            "product": (
                "VendorX Web Server"
            ),
            "data": (
                "HTTP/1.1 200 OK\r\n"
                "Server: VendorX "
                "Web Server\r\n"
                "Model: Camera-1000\r\n"
            ),
            "org": (
                "Example Organization"
            ),
            "isp": "Example ISP",
            "asn": "AS64500",
            "timestamp": (
                "2026-08-06T08:00:00"
            ),
            "location": {
                "country_code": "TR",
                "city": "Ankara"
            },
            "_shodan": {
                "module": "http"
            }
        }

    def query_plan(self):
        return {
            "organization": (
                "Test Company"
            ),
            "total_fingerprint_count": 1,
            "enabled_fingerprint_count": 1,
            "disabled_fingerprint_count": 0,
            "countries": [
                "TR"
            ],
            "generated_query_count": 1,
            "unique_query_count": 1,
            "queries": [
                {
                    "query": (
                        'port:80 '
                        '"VendorX Web Server" '
                        "country:TR"
                    ),
                    "fingerprint_ids": [
                        (
                            "vendorx_"
                            "camera_http"
                        )
                    ],
                    "vendor": "VendorX",
                    "model": "Camera-1000",
                    "device_type": (
                        "IP Camera"
                    ),
                    "protocol": "http",
                    "port": 80,
                    "country": "TR",
                    "discovery_terms": [
                        (
                            "VendorX "
                            "Web Server"
                        )
                    ]
                }
            ]
        }

    def test_matching_row_contains_ip_and_evidence(
        self
    ):
        fingerprint = (
            self.fingerprint()
        )

        banner = (
            self.matching_banner()
        )

        evaluation = (
            match_fingerprint(
                banner,
                fingerprint
            )
        )

        row = (
            build_fingerprint_discovery_row(
                match=banner,
                evaluation=evaluation,
                cves=[],
                query=(
                    'port:80 '
                    '"VendorX Web Server"'
                ),
                shodan_total=10,
                run_id="test-run",
                collected_at=(
                    "2026-08-06T08:00:00"
                )
            )
        )

        self.assertEqual(
            row["ip"],
            "192.0.2.10"
        )

        self.assertTrue(
            row["matched"]
        )

        self.assertTrue(
            row["port_match"]
        )

        self.assertTrue(
            row["protocol_match"]
        )

        self.assertEqual(
            row["match_score"],
            100
        )

        self.assertIn(
            "vendor_signature",
            row["matched_rule_ids"]
        )

        self.assertIn(
            "eşleşmiş kabul edildi",
            row["match_explanation"]
        )

    def test_rejected_row_has_explanation(
        self
    ):
        fingerprint = (
            self.fingerprint()
        )

        banner = (
            self.matching_banner()
        )

        banner["data"] = (
            "VendorX Web Server"
        )

        banner["product"] = ""

        evaluation = (
            match_fingerprint(
                banner,
                fingerprint
            )
        )

        row = (
            build_fingerprint_discovery_row(
                match=banner,
                evaluation=evaluation,
                cves=[],
                query="test",
                shodan_total=1,
                run_id="test-run",
                collected_at="test-time"
            )
        )

        self.assertFalse(
            row["matched"]
        )

        self.assertEqual(
            row["match_score"],
            60
        )

        self.assertIn(
            "eşleşmiş kabul edilmedi",
            row["match_explanation"]
        )

    @patch(
        "src.fingerprint_discovery."
        "search_hosts"
    )
    def test_query_plan_returns_matching_ip(
        self,
        mock_search_hosts
    ):
        mock_search_hosts.return_value = {
            "total": 1,
            "page": 1,
            "matches": [
                self.matching_banner()
            ]
        }

        with redirect_stdout(
            io.StringIO()
        ):
            result = (
                run_fingerprint_query_plan(
                    api_key="fake-key",
                    query_plan=(
                        self.query_plan()
                    ),
                    fingerprints=[
                        self.fingerprint()
                    ],
                    cves=[],
                    pages=1
                )
            )

        mock_search_hosts.assert_called_once_with(
            "fake-key",
            (
                'port:80 '
                '"VendorX Web Server" '
                "country:TR"
            ),
            page=1
        )

        self.assertEqual(
            result["returned_count"],
            1
        )

        self.assertEqual(
            result["recognized_count"],
            1
        )

        self.assertEqual(
            result["rejected_count"],
            0
        )

        self.assertEqual(
            result["rows"][0]["ip"],
            "192.0.2.10"
        )

    @patch(
        "src.fingerprint_discovery."
        "search_hosts"
    )
    def test_rejected_shodan_candidate_is_reported(
        self,
        mock_search_hosts
    ):
        banner = (
            self.matching_banner()
        )

        banner["data"] = (
            "VendorX Web Server"
        )

        banner["product"] = ""

        mock_search_hosts.return_value = {
            "total": 1,
            "page": 1,
            "matches": [
                banner
            ]
        }

        with redirect_stdout(
            io.StringIO()
        ):
            result = (
                run_fingerprint_query_plan(
                    api_key="fake-key",
                    query_plan=(
                        self.query_plan()
                    ),
                    fingerprints=[
                        self.fingerprint()
                    ],
                    cves=[],
                    pages=1
                )
            )

        self.assertEqual(
            result["returned_count"],
            1
        )

        self.assertEqual(
            result["recognized_count"],
            0
        )

        self.assertEqual(
            result["rejected_count"],
            1
        )

        self.assertFalse(
            result["rows"][0][
                "matched"
            ]
        )

    @patch(
        "src.fingerprint_discovery."
        "search_hosts"
    )
    def test_duplicate_ip_port_is_removed(
        self,
        mock_search_hosts
    ):
        mock_search_hosts.side_effect = [
            {
                "total": 1,
                "page": 1,
                "matches": [
                    self.matching_banner()
                ]
            },
            {
                "total": 1,
                "page": 1,
                "matches": [
                    self.matching_banner()
                ]
            }
        ]

        plan = self.query_plan()

        second_query = dict(
            plan["queries"][0]
        )

        second_query["query"] = (
            'port:80 "Camera-1000" '
            "country:TR"
        )

        plan["queries"].append(
            second_query
        )

        plan["unique_query_count"] = 2

        with redirect_stdout(
            io.StringIO()
        ):
            result = (
                run_fingerprint_query_plan(
                    api_key="fake-key",
                    query_plan=plan,
                    fingerprints=[
                        self.fingerprint()
                    ],
                    cves=[],
                    pages=1
                )
            )

        self.assertEqual(
            mock_search_hosts.call_count,
            2
        )

        self.assertEqual(
            result["returned_count"],
            1
        )

    @patch(
        "src.fingerprint_discovery."
        "search_hosts"
    )
    def test_search_error_is_counted(
        self,
        mock_search_hosts
    ):
        mock_search_hosts.side_effect = (
            RuntimeError(
                "test error"
            )
        )

        with redirect_stdout(
            io.StringIO()
        ):
            result = (
                run_fingerprint_query_plan(
                    api_key="fake-key",
                    query_plan=(
                        self.query_plan()
                    ),
                    fingerprints=[
                        self.fingerprint()
                    ],
                    cves=[],
                    pages=1
                )
            )

        self.assertEqual(
            result[
                "successful_query_count"
            ],
            0
        )

        self.assertEqual(
            result[
                "failed_query_count"
            ],
            1
        )

        self.assertEqual(
            result[
                "requested_page_count"
            ],
            0
        )

    @patch(
        "src.fingerprint_discovery."
        "search_hosts"
    )
    def test_short_page_stops_pagination(
        self,
        mock_search_hosts
    ):
        mock_search_hosts.return_value = {
            "total": 1,
            "page": 1,
            "matches": [
                self.matching_banner()
            ]
        }

        with redirect_stdout(
            io.StringIO()
        ):
            result = (
                run_fingerprint_query_plan(
                    api_key="fake-key",
                    query_plan=(
                        self.query_plan()
                    ),
                    fingerprints=[
                        self.fingerprint()
                    ],
                    cves=[],
                    pages=3
                )
            )

        self.assertEqual(
            mock_search_hosts.call_count,
            1
        )

        self.assertEqual(
            result[
                "requested_page_count"
            ],
            1
        )


if __name__ == "__main__":
    unittest.main()