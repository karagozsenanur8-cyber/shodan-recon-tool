import unittest

from src.fingerprint_matcher import (
    match_fingerprint,
    match_fingerprints
)


class FingerprintMatcherTests(
    unittest.TestCase
):

    def fingerprint(
        self,
        fingerprint_id=(
            "vendorx_camera_http"
        ),
        enabled=True
    ):
        return {
            "id": fingerprint_id,
            "enabled": enabled,
            "vendor": "VendorX",
            "product_family": (
                "Network Camera"
            ),
            "model": "Camera-1000",
            "device_type": "IP Camera",
            "service": {
                "protocol": "http",
                "ports": [
                    80,
                    8080
                ],
                "shodan_modules": [
                    "http",
                    "https"
                ]
            },
            "discovery": {
                "terms": [
                    (
                        "VendorX "
                        "Web Server"
                    ),
                    "Camera-1000"
                ],
                "term_mode": "any"
            },
            "match_policy": {
                "minimum_score": 80,
                "required_rule_ids": [
                    "vendor_signature"
                ]
            },
            "match_rules": [
                {
                    "id": (
                        "vendor_signature"
                    ),
                    "description": (
                        "Vendor signature"
                    ),
                    "fields": [
                        "data",
                        "product",
                        "http.server"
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
                    "description": (
                        "Model signature"
                    ),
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
            "http": {
                "server": (
                    "VendorX Web Server"
                )
            },
            "_shodan": {
                "module": "http"
            }
        }

    def test_complete_evidence_matches(
        self
    ):
        result = match_fingerprint(
            self.matching_banner(),
            self.fingerprint()
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertEqual(
            result["match_score"],
            100
        )

        self.assertEqual(
            result["maximum_score"],
            100
        )

        self.assertEqual(
            result["confidence"],
            "high"
        )

        self.assertEqual(
            result["matched_rule_ids"],
            [
                "vendor_signature",
                "model_signature"
            ]
        )

    def test_ip_is_not_required_for_matching(
        self
    ):
        banner = (
            self.matching_banner()
        )

        banner.pop("ip_str")

        result = match_fingerprint(
            banner,
            self.fingerprint()
        )

        self.assertTrue(
            result["matched"]
        )

    def test_wrong_port_is_rejected(self):
        banner = (
            self.matching_banner()
        )

        banner["port"] = 443

        result = match_fingerprint(
            banner,
            self.fingerprint()
        )

        self.assertFalse(
            result["matched"]
        )

        self.assertFalse(
            result["port_match"]
        )

        self.assertEqual(
            result["match_score"],
            100
        )

    def test_wrong_protocol_is_rejected(
        self
    ):
        banner = (
            self.matching_banner()
        )

        banner["_shodan"][
            "module"
        ] = "ftp"

        result = match_fingerprint(
            banner,
            self.fingerprint()
        )

        self.assertFalse(
            result["matched"]
        )

        self.assertFalse(
            result["protocol_match"]
        )

    def test_required_rule_is_enforced(
        self
    ):
        banner = {
            "port": 80,
            "protocol": "http",
            "data": (
                "Camera-1000 Camera-1000"
            ),
            "_shodan": {
                "module": "http"
            }
        }

        result = match_fingerprint(
            banner,
            self.fingerprint()
        )

        self.assertFalse(
            result["matched"]
        )

        self.assertFalse(
            result[
                "required_rules_match"
            ]
        )

        self.assertIn(
            "vendor_signature",
            result[
                "missing_required_rule_ids"
            ]
        )

    def test_minimum_score_is_enforced(
        self
    ):
        banner = {
            "port": 80,
            "protocol": "http",
            "data": (
                "VendorX Web Server"
            ),
            "_shodan": {
                "module": "http"
            }
        }

        result = match_fingerprint(
            banner,
            self.fingerprint()
        )

        self.assertFalse(
            result["matched"]
        )

        self.assertTrue(
            result[
                "required_rules_match"
            ]
        )

        self.assertFalse(
            result["score_match"]
        )

        self.assertEqual(
            result["match_score"],
            60
        )

    def test_nested_http_field_matches(
        self
    ):
        banner = {
            "port": 80,
            "protocol": "http",
            "product": "Camera-1000",
            "http": {
                "server": (
                    "VendorX Web Server"
                )
            },
            "_shodan": {
                "module": "http"
            }
        }

        result = match_fingerprint(
            banner,
            self.fingerprint()
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertIn(
            "http.server",
            result["matched_fields"]
        )

    def test_contains_is_case_insensitive(
        self
    ):
        banner = (
            self.matching_banner()
        )

        banner["data"] = (
            "vendorx web server "
            "camera-1000"
        )

        banner["product"] = ""

        banner["http"] = {}

        result = match_fingerprint(
            banner,
            self.fingerprint()
        )

        self.assertTrue(
            result["matched"]
        )

    def test_equals_operator_requires_full_value(
        self
    ):
        fingerprint = (
            self.fingerprint()
        )

        fingerprint["match_policy"] = {
            "minimum_score": 100,
            "required_rule_ids": [
                "exact_product"
            ]
        }

        fingerprint["match_rules"] = [
            {
                "id": "exact_product",
                "description": "",
                "fields": [
                    "product"
                ],
                "operator": "equals",
                "value": (
                    "VendorX Camera"
                ),
                "case_sensitive": False,
                "score": 100
            }
        ]

        banner = {
            "port": 80,
            "protocol": "http",
            "product": (
                "VendorX Camera Pro"
            )
        }

        result = match_fingerprint(
            banner,
            fingerprint
        )

        self.assertFalse(
            result["matched"]
        )

        banner["product"] = (
            "vendorx camera"
        )

        result = match_fingerprint(
            banner,
            fingerprint
        )

        self.assertTrue(
            result["matched"]
        )

    def test_https_is_compatible_with_http_family(
        self
    ):
        banner = (
            self.matching_banner()
        )

        banner["_shodan"][
            "module"
        ] = "https"

        banner.pop(
            "protocol",
            None
        )

        result = match_fingerprint(
            banner,
            self.fingerprint()
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertTrue(
            result["protocol_match"]
        )

    def test_match_explanation_contains_evidence(
        self
    ):
        result = match_fingerprint(
            self.matching_banner(),
            self.fingerprint()
        )

        explanation = result[
            "match_explanation"
        ]

        self.assertIn(
            "80 numaralı port",
            explanation
        )

        self.assertIn(
            "vendor_signature",
            explanation
        )

        self.assertIn(
            "Camera-1000",
            explanation
        )

        self.assertIn(
            "Kanıt skoru 100/100",
            explanation
        )

        self.assertIn(
            "eşleşmiş kabul edildi",
            explanation
        )

    def test_allowed_ids_limit_evaluation(
        self
    ):
        first = self.fingerprint(
            fingerprint_id="camera_one"
        )

        second = self.fingerprint(
            fingerprint_id="camera_two"
        )

        result = match_fingerprints(
            banner=(
                self.matching_banner()
            ),
            fingerprints=[
                first,
                second
            ],
            allowed_fingerprint_ids=[
                "camera_two"
            ]
        )

        self.assertEqual(
            result["evaluated_count"],
            1
        )

        self.assertEqual(
            result["best_match"][
                "fingerprint_id"
            ],
            "camera_two"
        )

    def test_disabled_fingerprint_is_not_evaluated(
        self
    ):
        result = match_fingerprints(
            banner=(
                self.matching_banner()
            ),
            fingerprints=[
                self.fingerprint(
                    enabled=False
                )
            ]
        )

        self.assertFalse(
            result["matched"]
        )

        self.assertEqual(
            result["evaluated_count"],
            0
        )

    def test_best_match_is_selected(
        self
    ):
        weak_fingerprint = (
            self.fingerprint(
                fingerprint_id=(
                    "weak_camera"
                )
            )
        )

        weak_fingerprint[
            "match_policy"
        ]["minimum_score"] = 60

        weak_fingerprint[
            "match_rules"
        ] = [
            weak_fingerprint[
                "match_rules"
            ][0]
        ]

        strong_fingerprint = (
            self.fingerprint(
                fingerprint_id=(
                    "strong_camera"
                )
            )
        )

        result = match_fingerprints(
            banner=(
                self.matching_banner()
            ),
            fingerprints=[
                weak_fingerprint,
                strong_fingerprint
            ]
        )

        self.assertTrue(
            result["matched"]
        )

        self.assertEqual(
            result["matched_count"],
            2
        )

        self.assertEqual(
            result["best_match"][
                "fingerprint_id"
            ],
            "strong_camera"
        )


if __name__ == "__main__":
    unittest.main()