import json
import tempfile
import unittest
from pathlib import Path

from src.fingerprint_loader import (
    load_fingerprint_document,
    validate_fingerprint_document
)


class FingerprintLoaderTests(
    unittest.TestCase
):

    def valid_document(self):
        return {
            "schema_version": "1.0",
            "file_type": (
                "shodan_camera_fingerprints"
            ),
            "organization": (
                "Test Company"
            ),
            "description": (
                "Test fingerprints"
            ),
            "fingerprints": [
                {
                    "id": (
                        "vendorx_camera_http"
                    ),
                    "enabled": True,
                    "vendor": "VendorX",
                    "product_family": (
                        "Network Camera"
                    ),
                    "model": "Camera-1000",
                    "device_type": (
                        "IP Camera"
                    ),
                    "service": {
                        "protocol": "HTTP",
                        "ports": [
                            80,
                            8080,
                            80
                        ],
                        "shodan_modules": [
                            "HTTP",
                            "https",
                            "http"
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
                        "term_mode": "ANY"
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
                                "product"
                            ],
                            "operator": (
                                "CONTAINS"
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
            ]
        }

    def test_example_file_is_loaded(self):
        document = (
            load_fingerprint_document(
                (
                    "examples/"
                    "customer_fingerprints."
                    "example.json"
                )
            )
        )

        self.assertEqual(
            document["schema_version"],
            "1.0"
        )

        self.assertGreater(
            len(
                document[
                    "fingerprints"
                ]
            ),
            0
        )

    def test_valid_document_is_normalized(
        self
    ):
        document = (
            validate_fingerprint_document(
                self.valid_document()
            )
        )

        fingerprint = document[
            "fingerprints"
        ][0]

        self.assertEqual(
            fingerprint[
                "service"
            ]["protocol"],
            "http"
        )

        self.assertEqual(
            fingerprint[
                "service"
            ]["ports"],
            [
                80,
                8080
            ]
        )

        self.assertEqual(
            fingerprint[
                "service"
            ]["shodan_modules"],
            [
                "http",
                "https"
            ]
        )

        self.assertEqual(
            fingerprint[
                "discovery"
            ]["term_mode"],
            "any"
        )

        self.assertEqual(
            fingerprint[
                "match_rules"
            ][0]["operator"],
            "contains"
        )

    def test_missing_file_raises_error(self):
        with self.assertRaises(
            FileNotFoundError
        ):
            load_fingerprint_document(
                (
                    "examples/"
                    "does_not_exist.json"
                )
            )

    def test_invalid_json_has_clear_error(
        self
    ):
        with tempfile.TemporaryDirectory() as (
            temporary_directory
        ):
            path = (
                Path(
                    temporary_directory
                )
                / "invalid.json"
            )

            path.write_text(
                '{"fingerprints": [}',
                encoding="utf-8"
            )

            with self.assertRaisesRegex(
                ValueError,
                "geçerli JSON değil"
            ):
                load_fingerprint_document(
                    path
                )

    def test_unsupported_schema_is_rejected(
        self
    ):
        document = self.valid_document()

        document[
            "schema_version"
        ] = "2.0"

        with self.assertRaisesRegex(
            ValueError,
            "Desteklenmeyen"
        ):
            validate_fingerprint_document(
                document
            )

    def test_wrong_file_type_is_rejected(
        self
    ):
        document = self.valid_document()

        document["file_type"] = (
            "camera_inventory"
        )

        with self.assertRaisesRegex(
            ValueError,
            "file_type"
        ):
            validate_fingerprint_document(
                document
            )

    def test_duplicate_fingerprint_ids_are_rejected(
        self
    ):
        document = self.valid_document()

        duplicate = json.loads(
            json.dumps(
                document[
                    "fingerprints"
                ][0]
            )
        )

        duplicate["id"] = (
            "VENDORX_CAMERA_HTTP"
        )

        document[
            "fingerprints"
        ].append(
            duplicate
        )

        with self.assertRaisesRegex(
            ValueError,
            "Yinelenen fingerprint"
        ):
            validate_fingerprint_document(
                document
            )

    def test_invalid_port_is_rejected(self):
        document = self.valid_document()

        document[
            "fingerprints"
        ][0]["service"]["ports"] = [
            70000
        ]

        with self.assertRaisesRegex(
            ValueError,
            "en fazla 65535"
        ):
            validate_fingerprint_document(
                document
            )

    def test_empty_discovery_terms_are_rejected(
        self
    ):
        document = self.valid_document()

        document[
            "fingerprints"
        ][0]["discovery"]["terms"] = []

        with self.assertRaisesRegex(
            ValueError,
            "en az bir"
        ):
            validate_fingerprint_document(
                document
            )

    def test_invalid_term_mode_is_rejected(
        self
    ):
        document = self.valid_document()

        document[
            "fingerprints"
        ][0]["discovery"][
            "term_mode"
        ] = "invalid"

        with self.assertRaisesRegex(
            ValueError,
            "term_mode"
        ):
            validate_fingerprint_document(
                document
            )

    def test_duplicate_rule_ids_are_rejected(
        self
    ):
        document = self.valid_document()

        document[
            "fingerprints"
        ][0]["match_rules"][1]["id"] = (
            "VENDOR_SIGNATURE"
        )

        with self.assertRaisesRegex(
            ValueError,
            "yinelenen kural"
        ):
            validate_fingerprint_document(
                document
            )

    def test_unknown_required_rule_is_rejected(
        self
    ):
        document = self.valid_document()

        document[
            "fingerprints"
        ][0]["match_policy"][
            "required_rule_ids"
        ] = [
            "missing_rule"
        ]

        with self.assertRaisesRegex(
            ValueError,
            "zorunlu kural tanımlı değil"
        ):
            validate_fingerprint_document(
                document
            )

    def test_unreachable_score_is_rejected(
        self
    ):
        document = self.valid_document()

        document[
            "fingerprints"
        ][0]["match_policy"][
            "minimum_score"
        ] = 100

        document[
            "fingerprints"
        ][0]["match_rules"][0][
            "score"
        ] = 30

        document[
            "fingerprints"
        ][0]["match_rules"][1][
            "score"
        ] = 20

        with self.assertRaisesRegex(
            ValueError,
            "ulaşılabilecek toplam skor"
        ):
            validate_fingerprint_document(
                document
            )

    def test_unsupported_field_is_rejected(
        self
    ):
        document = self.valid_document()

        document[
            "fingerprints"
        ][0]["match_rules"][0][
            "fields"
        ] = [
            "unknown.field"
        ]

        with self.assertRaisesRegex(
            ValueError,
            "desteklenmeyen alan"
        ):
            validate_fingerprint_document(
                document
            )

    def test_unsupported_operator_is_rejected(
        self
    ):
        document = self.valid_document()

        document[
            "fingerprints"
        ][0]["match_rules"][0][
            "operator"
        ] = "regex"

        with self.assertRaisesRegex(
            ValueError,
            "operator"
        ):
            validate_fingerprint_document(
                document
            )


if __name__ == "__main__":
    unittest.main()