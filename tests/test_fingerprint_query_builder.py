import unittest

from src.fingerprint_query_builder import (
    build_fingerprint_query_plan
)


class FingerprintQueryBuilderTests(
    unittest.TestCase
):

    def fingerprint(
        self,
        fingerprint_id=(
            "vendorx_camera_http"
        ),
        ports=None,
        terms=None,
        term_mode="any",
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
                "ports": (
                    ports
                    if ports is not None
                    else [80]
                ),
                "shodan_modules": [
                    "http"
                ]
            },
            "discovery": {
                "terms": (
                    terms
                    if terms is not None
                    else [
                        (
                            "VendorX "
                            "Web Server"
                        )
                    ]
                ),
                "term_mode": term_mode
            },
            "match_policy": {
                "minimum_score": 60,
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
                        "data"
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
                }
            ],
            "notes": "",
            "reference_urls": []
        }

    def document(self, fingerprints):
        return {
            "schema_version": "1.0",
            "file_type": (
                "shodan_camera_fingerprints"
            ),
            "organization": (
                "Test Company"
            ),
            "description": "",
            "fingerprints": fingerprints
        }

    def test_any_mode_creates_one_query_per_term(
        self
    ):
        document = self.document([
            self.fingerprint(
                terms=[
                    (
                        "VendorX "
                        "Web Server"
                    ),
                    "Camera-1000"
                ],
                term_mode="any"
            )
        ])

        plan = (
            build_fingerprint_query_plan(
                document
            )
        )

        queries = [
            entry["query"]
            for entry in plan["queries"]
        ]

        self.assertEqual(
            queries,
            [
                (
                    'port:80 '
                    '"VendorX Web Server"'
                ),
                (
                    'port:80 '
                    '"Camera-1000"'
                )
            ]
        )

    def test_all_mode_combines_terms(
        self
    ):
        document = self.document([
            self.fingerprint(
                terms=[
                    (
                        "VendorX "
                        "Web Server"
                    ),
                    "Camera-1000"
                ],
                term_mode="all"
            )
        ])

        plan = (
            build_fingerprint_query_plan(
                document
            )
        )

        self.assertEqual(
            plan["queries"][0]["query"],
            (
                'port:80 '
                '"VendorX Web Server" '
                '"Camera-1000"'
            )
        )

        self.assertEqual(
            plan["unique_query_count"],
            1
        )

    def test_multiple_ports_create_multiple_queries(
        self
    ):
        document = self.document([
            self.fingerprint(
                ports=[
                    80,
                    8080
                ]
            )
        ])

        plan = (
            build_fingerprint_query_plan(
                document
            )
        )

        queries = [
            entry["query"]
            for entry in plan["queries"]
        ]

        self.assertEqual(
            queries,
            [
                (
                    'port:80 '
                    '"VendorX Web Server"'
                ),
                (
                    'port:8080 '
                    '"VendorX Web Server"'
                )
            ]
        )

    def test_country_filter_is_added(
        self
    ):
        document = self.document([
            self.fingerprint()
        ])

        plan = (
            build_fingerprint_query_plan(
                document,
                countries=[
                    "tr",
                    "DE"
                ]
            )
        )

        queries = [
            entry["query"]
            for entry in plan["queries"]
        ]

        self.assertEqual(
            queries,
            [
                (
                    'port:80 '
                    '"VendorX Web Server" '
                    "country:TR"
                ),
                (
                    'port:80 '
                    '"VendorX Web Server" '
                    "country:DE"
                )
            ]
        )

    def test_duplicate_countries_are_removed(
        self
    ):
        document = self.document([
            self.fingerprint()
        ])

        plan = (
            build_fingerprint_query_plan(
                document,
                countries=[
                    "TR",
                    "tr",
                    " TR "
                ]
            )
        )

        self.assertEqual(
            plan["countries"],
            [
                "TR"
            ]
        )

        self.assertEqual(
            plan["unique_query_count"],
            1
        )

    def test_disabled_fingerprint_is_ignored(
        self
    ):
        document = self.document([
            self.fingerprint(
                enabled=False
            )
        ])

        plan = (
            build_fingerprint_query_plan(
                document
            )
        )

        self.assertEqual(
            plan[
                "enabled_fingerprint_count"
            ],
            0
        )

        self.assertEqual(
            plan[
                "disabled_fingerprint_count"
            ],
            1
        )

        self.assertEqual(
            plan["queries"],
            []
        )

    def test_duplicate_queries_are_merged(
        self
    ):
        first = self.fingerprint(
            fingerprint_id="camera_one"
        )

        second = self.fingerprint(
            fingerprint_id="camera_two"
        )

        document = self.document([
            first,
            second
        ])

        plan = (
            build_fingerprint_query_plan(
                document
            )
        )

        self.assertEqual(
            plan[
                "generated_query_count"
            ],
            2
        )

        self.assertEqual(
            plan["unique_query_count"],
            1
        )

        self.assertEqual(
            plan["queries"][0][
                "fingerprint_ids"
            ],
            [
                "camera_one",
                "camera_two"
            ]
        )

    def test_query_entry_contains_metadata(
        self
    ):
        document = self.document([
            self.fingerprint()
        ])

        plan = (
            build_fingerprint_query_plan(
                document,
                countries=[
                    "TR"
                ]
            )
        )

        entry = plan["queries"][0]

        self.assertEqual(
            entry["vendor"],
            "VendorX"
        )

        self.assertEqual(
            entry["model"],
            "Camera-1000"
        )

        self.assertEqual(
            entry["protocol"],
            "http"
        )

        self.assertEqual(
            entry["port"],
            80
        )

        self.assertEqual(
            entry["country"],
            "TR"
        )

        self.assertEqual(
            entry["discovery_terms"],
            [
                "VendorX Web Server"
            ]
        )

    def test_invalid_country_is_rejected(
        self
    ):
        document = self.document([
            self.fingerprint()
        ])

        with self.assertRaisesRegex(
            ValueError,
            "Geçersiz ülke kodu"
        ):
            build_fingerprint_query_plan(
                document,
                countries=[
                    "TUR"
                ]
            )

    def test_quote_in_term_is_rejected(
        self
    ):
        document = self.document([
            self.fingerprint(
                terms=[
                    (
                        'VendorX" '
                        "country:US"
                    )
                ]
            )
        ])

        with self.assertRaisesRegex(
            ValueError,
            "çift tırnak"
        ):
            build_fingerprint_query_plan(
                document
            )

    def test_newline_in_term_is_rejected(
        self
    ):
        document = self.document([
            self.fingerprint(
                terms=[
                    (
                        "VendorX\n"
                        "country:US"
                    )
                ]
            )
        ])

        with self.assertRaisesRegex(
            ValueError,
            "satır sonu"
        ):
            build_fingerprint_query_plan(
                document
            )

    def test_invalid_document_is_rejected(
        self
    ):
        with self.assertRaises(
            TypeError
        ):
            build_fingerprint_query_plan(
                []
            )


if __name__ == "__main__":
    unittest.main()