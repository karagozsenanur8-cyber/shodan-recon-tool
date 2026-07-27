import unittest

from src.query_granularizer import (
    build_base_query,
    granularize_by_countries,
    granularize_by_ports
)

class QueryGranularizerTests(unittest.TestCase):

    def test_vendor_only_query(self):
        query = build_base_query(
            "Hikvision"
        )

        self.assertEqual(
            query,
            '"Hikvision"'
        )

    def test_vendor_and_port_query(self):
        query = build_base_query(
            "Dahua",
            554
        )

        self.assertEqual(
            query,
            '"Dahua" port:554'
        )

    def test_vendor_whitespace_is_removed(self):
        query = build_base_query(
            "  Hikvision  ",
            80
        )

        self.assertEqual(
            query,
            '"Hikvision" port:80'
        )

    def test_empty_vendor_is_rejected(self):
        with self.assertRaises(ValueError):
            build_base_query("   ")

    def test_invalid_port_is_rejected(self):
        with self.assertRaises(ValueError):
            build_base_query(
                "Dahua",
                70000
            )

    def test_filter_in_vendor_is_rejected(self):
        with self.assertRaises(ValueError):
            build_base_query(
                "Hikvision country:US"
            )

    def test_query_is_split_by_countries(self):
        queries = granularize_by_countries(
            vendor="Dahua",
            port=554,
            countries=["TR", "DE"]
        )

        self.assertEqual(
            queries,
            [
                '"Dahua" port:554 country:TR',
                '"Dahua" port:554 country:DE'
            ]
        )

    def test_duplicate_countries_are_removed(self):
        queries = granularize_by_countries(
            vendor="Hikvision",
            port=80,
            countries=["TR", "tr", " TR "]
        )

        self.assertEqual(
            queries,
            [
                '"Hikvision" port:80 country:TR'
            ]
        )

    def test_invalid_country_code_is_rejected(self):
        with self.assertRaises(ValueError):
            granularize_by_countries(
                vendor="Dahua",
                port=554,
                countries=["TUR"]
            )
    def test_query_is_split_by_ports(self):
        queries = granularize_by_ports(
            vendor="Hikvision",
            ports=[80, 443, 554]
        )

        self.assertEqual(
            queries,
            [
                '"Hikvision" port:80',
                '"Hikvision" port:443',
                '"Hikvision" port:554'
            ]
        )

    def test_duplicate_ports_are_removed(self):
        queries = granularize_by_ports(
            vendor="Dahua",
            ports=[80, 80, 554]
        )

        self.assertEqual(
            queries,
            [
                '"Dahua" port:80',
                '"Dahua" port:554'
            ]
        )

    def test_non_integer_port_is_rejected(self):
        with self.assertRaises(TypeError):
            granularize_by_ports(
                vendor="Dahua",
                ports=[80, "554"]
            )

if __name__ == "__main__":
    unittest.main()