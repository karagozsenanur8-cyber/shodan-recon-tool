import json
import tempfile
import unittest
from pathlib import Path

from src.inventory_loader import load_inventory


class InventoryLoaderTests(unittest.TestCase):
    def write_inventory(self, directory, cameras, schema_version=1):
        path = Path(directory) / "inventory.json"
        path.write_text(
            json.dumps({
                "schema_version": schema_version,
                "company": "Test Company",
                "cameras": cameras
            }),
            encoding="utf-8"
        )
        return path

    def test_public_camera_is_normalized_and_searchable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_inventory(directory, [{
                "asset_id": "CAM-001",
                "public_ip": "8.8.8.8",
                "public_port": 554,
                "expected_vendor": "Dahua"
            }])

            inventory = load_inventory(path)
            camera = inventory["cameras"][0]

            self.assertTrue(camera["inventory_valid"])
            self.assertTrue(camera["shodan_searchable"])
            self.assertEqual(camera["ip_type"], "public")
            self.assertEqual(inventory["summary"]["valid_count"], 1)

    def test_private_ip_is_valid_but_not_shodan_searchable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_inventory(directory, [{
                "asset_id": "CAM-PRIVATE",
                "public_ip": "192.168.1.20",
                "public_port": 554
            }])

            camera = load_inventory(path)["cameras"][0]

            self.assertTrue(camera["inventory_valid"])
            self.assertFalse(camera["shodan_searchable"])
            self.assertEqual(camera["ip_type"], "private")

    def test_invalid_ip_and_port_are_record_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_inventory(directory, [{
                "asset_id": "CAM-BAD",
                "public_ip": "not-an-ip",
                "public_port": 70000
            }])

            camera = load_inventory(path)["cameras"][0]

            self.assertFalse(camera["inventory_valid"])
            self.assertFalse(camera["shodan_searchable"])
            self.assertEqual(len(camera["validation_errors"]), 2)

    def test_duplicate_asset_and_endpoint_are_rejected(self):
        cameras = [
            {"asset_id": "CAM-001", "public_ip": "8.8.8.8", "public_port": 554},
            {"asset_id": "cam-001", "public_ip": "8.8.8.8", "public_port": 554}
        ]

        with tempfile.TemporaryDirectory() as directory:
            inventory = load_inventory(self.write_inventory(directory, cameras))

        self.assertEqual(inventory["summary"]["invalid_count"], 2)
        for camera in inventory["cameras"]:
            self.assertEqual(len(camera["validation_errors"]), 2)

    def test_invalid_build_date_is_record_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_inventory(directory, [{
                "asset_id": "CAM-001",
                "public_ip": "8.8.8.8",
                "public_port": 443,
                "build_date": "16-04-2025"
            }])

            camera = load_inventory(path)["cameras"][0]

            self.assertFalse(camera["inventory_valid"])
            self.assertIn("build_date", camera["validation_errors"][0])

    def test_missing_file_raises_error(self):
        with self.assertRaises(FileNotFoundError):
            load_inventory("does-not-exist.json")

    def test_unsupported_schema_version_raises_error(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_inventory(directory, [], schema_version=99)

            with self.assertRaises(ValueError):
                load_inventory(path)


if __name__ == "__main__":
    unittest.main()