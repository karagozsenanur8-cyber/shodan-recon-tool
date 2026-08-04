import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from src.main import main


class InventoryCLITests(unittest.TestCase):

    def inventory(self):
        return {
            "company": "Test Company",
            "source_file": "company.json",
            "cameras": [{
                "asset_id": "CAM-001",
                "public_ip": "8.8.8.8",
                "public_port": 554,
                "inventory_valid": True,
                "shodan_searchable": True,
                "validation_errors": []
            }],
            "summary": {
                "total_count": 1,
                "valid_count": 1,
                "invalid_count": 0,
                "shodan_searchable_count": 1,
                "private_ip_count": 0
            }
        }

    @patch("src.main.load_api_key")
    @patch("src.main.load_inventory")
    def test_inventory_preview_does_not_load_api_key(
        self, mock_load_inventory, mock_load_api_key
    ):
        mock_load_inventory.return_value = self.inventory()

        with patch("sys.argv", [
            "shodan-recon",
            "--inventory", "company.json"
        ]):
            output = io.StringIO()
            with redirect_stdout(output):
                main()

        mock_load_api_key.assert_not_called()
        self.assertIn("Benzersiz public IP isteği: 1", output.getvalue())
        self.assertIn("Shodan API isteği gönderilmedi.", output.getvalue())

    @patch("src.main.write_inventory_requested_reports")
    @patch("src.main.analyze_inventory")
    @patch("src.main.load_cves")
    @patch("src.main.load_fingerprints")
    @patch("src.main.load_api_key")
    @patch("src.main.load_inventory")
    def test_inventory_execute_runs_analysis_and_reports(
        self,
        mock_load_inventory,
        mock_load_api_key,
        mock_load_fingerprints,
        mock_load_cves,
        mock_analyze_inventory,
        mock_write_reports
    ):
        inventory = self.inventory()
        mock_load_inventory.return_value = inventory
        mock_load_api_key.return_value = "fake-key"
        mock_load_fingerprints.return_value = []
        mock_load_cves.return_value = []
        mock_analyze_inventory.return_value = {
            "assets": [],
            "summary": {
                "total_asset_count": 1,
                "unique_public_ip_query_count": 1,
                "shodan_visible_count": 0,
                "port_visible_count": 0,
                "recognized_count": 0,
                "candidate_cve_asset_count": 0,
                "lookup_failed_count": 0
            }
        }
        mock_write_reports.return_value = [
            ("Envanter HTML", "output/report.html")
        ]

        with patch("sys.argv", [
            "shodan-recon",
            "--inventory", "company.json",
            "--format", "all",
            "--execute"
        ]):
            with redirect_stdout(io.StringIO()):
                main()

        mock_analyze_inventory.assert_called_once_with(
            inventory=inventory,
            api_key="fake-key",
            fingerprints=[],
            cves=[]
        )
        mock_write_reports.assert_called_once_with(
            mock_analyze_inventory.return_value,
            "all"
        )

    @patch("src.main.load_inventory")
    def test_inventory_asset_limit_stops_execution(self, mock_load_inventory):
        inventory = self.inventory()
        inventory["cameras"].append({
            "asset_id": "CAM-002",
            "public_ip": "1.1.1.1",
            "public_port": 443,
            "inventory_valid": True,
            "shodan_searchable": True,
            "validation_errors": []
        })
        inventory["summary"]["total_count"] = 2
        inventory["summary"]["valid_count"] = 2
        inventory["summary"]["shodan_searchable_count"] = 2
        mock_load_inventory.return_value = inventory

        with patch("sys.argv", [
            "shodan-recon",
            "--inventory", "company.json",
            "--max-assets", "1"
        ]):
            with self.assertRaises(SystemExit):
                main()

    def test_vendor_and_inventory_cannot_be_used_together(self):
        with patch("sys.argv", [
            "shodan-recon",
            "--vendor", "Dahua",
            "--inventory", "company.json"
        ]):
            with self.assertRaises(SystemExit):
                main()


if __name__ == "__main__":
    unittest.main()