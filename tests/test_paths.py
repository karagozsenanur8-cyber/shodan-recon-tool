import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import src.paths
from src.paths import (
    application_path,
    get_application_directory
)


class ApplicationPathTests(unittest.TestCase):

    def test_normal_python_uses_project_directory(self):
        expected_directory = Path(
            src.paths.__file__
        ).resolve().parent.parent

        actual_directory = (
            get_application_directory()
        )

        self.assertEqual(
            actual_directory,
            expected_directory
        )

    def test_application_path_joins_path_parts(self):
        expected_path = (
            get_application_directory()
            / "config"
            / "fingerprints.json"
        )

        actual_path = application_path(
            "config",
            "fingerprints.json"
        )

        self.assertEqual(
            actual_path,
            expected_path
        )

    def test_frozen_application_uses_exe_directory(self):
        fake_executable = (
            Path("fake-release")
            / "shodan-recon.exe"
        ).resolve()

        with patch.object(
            sys,
            "frozen",
            True,
            create=True
        ):
            with patch.object(
                sys,
                "executable",
                str(fake_executable)
            ):
                actual_directory = (
                    get_application_directory()
                )

        self.assertEqual(
            actual_directory,
            fake_executable.parent
        )

    def test_config_files_exist_in_source_mode(self):
        fingerprint_file = application_path(
            "config",
            "fingerprints.json"
        )

        cve_file = application_path(
            "config",
            "cve_database.json"
        )

        self.assertTrue(
            fingerprint_file.exists()
        )

        self.assertTrue(
            cve_file.exists()
        )

    def test_html_template_exists_in_source_mode(self):
        template_file = application_path(
            "templates",
            "report_template.html"
        )

        self.assertTrue(
            template_file.exists()
        )


if __name__ == "__main__":
    unittest.main()