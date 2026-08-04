import unittest
from unittest.mock import Mock, patch

from src.nvd_client import (
    NVD_CACHE,
    build_virtual_match_string,
    normalize_cpe_component,
    search_nvd_cves
)


class NVDClientTests(unittest.TestCase):

    def setUp(self):
        NVD_CACHE.clear()

    def make_response(
        self,
        status_code=200,
        payload=None
    ):
        response = Mock()

        response.status_code = (
            status_code
        )

        response.json.return_value = (
            payload
            if payload is not None
            else {}
        )

        return response

    @patch(
        "src.nvd_client.requests.get"
    )
    def test_vendor_and_model_are_sent_as_cpe(
        self,
        mock_get
    ):
        mock_get.return_value = (
            self.make_response(
                payload={
                    "totalResults": 0,
                    "vulnerabilities": []
                }
            )
        )

        result = search_nvd_cves(
            "VIVOTEK",
            "FD8166A",
            api_key="test-key"
        )

        request = mock_get.call_args

        self.assertEqual(
            request.kwargs[
                "params"
            ][
                "virtualMatchString"
            ],
            (
                "cpe:2.3:*:vivotek:fd8166a:"
                "*:*:*:*:*:*:*:*"
            )
        )

        self.assertEqual(
            request.kwargs[
                "headers"
            ][
                "apiKey"
            ],
            "test-key"
        )

        self.assertEqual(
            result["cves"],
            []
        )

    @patch(
        "src.nvd_client.requests.get"
    )
    def test_nvd_record_is_converted_to_candidate(
        self,
        mock_get
    ):
        mock_get.return_value = (
            self.make_response(
                payload={
                    "totalResults": 1,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": (
                                    "CVE-2020-11950"
                                ),
                                "vulnStatus": (
                                    "Analyzed"
                                ),
                                "published": (
                                    "2020-05-26T14:15:00.000"
                                ),
                                "descriptions": [
                                    {
                                        "lang": "en",
                                        "value": (
                                            "Test description"
                                        )
                                    }
                                ],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {
                                            "cvssData": {
                                                "version": (
                                                    "3.1"
                                                ),
                                                "baseScore": (
                                                    8.8
                                                ),
                                                "baseSeverity": (
                                                    "HIGH"
                                                ),
                                                "vectorString": (
                                                    "CVSS:3.1/AV:N"
                                                )
                                            }
                                        }
                                    ]
                                },
                                "weaknesses": [
                                    {
                                        "description": [
                                            {
                                                "lang": "en",
                                                "value": (
                                                    "CWE-78"
                                                )
                                            }
                                        ]
                                    }
                                ]
                            }
                        }
                    ]
                }
            )
        )

        result = search_nvd_cves(
            "VIVOTEK",
            "FD8166A"
        )

        candidate = result[
            "cves"
        ][0]

        self.assertEqual(
            candidate["id"],
            "CVE-2020-11950"
        )

        self.assertEqual(
            candidate["cvss_score"],
            8.8
        )

        self.assertEqual(
            candidate["severity"],
            "HIGH"
        )

        self.assertEqual(
            candidate["match_status"],
            "online_cpe_candidate"
        )

        self.assertEqual(
            candidate["evidence_source"],
            "nvd_cpe_match"
        )

        self.assertFalse(
            candidate["banner_verified"]
        )

    @patch(
        "src.nvd_client.requests.get"
    )
    def test_rejected_record_is_removed(
        self,
        mock_get
    ):
        mock_get.return_value = (
            self.make_response(
                payload={
                    "totalResults": 1,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": (
                                    "CVE-2020-0001"
                                ),
                                "vulnStatus": (
                                    "Rejected"
                                ),
                                "descriptions": [
                                    {
                                        "lang": "en",
                                        "value": (
                                            "** REJECT **"
                                        )
                                    }
                                ]
                            }
                        }
                    ]
                }
            )
        )

        result = search_nvd_cves(
            "Vendor",
            "CameraModel"
        )

        self.assertEqual(
            result["cves"],
            []
        )

    @patch(
        "src.nvd_client.requests.get"
    )
    def test_second_identical_search_uses_cache(
        self,
        mock_get
    ):
        mock_get.return_value = (
            self.make_response(
                payload={
                    "totalResults": 0,
                    "vulnerabilities": []
                }
            )
        )

        search_nvd_cves(
            "Axis",
            "M3025"
        )

        second_result = search_nvd_cves(
            "Axis",
            "M3025"
        )

        self.assertEqual(
            mock_get.call_count,
            1
        )

        self.assertTrue(
            second_result["from_cache"]
        )

    def test_empty_model_is_rejected(self):
        with self.assertRaises(
            ValueError
        ):
            search_nvd_cves(
                "Axis",
                "   "
            )

    def test_cpe_component_is_normalized(self):
        result = normalize_cpe_component(
            "  AXIS Communications  ",
            "Vendor"
        )

        self.assertEqual(
            result,
            "axis_communications"
        )

    def test_virtual_match_string_is_built(self):
        result = build_virtual_match_string(
            "Uniview",
            "IPC322LB-SF28-A"
        )

        self.assertEqual(
            result,
            (
                "cpe:2.3:*:uniview:"
                "ipc322lb-sf28-a:"
                "*:*:*:*:*:*:*:*"
            )
        )

    @patch(
        "src.nvd_client.requests.get"
    )
    def test_rate_limit_has_clear_error(
        self,
        mock_get
    ):
        mock_get.return_value = (
            self.make_response(
                status_code=429
            )
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "hız sınırı"
        ):
            search_nvd_cves(
                "Axis",
                "M3025"
            )

    @patch(
        "src.nvd_client.requests.get"
    )
    def test_invalid_json_has_clear_error(
        self,
        mock_get
    ):
        response = self.make_response(
            status_code=200
        )

        response.json.side_effect = (
            ValueError
        )

        mock_get.return_value = (
            response
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "geçerli JSON"
        ):
            search_nvd_cves(
                "Axis",
                "M3025"
            )

    @patch(
        "src.nvd_client.requests.get"
    )
    def test_nvd_metric_is_preferred_over_cna_metric(
        self,
        mock_get
    ):
        mock_get.return_value = (
            self.make_response(
                payload={
                    "totalResults": 1,
                    "vulnerabilities": [
                        {
                            "cve": {
                                "id": (
                                    "CVE-2023-0773"
                                ),
                                "vulnStatus": (
                                    "Analyzed"
                                ),
                                "published": (
                                    "2023-09-19T00:00:00.000"
                                ),
                                "descriptions": [
                                    {
                                        "lang": "en",
                                        "value": (
                                            "Uniview IP Camera "
                                            "test vulnerability"
                                        )
                                    }
                                ],
                                "metrics": {
                                    "cvssMetricV31": [
                                        {
                                            "source": (
                                                "cert-in.org.in"
                                            ),
                                            "type": "Primary",
                                            "cvssData": {
                                                "version": "3.1",
                                                "baseScore": 9.1,
                                                "baseSeverity": (
                                                    "CRITICAL"
                                                ),
                                                "vectorString": (
                                                    "CVSS:3.1/CNA"
                                                )
                                            }
                                        },
                                        {
                                            "source": (
                                                "nvd@nist.gov"
                                            ),
                                            "type": "Secondary",
                                            "cvssData": {
                                                "version": "3.1",
                                                "baseScore": 9.8,
                                                "baseSeverity": (
                                                    "CRITICAL"
                                                ),
                                                "vectorString": (
                                                    "CVSS:3.1/NVD"
                                                )
                                            }
                                        }
                                    ]
                                }
                            }
                        }
                    ]
                }
            )
        )

        result = search_nvd_cves(
            "Uniview",
            "IPC322LB-SF28-A"
        )

        candidate = result[
            "cves"
        ][0]

        self.assertEqual(
            candidate["cvss_score"],
            9.8
        )

        self.assertEqual(
            candidate["cvss_source"],
            "nvd@nist.gov"
        )

        self.assertEqual(
            candidate["cvss_vector"],
            "CVSS:3.1/NVD"
        )
if __name__ == "__main__":
    unittest.main()