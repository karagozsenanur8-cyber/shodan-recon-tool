from src.banner_parser import identify_device
from src.cve_checker import find_candidate_cves
from src.shodan_client import get_host_information


def analyze_inventory(
    inventory,
    api_key,
    fingerprints,
    cves,
    host_lookup=None
):
    """
    Doğrulanmış kamera envanterini pasif Shodan kayıtlarıyla karşılaştırır.

    Her benzersiz public IP yalnızca bir kez sorgulanır. Envanterdeki port,
    Shodan host kaydındaki banner portuyla ayrıca eşleştirilir.
    """

    if not isinstance(inventory, dict):
        raise TypeError("Inventory bir sözlük olmalıdır.")

    cameras = inventory.get("cameras")
    if not isinstance(cameras, list):
        raise ValueError("Inventory içinde geçerli cameras listesi yok.")

    if not isinstance(fingerprints, list):
        raise TypeError("Fingerprints bir liste olmalıdır.")

    if not isinstance(cves, list):
        raise TypeError("CVEs bir liste olmalıdır.")

    lookup_function = host_lookup or get_host_information
    host_cache = {}
    results = []

    for camera in cameras:
        if not isinstance(camera, dict):
            continue

        base_result = _build_base_result(camera)

        if not camera.get("inventory_valid"):
            base_result["status"] = "invalid_inventory"
            results.append(base_result)
            continue

        if not camera.get("shodan_searchable"):
            base_result["status"] = "not_searchable"
            results.append(base_result)
            continue

        public_ip = camera.get("public_ip", "")

        if public_ip not in host_cache:
            try:
                host_cache[public_ip] = {
                    "result": lookup_function(api_key, public_ip),
                    "error": ""
                }
            except RuntimeError as error:
                host_cache[public_ip] = {
                    "result": None,
                    "error": str(error)
                }

        cached_host = host_cache[public_ip]

        if cached_host["error"]:
            base_result["status"] = "lookup_failed"
            base_result["lookup_error"] = cached_host["error"]
            results.append(base_result)
            continue

        host_result = cached_host["result"]

        if not isinstance(host_result, dict):
            base_result["status"] = "lookup_failed"
            base_result["lookup_error"] = "Host lookup geçerli sonuç döndürmedi."
            results.append(base_result)
            continue

        base_result["shodan_visible"] = bool(host_result.get("visible"))
        base_result["shodan_last_update"] = str(
            host_result.get("last_update") or ""
        )
        base_result["organization"] = str(
            host_result.get("organization") or ""
        )

        if not host_result.get("visible"):
            base_result["status"] = "not_visible"
            results.append(base_result)
            continue

        endpoint_banners = _find_endpoint_banners(
            host_result.get("data", []),
            camera.get("public_port")
        )

        if not endpoint_banners:
            base_result["status"] = "port_not_visible"
            results.append(base_result)
            continue

        base_result["port_visible"] = True
        base_result["banner_count"] = len(endpoint_banners)

        device, selected_banner = _select_device(
            endpoint_banners,
            fingerprints
        )

        if not device.get("matched"):
            base_result["status"] = "visible_unrecognized"
            results.append(base_result)
            continue

        device_with_inventory = _add_inventory_evidence(
            device,
            camera,
            selected_banner
        )
        candidate_cves = find_candidate_cves(
            device_with_inventory,
            cves
        )

        observed_vendor = str(device.get("vendor") or "")
        expected_vendor = str(camera.get("expected_vendor") or "")
        vendor_matches = (
            not expected_vendor
            or observed_vendor.casefold() == expected_vendor.casefold()
        )

        base_result.update({
            "status": (
                "visible_recognized" if vendor_matches else "vendor_mismatch"
            ),
            "device_matched": True,
            "observed_vendor": observed_vendor,
            "vendor_matches_inventory": vendor_matches,
            "device_type": str(device.get("device_type") or ""),
            "fingerprint_id": str(device.get("fingerprint_id") or ""),
            "confidence": str(device.get("confidence") or ""),
            "confidence_score": device.get("confidence_score", ""),
            "observed_product": str(selected_banner.get("product") or ""),
            "observed_version": str(selected_banner.get("version") or ""),
            "candidate_cve_count": len(candidate_cves),
            "candidate_cve_ids": [
                str(candidate.get("id") or "")
                for candidate in candidate_cves
                if candidate.get("id")
            ],
            "candidate_cves": candidate_cves
        })
        results.append(base_result)

    return {
        "company": str(inventory.get("company") or ""),
        "source_file": str(inventory.get("source_file") or ""),
        "assets": results,
        "summary": _build_summary(results, len(host_cache))
    }


def _build_base_result(camera):
    return {
        "asset_id": str(camera.get("asset_id") or ""),
        "public_ip": str(camera.get("public_ip") or ""),
        "public_port": camera.get("public_port", ""),
        "location": str(camera.get("location") or ""),
        "expected_vendor": str(camera.get("expected_vendor") or ""),
        "inventory_model": str(camera.get("model") or ""),
        "inventory_firmware_version": str(
            camera.get("firmware_version") or ""
        ),
        "inventory_build_date": str(camera.get("build_date") or ""),
        "inventory_valid": bool(camera.get("inventory_valid")),
        "validation_errors": list(camera.get("validation_errors") or []),
        "status": "",
        "lookup_error": "",
        "shodan_visible": False,
        "port_visible": False,
        "shodan_last_update": "",
        "organization": "",
        "banner_count": 0,
        "device_matched": False,
        "observed_vendor": "",
        "vendor_matches_inventory": "",
        "device_type": "",
        "fingerprint_id": "",
        "confidence": "",
        "confidence_score": "",
        "observed_product": "",
        "observed_version": "",
        "candidate_cve_count": 0,
        "candidate_cve_ids": [],
        "candidate_cves": []
    }


def _find_endpoint_banners(banners, public_port):
    if not isinstance(banners, list):
        return []

    return [
        banner
        for banner in banners
        if isinstance(banner, dict)
        and banner.get("port") == public_port
    ]


def _select_device(banners, fingerprints):
    evaluations = []

    for banner in banners:
        device = identify_device(banner, fingerprints)
        evaluations.append((device, banner))

    recognized = [
        item for item in evaluations if item[0].get("matched")
    ]

    if recognized:
        return max(
            recognized,
            key=lambda item: item[0].get("confidence_score", 0)
        )

    return evaluations[0]


def _add_inventory_evidence(device, camera, banner):
    enriched_device = device.copy()

    inventory_model = str(camera.get("model") or "").strip()
    observed_model = str(
        device.get("model")
        or banner.get("model")
        or banner.get("product")
        or ""
    ).strip()

    enriched_device["model"] = inventory_model or observed_model
    enriched_device["firmware_version"] = str(
        camera.get("firmware_version")
        or banner.get("version")
        or ""
    ).strip()
    enriched_device["build_date"] = str(
        camera.get("build_date") or ""
    ).strip()

    return enriched_device


def _build_summary(results, unique_ip_count):
    return {
        "total_asset_count": len(results),
        "unique_public_ip_query_count": unique_ip_count,
        "invalid_inventory_count": sum(
            result["status"] == "invalid_inventory" for result in results
        ),
        "not_searchable_count": sum(
            result["status"] == "not_searchable" for result in results
        ),
        "lookup_failed_count": sum(
            result["status"] == "lookup_failed" for result in results
        ),
        "shodan_visible_count": sum(
            bool(result["shodan_visible"]) for result in results
        ),
        "port_visible_count": sum(
            bool(result["port_visible"]) for result in results
        ),
        "recognized_count": sum(
            bool(result["device_matched"]) for result in results
        ),
        "candidate_cve_asset_count": sum(
            result["candidate_cve_count"] > 0 for result in results
        )
    }