from src.banner_parser import (
    identify_device
)

from src.cve_checker import (
    find_candidate_cves,
    find_inventory_candidate_cves
)

from src.nvd_client import (
    search_nvd_cves
)

from src.shodan_client import (
    get_host_information
)


def analyze_inventory(
    inventory,
    api_key,
    fingerprints,
    cves,
    host_lookup=None,
    online_cve=False,
    nvd_api_key="",
    max_nvd_results=20,
    nvd_lookup=None
):
    """
    Kamera envanterini pasif Shodan kayıtlarıyla
    karşılaştırır ve aday CVE kayıtlarını belirler.

    CVE kontrol sırası:

    1. Envanterde bildirilen vendor/model ile yerel CVE
    2. Fingerprint tanınırsa daha güçlü fingerprint CVE
    3. Yerel sonuç yoksa ve online_cve açıksa NVD CPE

    Hiçbir CVE sonucu kesin zafiyet iddiası değildir.
    """

    if not isinstance(
        inventory,
        dict
    ):
        raise TypeError(
            "Inventory bir sözlük olmalıdır."
        )

    cameras = inventory.get(
        "cameras"
    )

    if not isinstance(
        cameras,
        list
    ):
        raise ValueError(
            "Inventory içinde geçerli "
            "cameras listesi yok."
        )

    if not isinstance(
        fingerprints,
        list
    ):
        raise TypeError(
            "Fingerprints bir liste olmalıdır."
        )

    if not isinstance(
        cves,
        list
    ):
        raise TypeError(
            "CVEs bir liste olmalıdır."
        )

    if not isinstance(
        online_cve,
        bool
    ):
        raise TypeError(
            "online_cve boolean olmalıdır."
        )

    if not isinstance(
        max_nvd_results,
        int
    ):
        raise TypeError(
            "max_nvd_results tam sayı olmalıdır."
        )

    if not 1 <= max_nvd_results <= 100:
        raise ValueError(
            "max_nvd_results 1 ile 100 "
            "arasında olmalıdır."
        )

    lookup_function = (
        host_lookup
        or get_host_information
    )

    nvd_function = (
        nvd_lookup
        or search_nvd_cves
    )

    host_cache = {}
    nvd_cache = {}

    nvd_request_count = 0
    results = []

    for camera in cameras:
        if not isinstance(
            camera,
            dict
        ):
            continue

        base_result = _build_base_result(
            camera
        )

        if not camera.get(
            "inventory_valid"
        ):
            base_result[
                "status"
            ] = "invalid_inventory"

            results.append(
                base_result
            )

            continue

        inventory_candidates = (
            find_inventory_candidate_cves(
                camera,
                cves
            )
        )

        _set_candidate_cves(
            base_result,
            inventory_candidates
        )

        if (
            not inventory_candidates
            and online_cve
        ):
            nvd_was_requested = (
                _apply_online_cve_candidates(
                    result=base_result,
                    camera=camera,
                    nvd_function=nvd_function,
                    nvd_api_key=nvd_api_key,
                    max_nvd_results=(
                        max_nvd_results
                    ),
                    nvd_cache=nvd_cache
                )
            )

            if nvd_was_requested:
                nvd_request_count += 1

        if not camera.get(
            "shodan_searchable"
        ):
            base_result[
                "status"
            ] = "not_searchable"

            results.append(
                base_result
            )

            continue

        public_ip = camera.get(
            "public_ip",
            ""
        )

        if public_ip not in host_cache:
            try:
                host_cache[
                    public_ip
                ] = {
                    "result": lookup_function(
                        api_key,
                        public_ip
                    ),
                    "error": ""
                }

            except RuntimeError as error:
                host_cache[
                    public_ip
                ] = {
                    "result": None,
                    "error": str(
                        error
                    )
                }

        cached_host = host_cache[
            public_ip
        ]

        if cached_host["error"]:
            base_result[
                "status"
            ] = "lookup_failed"

            base_result[
                "lookup_error"
            ] = cached_host[
                "error"
            ]

            results.append(
                base_result
            )

            continue

        host_result = cached_host[
            "result"
        ]

        if not isinstance(
            host_result,
            dict
        ):
            base_result[
                "status"
            ] = "lookup_failed"

            base_result[
                "lookup_error"
            ] = (
                "Host lookup geçerli "
                "sonuç döndürmedi."
            )

            results.append(
                base_result
            )

            continue

        base_result[
            "shodan_visible"
        ] = bool(
            host_result.get(
                "visible"
            )
        )

        base_result[
            "shodan_last_update"
        ] = str(
            host_result.get(
                "last_update"
            )
            or ""
        )

        base_result[
            "organization"
        ] = str(
            host_result.get(
                "organization"
            )
            or ""
        )

        if not host_result.get(
            "visible"
        ):
            base_result[
                "status"
            ] = "not_visible"

            results.append(
                base_result
            )

            continue

        endpoint_banners = (
            _find_endpoint_banners(
                host_result.get(
                    "data",
                    []
                ),
                camera.get(
                    "public_port"
                )
            )
        )

        if not endpoint_banners:
            base_result[
                "status"
            ] = "port_not_visible"

            results.append(
                base_result
            )

            continue

        base_result[
            "port_visible"
        ] = True

        base_result[
            "banner_count"
        ] = len(
            endpoint_banners
        )

        (
            device,
            selected_banner
        ) = _select_device(
            endpoint_banners,
            fingerprints
        )

        base_result[
            "observed_product"
        ] = str(
            selected_banner.get(
                "product"
            )
            or ""
        )

        base_result[
            "observed_version"
        ] = str(
            selected_banner.get(
                "version"
            )
            or ""
        )

        if not device.get(
            "matched"
        ):
            base_result[
                "status"
            ] = "visible_unrecognized"

            results.append(
                base_result
            )

            continue

        device_with_inventory = (
            _add_inventory_evidence(
                device,
                camera,
                selected_banner
            )
        )

        fingerprint_candidates = (
            find_candidate_cves(
                device_with_inventory,
                cves
            )
        )

        if fingerprint_candidates:
            _set_candidate_cves(
                base_result,
                fingerprint_candidates
            )

        observed_vendor = str(
            device.get(
                "vendor"
            )
            or ""
        )

        expected_vendor = str(
            camera.get(
                "expected_vendor"
            )
            or ""
        )

        vendor_matches = (
            not expected_vendor
            or observed_vendor.casefold()
            == expected_vendor.casefold()
        )

        base_result.update(
            {
                "status": (
                    "visible_recognized"
                    if vendor_matches
                    else "vendor_mismatch"
                ),
                "device_matched": True,
                "observed_vendor": (
                    observed_vendor
                ),
                "vendor_matches_inventory": (
                    vendor_matches
                ),
                "device_type": str(
                    device.get(
                        "device_type"
                    )
                    or ""
                ),
                "fingerprint_id": str(
                    device.get(
                        "fingerprint_id"
                    )
                    or ""
                ),
                "confidence": str(
                    device.get(
                        "confidence"
                    )
                    or ""
                ),
                "confidence_score": (
                    device.get(
                        "confidence_score",
                        ""
                    )
                )
            }
        )

        results.append(
            base_result
        )

    return {
        "company": str(
            inventory.get(
                "company"
            )
            or ""
        ),
        "source_file": str(
            inventory.get(
                "source_file"
            )
            or ""
        ),
        "assets": results,
        "summary": _build_summary(
            results,
            len(host_cache),
            nvd_request_count
        )
    }


def _build_base_result(camera):
    """
    Her kamera için ortak boş sonuç yapısını üretir.
    """

    return {
        "asset_id": str(
            camera.get(
                "asset_id"
            )
            or ""
        ),
        "public_ip": str(
            camera.get(
                "public_ip"
            )
            or ""
        ),
        "public_port": camera.get(
            "public_port",
            ""
        ),
        "location": str(
            camera.get(
                "location"
            )
            or ""
        ),
        "expected_vendor": str(
            camera.get(
                "expected_vendor"
            )
            or ""
        ),
        "inventory_model": str(
            camera.get(
                "model"
            )
            or ""
        ),
        "inventory_firmware_version": str(
            camera.get(
                "firmware_version"
            )
            or ""
        ),
        "inventory_build_date": str(
            camera.get(
                "build_date"
            )
            or ""
        ),
        "inventory_valid": bool(
            camera.get(
                "inventory_valid"
            )
        ),
        "validation_errors": list(
            camera.get(
                "validation_errors"
            )
            or []
        ),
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
        "candidate_cves": [],
        "cve_evidence_sources": [],
        "online_cve_attempted": False,
        "online_cve_error": ""
    }


def _set_candidate_cves(
    result,
    candidates
):
    """
    CVE adaylarını sonuç sözlüğüne güvenli biçimde yazar.
    """

    if not isinstance(
        candidates,
        list
    ):
        candidates = []

    unique_candidates = []
    used_ids = set()

    for candidate in candidates:
        if not isinstance(
            candidate,
            dict
        ):
            continue

        cve_id = str(
            candidate.get(
                "id"
            )
            or ""
        ).strip().upper()

        if not cve_id:
            continue

        if cve_id in used_ids:
            continue

        used_ids.add(
            cve_id
        )

        unique_candidates.append(
            candidate
        )

    result[
        "candidate_cves"
    ] = unique_candidates

    result[
        "candidate_cve_count"
    ] = len(
        unique_candidates
    )

    result[
        "candidate_cve_ids"
    ] = [
        str(
            candidate.get(
                "id"
            )
            or ""
        )
        for candidate in unique_candidates
    ]

    evidence_sources = []

    for candidate in unique_candidates:
        evidence_source = str(
            candidate.get(
                "evidence_source"
            )
            or ""
        )

        if (
            evidence_source
            and evidence_source
            not in evidence_sources
        ):
            evidence_sources.append(
                evidence_source
            )

    result[
        "cve_evidence_sources"
    ] = evidence_sources


def _get_declared_vendor_model(
    camera
):
    """
    Envanterde bildirilen vendor ve modeli döndürür.
    """

    vendor = str(
        camera.get(
            "expected_vendor"
        )
        or camera.get(
            "vendor"
        )
        or ""
    ).strip()

    model = str(
        camera.get(
            "model"
        )
        or ""
    ).strip()

    return vendor, model


def _apply_online_cve_candidates(
    result,
    camera,
    nvd_function,
    nvd_api_key,
    max_nvd_results,
    nvd_cache
):
    """
    Yerel sonuç yoksa NVD CPE araması yapar.

    Dönüş değeri True ise yeni bir NVD isteği
    yapılmıştır. Cache sonucu kullanıldıysa False döner.
    """

    vendor, model = (
        _get_declared_vendor_model(
            camera
        )
    )

    if not vendor or not model:
        return False

    cache_key = (
        vendor.casefold(),
        model.casefold(),
        max_nvd_results
    )

    result[
        "online_cve_attempted"
    ] = True

    was_requested = (
        cache_key not in nvd_cache
    )

    if was_requested:
        try:
            nvd_cache[
                cache_key
            ] = {
                "result": nvd_function(
                    vendor,
                    model,
                    api_key=nvd_api_key,
                    max_results=(
                        max_nvd_results
                    )
                ),
                "error": ""
            }

        except RuntimeError as error:
            nvd_cache[
                cache_key
            ] = {
                "result": None,
                "error": str(
                    error
                )
            }

    cached_nvd = nvd_cache[
        cache_key
    ]

    if cached_nvd["error"]:
        result[
            "online_cve_error"
        ] = cached_nvd[
            "error"
        ]

        return was_requested

    nvd_result = cached_nvd[
        "result"
    ]

    if not isinstance(
        nvd_result,
        dict
    ):
        result[
            "online_cve_error"
        ] = (
            "NVD lookup geçerli "
            "sonuç döndürmedi."
        )

        return was_requested

    online_candidates = nvd_result.get(
        "cves",
        []
    )

    if not isinstance(
        online_candidates,
        list
    ):
        result[
            "online_cve_error"
        ] = (
            "NVD sonucunda geçerli "
            "cves listesi yok."
        )

        return was_requested

    _set_candidate_cves(
        result,
        online_candidates
    )

    return was_requested


def _find_endpoint_banners(
    banners,
    public_port
):
    """
    Envanterde bildirilen porta ait bannerları bulur.
    """

    if not isinstance(
        banners,
        list
    ):
        return []

    return [
        banner
        for banner in banners
        if isinstance(
            banner,
            dict
        )
        and banner.get(
            "port"
        ) == public_port
    ]


def _select_device(
    banners,
    fingerprints
):
    """
    Bannerlar arasından en güçlü fingerprint
    eşleşmesini seçer.
    """

    evaluations = []

    for banner in banners:
        device = identify_device(
            banner,
            fingerprints
        )

        evaluations.append(
            (
                device,
                banner
            )
        )

    recognized = [
        item
        for item in evaluations
        if item[0].get(
            "matched"
        )
    ]

    if recognized:
        return max(
            recognized,
            key=lambda item: item[
                0
            ].get(
                "confidence_score",
                0
            )
        )

    return evaluations[0]


def _add_inventory_evidence(
    device,
    camera,
    banner
):
    """
    Fingerprint sonucuna envanter model,
    firmware ve build bilgisini ekler.
    """

    enriched_device = (
        device.copy()
    )

    inventory_model = str(
        camera.get(
            "model"
        )
        or ""
    ).strip()

    observed_model = str(
        device.get(
            "model"
        )
        or banner.get(
            "model"
        )
        or banner.get(
            "product"
        )
        or ""
    ).strip()

    enriched_device[
        "model"
    ] = (
        inventory_model
        or observed_model
    )

    enriched_device[
        "firmware_version"
    ] = str(
        camera.get(
            "firmware_version"
        )
        or banner.get(
            "version"
        )
        or ""
    ).strip()

    enriched_device[
        "build_date"
    ] = str(
        camera.get(
            "build_date"
        )
        or ""
    ).strip()

    return enriched_device


def _build_summary(
    results,
    unique_ip_count,
    nvd_request_count
):
    """
    Envanter analizinin sayısal özetini üretir.
    """

    return {
        "total_asset_count": len(
            results
        ),
        "unique_public_ip_query_count": (
            unique_ip_count
        ),
        "invalid_inventory_count": sum(
            result["status"]
            == "invalid_inventory"
            for result in results
        ),
        "not_searchable_count": sum(
            result["status"]
            == "not_searchable"
            for result in results
        ),
        "lookup_failed_count": sum(
            result["status"]
            == "lookup_failed"
            for result in results
        ),
        "shodan_visible_count": sum(
            bool(
                result[
                    "shodan_visible"
                ]
            )
            for result in results
        ),
        "port_visible_count": sum(
            bool(
                result[
                    "port_visible"
                ]
            )
            for result in results
        ),
        "recognized_count": sum(
            bool(
                result[
                    "device_matched"
                ]
            )
            for result in results
        ),
        "candidate_cve_asset_count": sum(
            result[
                "candidate_cve_count"
            ] > 0
            for result in results
        ),
        "online_cve_attempted_count": sum(
            bool(
                result[
                    "online_cve_attempted"
                ]
            )
            for result in results
        ),
        "online_cve_error_count": sum(
            bool(
                result[
                    "online_cve_error"
                ]
            )
            for result in results
        ),
        "nvd_request_count": (
            nvd_request_count
        )
    }