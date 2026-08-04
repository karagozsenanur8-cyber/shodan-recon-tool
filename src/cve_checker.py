import json
from datetime import date
from fnmatch import fnmatch
from pathlib import Path
from urllib.parse import urlparse


REQUIRED_FIELDS = {
    "id",
    "vendor",
    "product_family",
    "severity",
    "cvss_score",
    "description",
    "affected_series",
    "recommendation",
    "published_date",
    "source_url"
}

VALID_SEVERITIES = {
    "LOW",
    "MEDIUM",
    "HIGH",
    "CRITICAL"
}

SUPPORTED_SCHEMA_VERSIONS = {
    2,
    3
}

OPTIONAL_LIST_FIELDS = {
    "affected_versions",
    "fixed_versions",
    "affected_models"
}


def _clean_text(value):
    """
    Değeri temizlenmiş metne dönüştürür.
    """

    return str(
        value or ""
    ).strip()


def _parse_iso_date(
    value,
    field_name
):
    """
    YYYY-AA-GG biçimindeki tarihi date nesnesine dönüştürür.
    """

    clean_value = _clean_text(
        value
    )

    if not clean_value:
        return None

    try:
        return date.fromisoformat(
            clean_value
        )
    except ValueError:
        raise ValueError(
            f"{field_name} YYYY-AA-GG biçiminde olmalıdır: "
            f"{clean_value}"
        ) from None


def _is_http_url(value):
    """
    Değerin geçerli HTTP veya HTTPS adresi olup olmadığını kontrol eder.
    """

    parsed = urlparse(
        _clean_text(value)
    )

    return (
        parsed.scheme in {
            "http",
            "https"
        }
        and bool(parsed.netloc)
    )


def load_cves(file_path):
    """
    CVE JSON dosyasını yükler ve şemasını doğrular.
    """

    path = Path(
        file_path
    )

    if not path.exists():
        raise FileNotFoundError(
            f"CVE veri tabanı bulunamadı: {path}"
        )

    with path.open(
        "r",
        encoding="utf-8"
    ) as file:
        data = json.load(
            file
        )

    if not isinstance(data, dict):
        raise ValueError(
            "CVE JSON kökü bir nesne olmalıdır."
        )

    schema_version = data.get(
        "schema_version",
        2
    )

    if (
        schema_version
        not in SUPPORTED_SCHEMA_VERSIONS
    ):
        raise ValueError(
            "Desteklenmeyen CVE schema_version: "
            f"{schema_version}. "
            "Desteklenen sürümler: 2, 3."
        )

    cves = data.get(
        "cves"
    )

    if not isinstance(
        cves,
        list
    ):
        raise ValueError(
            "JSON dosyasındaki 'cves' alanı "
            "bir liste olmalıdır."
        )

    used_ids = set()

    for index, cve in enumerate(
        cves
    ):
        if not isinstance(
            cve,
            dict
        ):
            raise ValueError(
                f"{index}. CVE kaydı bir nesne olmalıdır."
            )

        missing_fields = (
            REQUIRED_FIELDS
            - cve.keys()
        )

        if missing_fields:
            missing_text = ", ".join(
                sorted(
                    missing_fields
                )
            )

            raise ValueError(
                f"{cve.get('id', index)} kaydında "
                f"eksik alanlar: {missing_text}"
            )

        cve_id = _clean_text(
            cve["id"]
        ).upper()

        if not cve_id.startswith(
            "CVE-"
        ):
            raise ValueError(
                f"Geçersiz CVE kimliği: {cve_id}"
            )

        if cve_id in used_ids:
            raise ValueError(
                f"Tekrarlanan CVE kimliği: {cve_id}"
            )

        used_ids.add(
            cve_id
        )

        severity = _clean_text(
            cve["severity"]
        ).upper()

        if severity not in VALID_SEVERITIES:
            raise ValueError(
                f"{cve_id} için geçersiz severity: "
                f"{severity}"
            )

        score = cve[
            "cvss_score"
        ]

        if (
            not isinstance(
                score,
                (
                    int,
                    float
                )
            )
            or not 0 <= score <= 10
        ):
            raise ValueError(
                f"{cve_id} için cvss_score "
                "0-10 arasında olmalıdır."
            )

        if not isinstance(
            cve["affected_series"],
            list
        ):
            raise ValueError(
                f"{cve_id} için affected_series "
                "liste olmalıdır."
            )

        for field_name in OPTIONAL_LIST_FIELDS:
            if (
                field_name in cve
                and not isinstance(
                    cve[field_name],
                    list
                )
            ):
                raise ValueError(
                    f"{cve_id} için {field_name} "
                    "liste olmalıdır."
                )

        comparison_supported = cve.get(
            "version_comparison_supported",
            False
        )

        if not isinstance(
            comparison_supported,
            bool
        ):
            raise ValueError(
                f"{cve_id} için "
                "version_comparison_supported "
                "boolean olmalıdır."
            )

        _parse_iso_date(
            cve["published_date"],
            "published_date"
        )

        if "affected_build_before" in cve:
            _parse_iso_date(
                cve["affected_build_before"],
                "affected_build_before"
            )

        if not _is_http_url(
            cve["source_url"]
        ):
            raise ValueError(
                f"{cve_id} için geçersiz source_url."
            )

        advisory_url = cve.get(
            "advisory_url"
        )

        if (
            advisory_url
            and not _is_http_url(
                advisory_url
            )
        ):
            raise ValueError(
                f"{cve_id} için geçersiz advisory_url."
            )

    return cves


def _get_device_model(device):
    """
    Cihaz sözlüğündeki model bilgisini bulur.
    """

    for field in (
        "model",
        "product",
        "product_name"
    ):
        value = _clean_text(
            device.get(field)
        )

        if value:
            return value

    return ""


def _model_matches(
    model,
    patterns
):
    """
    Modeli affected_series patternleriyle karşılaştırır.
    """

    clean_model = _clean_text(
        model
    ).upper()

    if not clean_model:
        return False

    for pattern in patterns:
        clean_pattern = _clean_text(
            pattern
        ).upper()

        if (
            clean_pattern
            and fnmatch(
                clean_model,
                clean_pattern
            )
        ):
            return True

    return False


def _get_build_date(device):
    """
    Cihaz sözlüğündeki build tarihini bulur.
    """

    for field in (
        "build_date",
        "firmware_build_date"
    ):
        value = device.get(
            field
        )

        if value:
            return _parse_iso_date(
                value,
                field
            )

    return None


def find_candidate_cves(
    device,
    cves
):
    """
    Fingerprint ile tanınan cihaz için kanıt seviyeli
    CVE adaylarını döndürür.

    Sonuçlar kesin zafiyet iddiası değildir.
    """

    if (
        not isinstance(
            device,
            dict
        )
        or not device.get(
            "matched"
        )
    ):
        return []

    device_vendor = _clean_text(
        device.get(
            "vendor"
        )
    ).lower()

    if not device_vendor:
        return []

    device_model = _get_device_model(
        device
    )

    device_build_date = _get_build_date(
        device
    )

    candidates = []

    for cve in cves:
        cve_vendor = _clean_text(
            cve.get(
                "vendor"
            )
        ).lower()

        if device_vendor != cve_vendor:
            continue

        series_matches = _model_matches(
            device_model,
            cve.get(
                "affected_series",
                []
            )
        )

        affected_before = _parse_iso_date(
            cve.get(
                "affected_build_before"
            ),
            "affected_build_before"
        )

        if (
            series_matches
            and device_build_date
            and affected_before
            and device_build_date
            >= affected_before
        ):
            continue

        if (
            series_matches
            and device_build_date
            and affected_before
        ):
            match_level = (
                "affected_build_candidate"
            )

            match_reason = (
                "Vendor ve model serisi eşleşti; "
                "görülen build tarihi üreticinin "
                "etkilenme sınırından daha eski."
            )

        elif series_matches:
            match_level = (
                "series_candidate"
            )

            match_reason = (
                "Vendor ve model serisi eşleşti; "
                "firmware/build bilgisi doğrulanmadı."
            )

        else:
            match_level = (
                "vendor_candidate"
            )

            match_reason = (
                "Yalnızca vendor eşleşti; model serisi "
                "ve firmware/build bilgisi doğrulanmadı."
            )

        candidate = cve.copy()

        candidate[
            "match_status"
        ] = "candidate"

        candidate[
            "match_level"
        ] = match_level

        candidate[
            "match_reason"
        ] = match_reason

        candidate[
            "observed_model"
        ] = device_model

        candidate[
            "observed_build_date"
        ] = (
            device_build_date.isoformat()
            if device_build_date
            else ""
        )

        candidate[
            "evidence_source"
        ] = "shodan_fingerprint"

        candidate[
            "banner_verified"
        ] = True

        candidates.append(
            candidate
        )

    return candidates


def find_inventory_candidate_cves(
    camera,
    cves
):
    """
    Fingerprint ile tanınamayan cihaz için şirket
    envanterinde beyan edilen vendor, model ve build
    bilgilerine göre düşük kanıtlı CVE adayları üretir.

    Envanter bilgisi banner kanıtı değildir.
    """

    if not isinstance(
        camera,
        dict
    ):
        return []

    declared_vendor = _clean_text(
        camera.get(
            "expected_vendor"
        )
        or camera.get(
            "vendor"
        )
    )

    if not declared_vendor:
        return []

    declared_device = {
        "matched": True,
        "vendor": declared_vendor,
        "model": _clean_text(
            camera.get(
                "model"
            )
        ),
        "firmware_version": _clean_text(
            camera.get(
                "firmware_version"
            )
        ),
        "build_date": _clean_text(
            camera.get(
                "build_date"
            )
        )
    }

    candidates = find_candidate_cves(
        declared_device,
        cves
    )

    level_mapping = {
        "vendor_candidate": (
            "inventory_vendor_candidate"
        ),
        "series_candidate": (
            "inventory_series_candidate"
        ),
        "affected_build_candidate": (
            "inventory_affected_build_candidate"
        )
    }

    for candidate in candidates:
        original_level = candidate.get(
            "match_level",
            "vendor_candidate"
        )

        candidate[
            "match_level"
        ] = level_mapping.get(
            original_level,
            "inventory_vendor_candidate"
        )

        candidate[
            "evidence_source"
        ] = "inventory_declared"

        candidate[
            "banner_verified"
        ] = False

        original_reason = candidate.get(
            "match_reason",
            ""
        )

        candidate[
            "match_reason"
        ] = (
            "Vendor/model bilgisi şirket envanterinden "
            "alındı; Shodan banner fingerprinti ile "
            "doğrulanmadı. "
            + original_reason
        )

    return candidates