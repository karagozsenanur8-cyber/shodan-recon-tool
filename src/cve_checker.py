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


def _clean_text(value):
    return str(value or "").strip()


def _parse_iso_date(value, field_name):
    clean_value = _clean_text(value)

    if not clean_value:
        return None

    try:
        return date.fromisoformat(clean_value)
    except ValueError:
        raise ValueError(
            f"{field_name} YYYY-AA-GG biçiminde olmalıdır: "
            f"{clean_value}"
        ) from None


def _is_http_url(value):
    parsed = urlparse(_clean_text(value))
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def load_cves(file_path):
    """CVE JSON dosyasını doğrular ve kayıt listesini döndürür."""

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"CVE veri tabanı bulunamadı: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    cves = data.get("cves")

    if not isinstance(cves, list):
        raise ValueError(
            "JSON dosyasındaki 'cves' alanı bir liste olmalıdır."
        )

    used_ids = set()

    for index, cve in enumerate(cves):
        if not isinstance(cve, dict):
            raise ValueError(
                f"{index}. CVE kaydı bir nesne olmalıdır."
            )

        missing_fields = REQUIRED_FIELDS - cve.keys()

        if missing_fields:
            missing_text = ", ".join(sorted(missing_fields))
            raise ValueError(
                f"{cve.get('id', index)} kaydında eksik alanlar: "
                f"{missing_text}"
            )

        cve_id = _clean_text(cve["id"]).upper()

        if not cve_id.startswith("CVE-"):
            raise ValueError(f"Geçersiz CVE kimliği: {cve_id}")

        if cve_id in used_ids:
            raise ValueError(f"Tekrarlanan CVE kimliği: {cve_id}")

        used_ids.add(cve_id)

        severity = _clean_text(cve["severity"]).upper()

        if severity not in VALID_SEVERITIES:
            raise ValueError(
                f"{cve_id} için geçersiz severity: {severity}"
            )

        score = cve["cvss_score"]

        if not isinstance(score, (int, float)) or not 0 <= score <= 10:
            raise ValueError(
                f"{cve_id} için cvss_score 0-10 arasında olmalıdır."
            )

        if not isinstance(cve["affected_series"], list):
            raise ValueError(
                f"{cve_id} için affected_series liste olmalıdır."
            )

        _parse_iso_date(cve["published_date"], "published_date")

        if "affected_build_before" in cve:
            _parse_iso_date(
                cve["affected_build_before"],
                "affected_build_before"
            )

        if not _is_http_url(cve["source_url"]):
            raise ValueError(
                f"{cve_id} için geçersiz source_url."
            )

    return cves


def _get_device_model(device):
    for field in ("model", "product", "product_name"):
        value = _clean_text(device.get(field))
        if value:
            return value
    return ""


def _model_matches(model, patterns):
    clean_model = _clean_text(model).upper()

    if not clean_model:
        return False

    for pattern in patterns:
        clean_pattern = _clean_text(pattern).upper()
        if clean_pattern and fnmatch(clean_model, clean_pattern):
            return True

    return False


def _get_build_date(device):
    for field in ("build_date", "firmware_build_date"):
        value = device.get(field)
        if value:
            return _parse_iso_date(value, field)
    return None


def find_candidate_cves(device, cves):
    """
    Tanınan cihaz için kanıt seviyeli CVE adayları döndürür.

    Sonuçlar kesin zafiyet iddiası değildir. Vendor, seri ve build
    kanıtı arttıkça match_level daha güçlü hale gelir.
    """

    if not isinstance(device, dict) or not device.get("matched"):
        return []

    device_vendor = _clean_text(device.get("vendor")).lower()

    if not device_vendor:
        return []

    device_model = _get_device_model(device)
    device_build_date = _get_build_date(device)
    candidates = []

    for cve in cves:
        cve_vendor = _clean_text(cve.get("vendor")).lower()

        if device_vendor != cve_vendor:
            continue

        series_matches = _model_matches(
            device_model,
            cve.get("affected_series", [])
        )

        affected_before = _parse_iso_date(
            cve.get("affected_build_before"),
            "affected_build_before"
        )

        if (
            series_matches
            and device_build_date
            and affected_before
            and device_build_date >= affected_before
        ):
            continue

        if series_matches and device_build_date and affected_before:
            match_level = "affected_build_candidate"
            match_reason = (
                "Vendor ve model serisi eşleşti; görülen build tarihi "
                "üreticinin etkilenme sınırından daha eski."
            )
        elif series_matches:
            match_level = "series_candidate"
            match_reason = (
                "Vendor ve model serisi eşleşti; firmware/build bilgisi "
                "doğrulanmadı."
            )
        else:
            match_level = "vendor_candidate"
            match_reason = (
                "Yalnızca vendor eşleşti; model serisi ve firmware/build "
                "bilgisi doğrulanmadı."
            )

        candidate = cve.copy()
        candidate["match_status"] = "candidate"
        candidate["match_level"] = match_level
        candidate["match_reason"] = match_reason
        candidate["observed_model"] = device_model
        candidate["observed_build_date"] = (
            device_build_date.isoformat() if device_build_date else ""
        )
        candidates.append(candidate)

    return candidates