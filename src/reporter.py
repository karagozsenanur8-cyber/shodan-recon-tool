import csv
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from src.banner_parser import get_application_protocol, identify_device
from src.cve_checker import find_candidate_cves
from src.html_reporter import write_html_report


CSV_FIELDS = [
    "run_id", "query", "collected_at", "shodan_total", "returned_count",
    "ip", "port", "transport", "shodan_module", "product", "version",
    "organization", "isp", "asn", "country_code", "city", "hostnames",
    "domains", "shodan_timestamp", "raw_data", "matched", "vendor",
    "device_type", "fingerprint_id", "confidence", "application_protocol",
    "observed_model", "observed_build_date", "cve_match_status",
    "cve_match_levels", "cve_match_reasons", "cve_count", "cve_ids",
    "highest_severity", "max_cvss", "cve_descriptions",
    "cve_source_urls", "recommendations"
]

SUMMARY_FIELDS = [
    "query", "collected_at", "ip", "port", "transport", "shodan_module",
    "matched", "vendor", "device_type", "confidence", "observed_model",
    "observed_build_date", "cve_match_status", "cve_match_levels",
    "cve_count", "cve_ids", "highest_severity", "max_cvss",
    "recommendations"
]

SEVERITY_ORDER = {
    "UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4
}


def clean_text(value):
    """Değeri, satır yapısını bozmayan tek satırlık CSV metnine çevirir."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return value
    return str(value).replace("\r", "\\r").replace("\n", "\\n").strip()


def join_unique(values):
    """Boş ve tekrarlanan değerleri çıkarıp ` | ` ile birleştirir."""
    if values is None:
        return ""
    if isinstance(values, (str, bytes)):
        values = [values]

    result = []
    seen = set()
    for value in values:
        cleaned = clean_text(value)
        if cleaned in ("", None):
            continue
        key = str(cleaned).casefold()
        if key not in seen:
            seen.add(key)
            result.append(str(cleaned))
    return " | ".join(result)


def get_highest_severity(candidates):
    if not candidates:
        return ""
    values = [str(item.get("severity", "UNKNOWN")).strip().upper()
              for item in candidates]
    return max(values, key=lambda value: SEVERITY_ORDER.get(value, 0))


def get_max_cvss(candidates):
    scores = []
    for candidate in candidates:
        value = candidate.get("cvss_score")
        try:
            scores.append(float(str(value).replace(",", ".")))
        except (TypeError, ValueError):
            continue
    if not scores:
        return ""
    maximum = max(scores)
    return int(maximum) if maximum.is_integer() else maximum


def _protect_excel_formula(value):
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def prepare_rows_for_excel(rows):
    prepared_rows = []
    for row in rows:
        prepared = {
            key: _protect_excel_formula(value)
            for key, value in row.items()
        }
        if prepared.get("max_cvss") not in ("", None):
            prepared["max_cvss"] = str(prepared["max_cvss"]).replace(".", ",")
        prepared_rows.append(prepared)
    return prepared_rows


def build_report_rows(
    matches, fingerprints, cves, query, shodan_total=0,
    run_id=None, collected_at=None
):
    """Shodan, fingerprint ve CVE sonuçlarını ortak rapor satırlarına çevirir."""
    if not isinstance(matches, list):
        raise TypeError("Shodan matches değeri bir liste olmalıdır.")
    if not isinstance(fingerprints, list):
        raise TypeError("Fingerprints değeri bir liste olmalıdır.")
    if not isinstance(cves, list):
        raise TypeError("CVE değeri bir liste olmalıdır.")

    current_run_id = run_id or uuid4().hex[:12]
    current_time = collected_at or datetime.now(timezone.utc).isoformat()
    rows = []

    for match in matches:
        if not isinstance(match, dict):
            continue

        device = identify_device(match, fingerprints)
        candidates = find_candidate_cves(device, cves)
        metadata = match.get("_shodan", {})
        location = match.get("location", {})
        metadata = metadata if isinstance(metadata, dict) else {}
        location = location if isinstance(location, dict) else {}

        if candidates:
            cve_status = "candidate"
        elif device.get("matched"):
            cve_status = "none"
        else:
            cve_status = "unmatched_device"

        observed_model = clean_text(
            device.get("model") or match.get("model") or match.get("product") or ""
        )
        observed_build = join_unique(
            item.get("observed_build_date", "") for item in candidates
        ) or clean_text(
            device.get("build_date") or match.get("build_date")
            or match.get("firmware_build_date") or ""
        )

        rows.append({
            "run_id": current_run_id,
            "query": clean_text(query),
            "collected_at": current_time,
            "shodan_total": shodan_total,
            "returned_count": len(matches),
            "ip": clean_text(match.get("ip_str", "")),
            "port": match.get("port", ""),
            "transport": clean_text(match.get("transport", "")),
            "shodan_module": clean_text(metadata.get("module", "")),
            "product": clean_text(match.get("product", "")),
            "version": clean_text(match.get("version", "")),
            "organization": clean_text(match.get("org", "")),
            "isp": clean_text(match.get("isp", "")),
            "asn": clean_text(match.get("asn", "")),
            "country_code": clean_text(location.get("country_code", "")),
            "city": clean_text(location.get("city", "")),
            "hostnames": join_unique(match.get("hostnames", [])),
            "domains": join_unique(match.get("domains", [])),
            "shodan_timestamp": clean_text(match.get("timestamp", "")),
            "raw_data": clean_text(match.get("data", "")),
            "matched": bool(device.get("matched")),
            "vendor": clean_text(device.get("vendor", "")),
            "device_type": clean_text(device.get("device_type", "")),
            "fingerprint_id": clean_text(device.get("fingerprint_id", "")),
            "confidence": clean_text(device.get("confidence", "")),
            "application_protocol": get_application_protocol(match),
            "observed_model": observed_model,
            "observed_build_date": observed_build,
            "cve_match_status": cve_status,
            "cve_match_levels": join_unique(
                item.get("match_level", "") for item in candidates
            ),
            "cve_match_reasons": join_unique(
                item.get("match_reason", "") for item in candidates
            ),
            "cve_count": len(candidates),
            "cve_ids": join_unique(item.get("id", "") for item in candidates),
            "highest_severity": get_highest_severity(candidates),
            "max_cvss": get_max_cvss(candidates),
            "cve_descriptions": join_unique(
                item.get("description", "") for item in candidates
            ),
            "cve_source_urls": join_unique(
                item.get("source_url", "") for item in candidates
            ),
            "recommendations": join_unique(
                item.get("recommendation", "") for item in candidates
            )
        })
    return rows


def _write_report(rows, fields, output_directory, filename):
    if not isinstance(rows, list):
        raise TypeError("Rapor satırları bir liste olmalıdır.")
    path = Path(output_directory)
    path.mkdir(parents=True, exist_ok=True)
    report_path = path / filename

    with report_path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(
            file, fieldnames=fields, delimiter=";",
            extrasaction="ignore", lineterminator="\n"
        )
        writer.writeheader()
        for row in prepare_rows_for_excel(rows):
            writer.writerow({field: row.get(field, "") for field in fields})
    return report_path


def write_csv_report(rows, output_directory="output", filename=None):
    filename = filename or f"recon_results_{datetime.now():%Y%m%d_%H%M%S}.csv"
    return _write_report(rows, CSV_FIELDS, output_directory, filename)


def write_summary_csv_report(rows, output_directory="output", filename=None):
    filename = filename or f"recon_summary_{datetime.now():%Y%m%d_%H%M%S}.csv"
    return _write_report(rows, SUMMARY_FIELDS, output_directory, filename)