import csv
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from src.banner_parser import (
    get_application_protocol,
    identify_device
)
from src.cve_checker import find_candidate_cves


CSV_FIELDS = [
    "run_id",
    "query",
    "collected_at",
    "shodan_total",
    "returned_count",
    "ip",
    "port",
    "transport",
    "shodan_module",
    "product",
    "version",
    "organization",
    "isp",
    "asn",
    "country_code",
    "city",
    "hostnames",
    "domains",
    "shodan_timestamp",
    "raw_data",
    "matched",
    "vendor",
    "device_type",
    "fingerprint_id",
    "confidence",
    "application_protocol",
    "cve_match_status",
    "cve_count",
    "cve_ids",
    "highest_severity",
    "max_cvss",
    "cve_descriptions",
    "cve_source_urls",
    "recommendations"
]


SUMMARY_FIELDS = [
    "query",
    "collected_at",
    "ip",
    "port",
    "transport",
    "shodan_module",
    "matched",
    "vendor",
    "device_type",
    "confidence",
    "cve_match_status",
    "cve_count",
    "cve_ids",
    "highest_severity",
    "max_cvss",
    "recommendations"
]


SEVERITY_RANKS = {
    "UNKNOWN": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4
}


def clean_text(value):
    """
    Bir değeri CSV'de tek hücrede güvenli biçimde
    saklanabilecek metne dönüştürür.
    """

    if value is None:
        return ""

    return (
        str(value)
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )


def join_unique(values):
    """
    Boş olmayan değerleri tekrar etmeden
    | karakteriyle birleştirir.
    """

    if isinstance(values, (str, bytes)):
        values = [values]

    unique_values = []

    for value in values:
        clean_value = clean_text(value).strip()

        if clean_value and clean_value not in unique_values:
            unique_values.append(clean_value)

    return "|".join(unique_values)


def get_highest_severity(candidates):
    """
    Aday CVE kayıtlarındaki en yüksek
    risk seviyesini bulur.
    """

    if not candidates:
        return ""

    highest = max(
        candidates,
        key=lambda cve: SEVERITY_RANKS.get(
            str(
                cve.get(
                    "severity",
                    "UNKNOWN"
                )
            ).upper(),
            0
        )
    )

    return str(
        highest.get(
            "severity",
            "UNKNOWN"
        )
    ).upper()


def get_max_cvss(candidates):
    """
    Aday CVE kayıtlarındaki en yüksek
    CVSS puanını bulur.
    """

    scores = []

    for candidate in candidates:
        score = candidate.get(
            "cvss_score"
        )

        try:
            scores.append(
                float(score)
            )
        except (TypeError, ValueError):
            continue

    if not scores:
        return ""

    return max(scores)


def prepare_rows_for_excel(rows):
    """
    CSV satırlarını Türkçe Excel ile uyumlu
    biçimde yazılmaya hazırlar.

    Özellikle 8.1 gibi CVSS değerlerinin Excel
    tarafından tarih olarak algılanmasını önler.
    """

    prepared_rows = []

    for row in rows:
        prepared_row = dict(row)

        cvss_value = prepared_row.get(
            "max_cvss",
            ""
        )

        if cvss_value not in ("", None):
            prepared_row["max_cvss"] = (
                str(cvss_value).replace(
                    ".",
                    ","
                )
            )

        prepared_rows.append(
            prepared_row
        )

    return prepared_rows


def build_report_rows(
    matches,
    fingerprints,
    cves,
    query,
    shodan_total=0
):
    """
    Shodan, Banner Parser ve CVE Checker
    sonuçlarını CSV satırlarına dönüştürür.
    """

    if not isinstance(matches, list):
        raise TypeError(
            "Shodan matches değeri bir liste olmalıdır."
        )

    run_id = uuid4().hex[:12]

    collected_at = datetime.now(
        timezone.utc
    ).isoformat()

    returned_count = len(matches)
    rows = []

    for match in matches:
        if not isinstance(match, dict):
            continue

        device = identify_device(
            match,
            fingerprints
        )

        candidate_cves = find_candidate_cves(
            device,
            cves
        )

        shodan_metadata = match.get(
            "_shodan",
            {}
        )

        if not isinstance(
            shodan_metadata,
            dict
        ):
            shodan_metadata = {}

        location = match.get(
            "location",
            {}
        )

        if not isinstance(location, dict):
            location = {}

        if candidate_cves:
            cve_match_status = "candidate"
        elif device.get("matched"):
            cve_match_status = "none"
        else:
            cve_match_status = (
                "unmatched_device"
            )

        row = {
            "run_id": run_id,
            "query": clean_text(query),
            "collected_at": collected_at,
            "shodan_total": shodan_total,
            "returned_count": returned_count,

            "ip": clean_text(
                match.get(
                    "ip_str",
                    ""
                )
            ),
            "port": match.get(
                "port",
                ""
            ),
            "transport": clean_text(
                match.get(
                    "transport",
                    ""
                )
            ),
            "shodan_module": clean_text(
                shodan_metadata.get(
                    "module",
                    ""
                )
            ),
            "product": clean_text(
                match.get(
                    "product",
                    ""
                )
            ),
            "version": clean_text(
                match.get(
                    "version",
                    ""
                )
            ),
            "organization": clean_text(
                match.get(
                    "org",
                    ""
                )
            ),
            "isp": clean_text(
                match.get(
                    "isp",
                    ""
                )
            ),
            "asn": clean_text(
                match.get(
                    "asn",
                    ""
                )
            ),
            "country_code": clean_text(
                location.get(
                    "country_code",
                    ""
                )
            ),
            "city": clean_text(
                location.get(
                    "city",
                    ""
                )
            ),
            "hostnames": join_unique(
                match.get(
                    "hostnames",
                    []
                )
            ),
            "domains": join_unique(
                match.get(
                    "domains",
                    []
                )
            ),
            "shodan_timestamp": clean_text(
                match.get(
                    "timestamp",
                    ""
                )
            ),
            "raw_data": clean_text(
                match.get(
                    "data",
                    ""
                )
            ),

            "matched": bool(
                device.get("matched")
            ),
            "vendor": clean_text(
                device.get(
                    "vendor",
                    ""
                )
            ),
            "device_type": clean_text(
                device.get(
                    "device_type",
                    ""
                )
            ),
            "fingerprint_id": clean_text(
                device.get(
                    "fingerprint_id",
                    ""
                )
            ),
            "confidence": clean_text(
                device.get(
                    "confidence",
                    ""
                )
            ),
            "application_protocol": (
                get_application_protocol(
                    match
                )
            ),

            "cve_match_status": (
                cve_match_status
            ),
            "cve_count": len(
                candidate_cves
            ),
            "cve_ids": join_unique(
                cve.get(
                    "id",
                    ""
                )
                for cve in candidate_cves
            ),
            "highest_severity": (
                get_highest_severity(
                    candidate_cves
                )
            ),
            "max_cvss": get_max_cvss(
                candidate_cves
            ),
            "cve_descriptions": join_unique(
                cve.get(
                    "description",
                    ""
                )
                for cve in candidate_cves
            ),
            "cve_source_urls": join_unique(
                cve.get(
                    "source_url",
                    ""
                )
                for cve in candidate_cves
            ),
            "recommendations": join_unique(
                cve.get(
                    "recommendation",
                    ""
                )
                for cve in candidate_cves
            )
        }

        rows.append(row)

    return rows


def write_csv_report(
    rows,
    output_directory="output",
    filename=None
):
    """
    Hazırlanmış rapor satırlarını ayrıntılı
    UTF-8 CSV dosyasına yazar.
    """

    output_path = Path(
        output_directory
    )

    output_path.mkdir(
        parents=True,
        exist_ok=True
    )

    if filename is None:
        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        filename = (
            f"recon_results_{timestamp}.csv"
        )

    report_path = (
        output_path / filename
    )

    prepared_rows = prepare_rows_for_excel(
        rows
    )

    with report_path.open(
        "w",
        encoding="utf-8-sig",
        newline=""
    ) as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=CSV_FIELDS,
            delimiter=";"
        )

        writer.writeheader()
        writer.writerows(
            prepared_rows
        )

    return report_path


def write_summary_csv_report(
    rows,
    output_directory="output",
    filename=None
):
    """
    Detaylı rapor satırlarından okunabilir
    bir özet CSV dosyası oluşturur.
    """

    output_path = Path(
        output_directory
    )

    output_path.mkdir(
        parents=True,
        exist_ok=True
    )

    if filename is None:
        timestamp = datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        filename = (
            f"recon_summary_{timestamp}.csv"
        )

    report_path = (
        output_path / filename
    )

    summary_rows = []

    for row in rows:
        summary_row = {
            field: row.get(
                field,
                ""
            )
            for field in SUMMARY_FIELDS
        }

        summary_rows.append(
            summary_row
        )

    prepared_rows = prepare_rows_for_excel(
        summary_rows
    )

    with report_path.open(
        "w",
        encoding="utf-8-sig",
        newline=""
    ) as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=SUMMARY_FIELDS,
            delimiter=";"
        )

        writer.writeheader()
        writer.writerows(
            prepared_rows
        )

    return report_path