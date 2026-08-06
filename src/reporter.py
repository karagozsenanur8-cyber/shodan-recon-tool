import csv
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from src.banner_parser import (
    get_application_protocol,
    identify_device
)
from src.cve_checker import (
    find_candidate_cves
)
from src.html_reporter import (
    write_html_report
)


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
    "product_family",
    "device_type",
    "fingerprint_id",
    "fingerprint_model",
    "confidence",
    "application_protocol",
    "observed_model",
    "observed_build_date",

    "observed_port",
    "expected_ports",
    "port_match",
    "observed_protocol",
    "expected_protocol",
    "protocol_match",
    "observed_shodan_module",
    "expected_shodan_modules",
    "module_match",

    "match_score",
    "maximum_score",
    "minimum_score",
    "score_match",
    "required_rules_match",
    "missing_required_rule_ids",
    "matched_rule_ids",
    "matched_patterns",
    "matched_fields",
    "match_explanation",

    "cve_match_status",
    "cve_match_levels",
    "cve_match_reasons",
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
    "shodan_timestamp",

    "matched",
    "vendor",
    "product_family",
    "device_type",
    "fingerprint_id",
    "fingerprint_model",
    "confidence",

    "observed_model",
    "observed_build_date",

    "port_match",
    "protocol_match",
    "match_score",
    "maximum_score",
    "minimum_score",
    "matched_rule_ids",
    "matched_patterns",
    "matched_fields",
    "match_explanation",

    "cve_match_status",
    "cve_match_levels",
    "cve_count",
    "cve_ids",
    "highest_severity",
    "max_cvss",
    "recommendations"
]


SEVERITY_ORDER = {
    "UNKNOWN": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4
}


def clean_text(value):
    """
    Değeri CSV satır yapısını bozmayan
    tek satırlık metne dönüştürür.
    """

    if value is None:
        return ""

    if isinstance(value, bool):
        return value

    return (
        str(value)
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .strip()
    )


def join_unique(values):
    """
    Boş ve tekrarlanan değerleri çıkarıp
    ` | ` ile birleştirir.
    """

    if values is None:
        return ""

    if isinstance(
        values,
        (str, bytes)
    ):
        values = [
            values
        ]

    result = []
    seen = set()

    for value in values:
        cleaned = clean_text(
            value
        )

        if cleaned in ("", None):
            continue

        key = str(
            cleaned
        ).casefold()

        if key in seen:
            continue

        seen.add(
            key
        )

        result.append(
            str(cleaned)
        )

    return " | ".join(
        result
    )


def get_highest_severity(candidates):
    """
    CVE adayları içindeki en yüksek önem
    seviyesini döndürür.
    """

    if not candidates:
        return ""

    values = [
        str(
            item.get(
                "severity",
                "UNKNOWN"
            )
        ).strip().upper()
        for item in candidates
    ]

    return max(
        values,
        key=lambda value: (
            SEVERITY_ORDER.get(
                value,
                0
            )
        )
    )


def get_max_cvss(candidates):
    """
    CVE adayları içindeki en yüksek CVSS
    skorunu döndürür.
    """

    scores = []

    for candidate in candidates:
        value = candidate.get(
            "cvss_score"
        )

        try:
            scores.append(
                float(
                    str(value).replace(
                        ",",
                        "."
                    )
                )
            )

        except (
            TypeError,
            ValueError
        ):
            continue

    if not scores:
        return ""

    maximum = max(
        scores
    )

    if maximum.is_integer():
        return int(
            maximum
        )

    return maximum


def _protect_excel_formula(value):
    """
    CSV hücresinin Excel tarafından formül
    olarak çalıştırılmasını engeller.
    """

    if (
        isinstance(value, str)
        and value.lstrip().startswith(
            (
                "=",
                "+",
                "-",
                "@"
            )
        )
    ):
        return "'" + value

    return value


def prepare_rows_for_excel(rows):
    """
    CSV satırlarını Excel için güvenli hâle
    getirir.
    """

    prepared_rows = []

    for row in rows:
        prepared = {
            key: _protect_excel_formula(
                value
            )
            for key, value in row.items()
        }

        if prepared.get(
            "max_cvss"
        ) not in ("", None):
            prepared["max_cvss"] = str(
                prepared["max_cvss"]
            ).replace(
                ".",
                ","
            )

        prepared_rows.append(
            prepared
        )

    return prepared_rows


def _legacy_match_explanation(
    device,
    match
):
    """
    Eski yerleşik fingerprint sistemi için
    kısa bir eşleşme açıklaması üretir.

    Gelişmiş haricî fingerprint modu kendi
    ayrıntılı açıklamasını üretir.
    """

    if not device.get(
        "matched"
    ):
        return (
            "Kayıt yerleşik fingerprint "
            "kurallarıyla eşleşmedi."
        )

    fingerprint_id = clean_text(
        device.get(
            "fingerprint_id",
            ""
        )
    )

    vendor = clean_text(
        device.get(
            "vendor",
            ""
        )
    )

    port = match.get(
        "port",
        "bilinmiyor"
    )

    protocol = (
        get_application_protocol(
            match
        )
        or "bilinmiyor"
    )

    return (
        f"Kayıt {fingerprint_id or 'yerleşik fingerprint'} "
        f"kuralıyla eşleşti. Vendor: "
        f"{vendor or 'bilinmiyor'}, port: {port}, "
        f"protokol: {protocol}."
    )


def build_report_rows(
    matches,
    fingerprints,
    cves,
    query,
    shodan_total=0,
    run_id=None,
    collected_at=None
):
    """
    Eski vendor modu için Shodan, yerleşik
    fingerprint ve CVE sonuçlarını ortak rapor
    satırlarına dönüştürür.
    """

    if not isinstance(matches, list):
        raise TypeError(
            "Shodan matches değeri bir "
            "liste olmalıdır."
        )

    if not isinstance(
        fingerprints,
        list
    ):
        raise TypeError(
            "Fingerprints değeri bir "
            "liste olmalıdır."
        )

    if not isinstance(cves, list):
        raise TypeError(
            "CVE değeri bir liste "
            "olmalıdır."
        )

    current_run_id = (
        run_id
        or uuid4().hex[:12]
    )

    current_time = (
        collected_at
        or datetime.now(
            timezone.utc
        ).isoformat()
    )

    rows = []

    for match in matches:
        if not isinstance(match, dict):
            continue

        device = identify_device(
            match,
            fingerprints
        )

        candidates = (
            find_candidate_cves(
                device,
                cves
            )
        )

        metadata = match.get(
            "_shodan",
            {}
        )

        location = match.get(
            "location",
            {}
        )

        if not isinstance(
            metadata,
            dict
        ):
            metadata = {}

        if not isinstance(
            location,
            dict
        ):
            location = {}

        if candidates:
            cve_status = "candidate"

        elif device.get("matched"):
            cve_status = "none"

        else:
            cve_status = (
                "unmatched_device"
            )

        observed_model = clean_text(
            device.get("model")
            or match.get("model")
            or match.get("product")
            or ""
        )

        observed_build = join_unique(
            item.get(
                "observed_build_date",
                ""
            )
            for item in candidates
        ) or clean_text(
            device.get("build_date")
            or match.get("build_date")
            or match.get(
                "firmware_build_date"
            )
            or ""
        )

        protocol = (
            get_application_protocol(
                match
            )
        )

        matched = bool(
            device.get(
                "matched"
            )
        )

        rows.append({
            "run_id": current_run_id,
            "query": clean_text(query),
            "collected_at": current_time,
            "shodan_total": shodan_total,
            "returned_count": len(
                matches
            ),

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
                metadata.get(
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

            "matched": matched,
            "vendor": clean_text(
                device.get(
                    "vendor",
                    ""
                )
            ),
            "product_family": "",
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
            "fingerprint_model": clean_text(
                device.get(
                    "model",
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
                protocol
            ),
            "observed_model": (
                observed_model
            ),
            "observed_build_date": (
                observed_build
            ),

            "observed_port": match.get(
                "port",
                ""
            ),
            "expected_ports": "",
            "port_match": matched,
            "observed_protocol": (
                protocol
            ),
            "expected_protocol": "",
            "protocol_match": matched,
            "observed_shodan_module": (
                clean_text(
                    metadata.get(
                        "module",
                        ""
                    )
                )
            ),
            "expected_shodan_modules": "",
            "module_match": "",

            "match_score": "",
            "maximum_score": "",
            "minimum_score": "",
            "score_match": "",
            "required_rules_match": "",
            "missing_required_rule_ids": "",
            "matched_rule_ids": "",
            "matched_patterns": clean_text(
                device.get(
                    "matched_pattern",
                    ""
                )
            ),
            "matched_fields": clean_text(
                device.get(
                    "matched_field",
                    ""
                )
            ),
            "match_explanation": (
                _legacy_match_explanation(
                    device,
                    match
                )
            ),

            "cve_match_status": (
                cve_status
            ),
            "cve_match_levels": (
                join_unique(
                    item.get(
                        "match_level",
                        ""
                    )
                    for item in candidates
                )
            ),
            "cve_match_reasons": (
                join_unique(
                    item.get(
                        "match_reason",
                        ""
                    )
                    for item in candidates
                )
            ),
            "cve_count": len(
                candidates
            ),
            "cve_ids": join_unique(
                item.get(
                    "id",
                    ""
                )
                for item in candidates
            ),
            "highest_severity": (
                get_highest_severity(
                    candidates
                )
            ),
            "max_cvss": get_max_cvss(
                candidates
            ),
            "cve_descriptions": (
                join_unique(
                    item.get(
                        "description",
                        ""
                    )
                    for item in candidates
                )
            ),
            "cve_source_urls": (
                join_unique(
                    item.get(
                        "source_url",
                        ""
                    )
                    for item in candidates
                )
            ),
            "recommendations": (
                join_unique(
                    item.get(
                        "recommendation",
                        ""
                    )
                    for item in candidates
                )
            )
        })

    return rows


def _write_report(
    rows,
    fields,
    output_directory,
    filename
):
    """
    Rapor satırlarını UTF-8 BOM ve noktalı
    virgül ayırıcıyla CSV dosyasına yazar.
    """

    if not isinstance(rows, list):
        raise TypeError(
            "Rapor satırları bir liste "
            "olmalıdır."
        )

    path = Path(
        output_directory
    )

    path.mkdir(
        parents=True,
        exist_ok=True
    )

    report_path = (
        path / filename
    )

    with report_path.open(
        "w",
        encoding="utf-8-sig",
        newline=""
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fields,
            delimiter=";",
            extrasaction="ignore",
            lineterminator="\n"
        )

        writer.writeheader()

        for row in prepare_rows_for_excel(
            rows
        ):
            writer.writerow({
                field: row.get(
                    field,
                    ""
                )
                for field in fields
            })

    return report_path


def write_csv_report(
    rows,
    output_directory="output",
    filename=None
):
    """
    Ayrıntılı CSV raporu oluşturur.
    """

    filename = (
        filename
        or (
            "recon_results_"
            f"{datetime.now():%Y%m%d_%H%M%S}"
            ".csv"
        )
    )

    return _write_report(
        rows,
        CSV_FIELDS,
        output_directory,
        filename
    )


def write_summary_csv_report(
    rows,
    output_directory="output",
    filename=None
):
    """
    Özet CSV raporu oluşturur.
    """

    filename = (
        filename
        or (
            "recon_summary_"
            f"{datetime.now():%Y%m%d_%H%M%S}"
            ".csv"
        )
    )

    return _write_report(
        rows,
        SUMMARY_FIELDS,
        output_directory,
        filename
    )