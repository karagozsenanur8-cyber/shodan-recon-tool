import sys
from datetime import datetime, timezone
from uuid import uuid4

from src.banner_parser import (
    get_application_protocol
)
from src.cve_checker import (
    find_candidate_cves
)
from src.fingerprint_matcher import (
    match_fingerprints
)
from src.reporter import (
    clean_text,
    get_highest_severity,
    get_max_cvss,
    join_unique
)
from src.shodan_client import search_hosts


def _get_metadata(match):
    """
    Shodan metadata alanını güvenli biçimde
    döndürür.
    """

    metadata = match.get(
        "_shodan",
        {}
    )

    if not isinstance(metadata, dict):
        return {}

    return metadata


def _get_location(match):
    """
    Shodan konum alanını güvenli biçimde
    döndürür.
    """

    location = match.get(
        "location",
        {}
    )

    if not isinstance(location, dict):
        return {}

    return location


def _candidate_status(
    matched,
    candidates
):
    """
    Fingerprint ve CVE sonucuna göre rapor
    durumunu üretir.
    """

    if candidates:
        return "candidate"

    if matched:
        return "none"

    return "unmatched_device"


def _select_unmatched_evaluation(
    evaluations
):
    """
    Hiçbir fingerprint tam eşleşmediyse,
    neden reddedildiğini raporlamak için en
    yüksek kanıt skoruna sahip değerlendirmeyi
    seçer.
    """

    if not evaluations:
        return None

    def sort_key(evaluation):
        maximum_score = evaluation.get(
            "maximum_score",
            0
        )

        match_score = evaluation.get(
            "match_score",
            0
        )

        if maximum_score:
            percentage = (
                match_score
                / maximum_score
            )
        else:
            percentage = 0

        return (
            percentage,
            match_score
        )

    return max(
        evaluations,
        key=sort_key
    )


def build_fingerprint_discovery_row(
    match,
    evaluation,
    cves,
    query,
    shodan_total,
    run_id,
    collected_at
):
    """
    Shodan kaydı ve gelişmiş fingerprint
    değerlendirmesini ortak rapor satırına
    dönüştürür.
    """

    if not isinstance(match, dict):
        raise TypeError(
            "Shodan match bir nesne "
            "olmalıdır."
        )

    if not isinstance(evaluation, dict):
        raise TypeError(
            "Fingerprint evaluation bir "
            "nesne olmalıdır."
        )

    metadata = _get_metadata(
        match
    )

    location = _get_location(
        match
    )

    matched = bool(
        evaluation.get(
            "matched"
        )
    )

    candidates = (
        find_candidate_cves(
            evaluation,
            cves
        )
        if matched
        else []
    )

    cve_status = _candidate_status(
        matched,
        candidates
    )

    observed_model = clean_text(
        evaluation.get("model")
        or match.get("model")
        or match.get("product")
        or ""
    )

    observed_build = join_unique(
        candidate.get(
            "observed_build_date",
            ""
        )
        for candidate in candidates
    )

    return {
        "run_id": run_id,
        "query": clean_text(query),
        "collected_at": collected_at,
        "shodan_total": shodan_total,
        "returned_count": 0,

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
            evaluation.get(
                "vendor",
                ""
            )
        ),
        "device_type": clean_text(
            evaluation.get(
                "device_type",
                ""
            )
        ),
        "fingerprint_id": clean_text(
            evaluation.get(
                "fingerprint_id",
                ""
            )
        ),
        "confidence": clean_text(
            evaluation.get(
                "confidence",
                ""
            )
        ),
        "application_protocol": (
            get_application_protocol(
                match
            )
        ),
        "observed_model": (
            observed_model
        ),
        "observed_build_date": (
            observed_build
        ),

        "product_family": clean_text(
            evaluation.get(
                "product_family",
                ""
            )
        ),
        "fingerprint_model": clean_text(
            evaluation.get(
                "model",
                ""
            )
        ),

        "observed_port": evaluation.get(
            "observed_port",
            ""
        ),
        "expected_ports": join_unique(
            evaluation.get(
                "expected_ports",
                []
            )
        ),
        "port_match": bool(
            evaluation.get(
                "port_match"
            )
        ),

        "observed_protocol": clean_text(
            evaluation.get(
                "observed_protocol",
                ""
            )
        ),
        "expected_protocol": clean_text(
            evaluation.get(
                "expected_protocol",
                ""
            )
        ),
        "protocol_match": bool(
            evaluation.get(
                "protocol_match"
            )
        ),

        "observed_shodan_module": (
            clean_text(
                evaluation.get(
                    "observed_shodan_module",
                    ""
                )
            )
        ),
        "expected_shodan_modules": (
            join_unique(
                evaluation.get(
                    "expected_shodan_modules",
                    []
                )
            )
        ),
        "module_match": (
            evaluation.get(
                "module_match"
            )
        ),

        "match_score": evaluation.get(
            "match_score",
            0
        ),
        "maximum_score": evaluation.get(
            "maximum_score",
            0
        ),
        "minimum_score": evaluation.get(
            "minimum_score",
            0
        ),
        "score_match": bool(
            evaluation.get(
                "score_match"
            )
        ),

        "required_rules_match": bool(
            evaluation.get(
                "required_rules_match"
            )
        ),
        "missing_required_rule_ids": (
            join_unique(
                evaluation.get(
                    "missing_required_rule_ids",
                    []
                )
            )
        ),
        "matched_rule_ids": join_unique(
            evaluation.get(
                "matched_rule_ids",
                []
            )
        ),
        "matched_patterns": join_unique(
            evaluation.get(
                "matched_patterns",
                []
            )
        ),
        "matched_fields": join_unique(
            evaluation.get(
                "matched_fields",
                []
            )
        ),
        "match_explanation": clean_text(
            evaluation.get(
                "match_explanation",
                ""
            )
        ),

        "cve_match_status": (
            cve_status
        ),
        "cve_match_levels": join_unique(
            candidate.get(
                "match_level",
                ""
            )
            for candidate in candidates
        ),
        "cve_match_reasons": join_unique(
            candidate.get(
                "match_reason",
                ""
            )
            for candidate in candidates
        ),
        "cve_count": len(
            candidates
        ),
        "cve_ids": join_unique(
            candidate.get(
                "id",
                ""
            )
            for candidate in candidates
        ),
        "highest_severity": (
            get_highest_severity(
                candidates
            )
        ),
        "max_cvss": get_max_cvss(
            candidates
        ),
        "cve_descriptions": join_unique(
            candidate.get(
                "description",
                ""
            )
            for candidate in candidates
        ),
        "cve_source_urls": join_unique(
            candidate.get(
                "source_url",
                ""
            )
            for candidate in candidates
        ),
        "recommendations": join_unique(
            candidate.get(
                "recommendation",
                ""
            )
            for candidate in candidates
        )
    }


def _build_rows_for_match(
    match,
    fingerprints,
    allowed_fingerprint_ids,
    cves,
    query,
    shodan_total,
    run_id,
    collected_at
):
    """
    Tek Shodan kaydını yalnızca ilgili
    fingerprintlerle değerlendirir.

    Birden fazla fingerprint eşleşirse her
    eşleşme ayrı rapor satırı olur.

    Hiçbiri tam eşleşmezse en güçlü reddedilen
    değerlendirme raporlanır.
    """

    match_result = match_fingerprints(
        banner=match,
        fingerprints=fingerprints,
        allowed_fingerprint_ids=(
            allowed_fingerprint_ids
        )
    )

    evaluations_to_report = (
        match_result[
            "matched_fingerprints"
        ]
    )

    if not evaluations_to_report:
        best_unmatched = (
            _select_unmatched_evaluation(
                match_result[
                    "evaluations"
                ]
            )
        )

        if best_unmatched:
            evaluations_to_report = [
                best_unmatched
            ]

    rows = []

    for evaluation in (
        evaluations_to_report
    ):
        rows.append(
            build_fingerprint_discovery_row(
                match=match,
                evaluation=evaluation,
                cves=cves,
                query=query,
                shodan_total=(
                    shodan_total
                ),
                run_id=run_id,
                collected_at=(
                    collected_at
                )
            )
        )

    return rows


def _remove_duplicate_rows(rows):
    """
    Aynı IP, port, transport ve fingerprint
    kimliğine sahip satırları tekilleştirir.
    """

    unique_rows = []
    used_keys = set()

    for row in rows:
        key = (
            str(
                row.get(
                    "ip",
                    ""
                )
            ).strip(),
            str(
                row.get(
                    "port",
                    ""
                )
            ).strip(),
            str(
                row.get(
                    "transport",
                    ""
                )
            ).strip().lower(),
            str(
                row.get(
                    "fingerprint_id",
                    ""
                )
            ).strip().lower()
        )

        if key in used_keys:
            continue

        used_keys.add(
            key
        )

        unique_rows.append(
            row
        )

    return unique_rows


def run_fingerprint_query_plan(
    api_key,
    query_plan,
    fingerprints,
    cves,
    pages=1
):
    """
    Fingerprint sorgu planını Shodan üzerinde
    çalıştırır ve rapor satırlarını üretir.
    """

    if not isinstance(
        query_plan,
        dict
    ):
        raise TypeError(
            "Query plan bir nesne olmalıdır."
        )

    queries = query_plan.get(
        "queries",
        []
    )

    if not isinstance(queries, list):
        raise ValueError(
            "Query plan içinde geçerli "
            "queries listesi bulunamadı."
        )

    if not isinstance(
        fingerprints,
        list
    ):
        raise TypeError(
            "Fingerprints bir liste "
            "olmalıdır."
        )

    if not isinstance(cves, list):
        raise TypeError(
            "CVE değeri bir liste "
            "olmalıdır."
        )

    if (
        not isinstance(pages, int)
        or isinstance(pages, bool)
    ):
        raise TypeError(
            "Pages tam sayı olmalıdır."
        )

    if pages < 1:
        raise ValueError(
            "Pages en az 1 olmalıdır."
        )

    all_rows = []

    successful_query_count = 0
    failed_query_count = 0
    requested_page_count = 0

    run_id = uuid4().hex[:12]

    collected_at = datetime.now(
        timezone.utc
    ).isoformat()

    for query_index, query_entry in (
        enumerate(
            queries,
            start=1
        )
    ):
        query = query_entry[
            "query"
        ]

        fingerprint_ids = (
            query_entry.get(
                "fingerprint_ids",
                []
            )
        )

        print(
            f"\n[{query_index}/{len(queries)}] "
            "Fingerprint sorgusu "
            "çalıştırılıyor:"
        )

        print(query)

        query_failed = False

        for page in range(
            1,
            pages + 1
        ):
            print(
                f"Sayfa {page} isteniyor..."
            )

            try:
                result = search_hosts(
                    api_key,
                    query,
                    page=page
                )

            except (
                RuntimeError,
                TypeError,
                ValueError
            ) as error:
                query_failed = True

                print(
                    f"Sayfa {page} "
                    f"alınamadı: {error}",
                    file=sys.stderr
                )

                break

            requested_page_count += 1

            matches = result[
                "matches"
            ]

            shodan_total = result[
                "total"
            ]

            print(
                "Shodan toplam eşleşme: "
                f"{shodan_total}"
            )

            print(
                "Bu sayfada alınan kayıt: "
                f"{len(matches)}"
            )

            if not matches:
                print(
                    "Bu sayfada kayıt "
                    "bulunmadı. Sayfalama "
                    "durduruldu."
                )

                break

            for match in matches:
                if not isinstance(
                    match,
                    dict
                ):
                    continue

                all_rows.extend(
                    _build_rows_for_match(
                        match=match,
                        fingerprints=(
                            fingerprints
                        ),
                        allowed_fingerprint_ids=(
                            fingerprint_ids
                        ),
                        cves=cves,
                        query=query,
                        shodan_total=(
                            shodan_total
                        ),
                        run_id=run_id,
                        collected_at=(
                            collected_at
                        )
                    )
                )

            if len(matches) < 100:
                print(
                    "Son sayfaya ulaşıldı."
                )

                break

            if (
                page * 100
                >= shodan_total
            ):
                print(
                    "Shodan toplam sonuç "
                    "sayısına ulaşıldı."
                )

                break

        if query_failed:
            failed_query_count += 1
        else:
            successful_query_count += 1

    unique_rows = (
        _remove_duplicate_rows(
            all_rows
        )
    )

    returned_count = len(
        unique_rows
    )

    for row in unique_rows:
        row["run_id"] = run_id
        row[
            "collected_at"
        ] = collected_at
        row[
            "returned_count"
        ] = returned_count

    recognized_count = sum(
        bool(
            row.get(
                "matched"
            )
        )
        for row in unique_rows
    )

    rejected_count = (
        returned_count
        - recognized_count
    )

    candidate_cve_count = sum(
        str(
            row.get(
                "cve_match_status",
                ""
            )
        ).strip().lower()
        == "candidate"
        for row in unique_rows
    )

    return {
        "rows": unique_rows,
        "run_id": run_id,
        "collected_at": collected_at,
        "successful_query_count": (
            successful_query_count
        ),
        "failed_query_count": (
            failed_query_count
        ),
        "requested_page_count": (
            requested_page_count
        ),
        "returned_count": (
            returned_count
        ),
        "recognized_count": (
            recognized_count
        ),
        "rejected_count": (
            rejected_count
        ),
        "candidate_cve_count": (
            candidate_cve_count
        )
    }