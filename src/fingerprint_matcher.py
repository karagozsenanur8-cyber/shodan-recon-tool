from src.banner_parser import (
    get_application_protocol
)


WEB_PROTOCOLS = {
    "http",
    "https"
}


def _get_nested_value(data, field_path):
    """
    Nokta ile ayrılmış alan yolundan
    iç içe Shodan değerini okur.

    Örnek:
        http.server
        ssl.cert.subject.cn
    """

    if not isinstance(data, dict):
        return ""

    current_value = data

    for path_part in field_path.split("."):
        if not isinstance(
            current_value,
            dict
        ):
            return ""

        if path_part not in current_value:
            return ""

        current_value = current_value[
            path_part
        ]

    if current_value is None:
        return ""

    if isinstance(
        current_value,
        (dict, list)
    ):
        return str(current_value)

    return str(current_value)


def _normalize_protocol(protocol):
    """
    Protokol adını karşılaştırılabilir biçime
    getirir.

    Shodan'ın http ve https modülleri mevcut
    parser tarafından aynı HTTP ailesine
    indirgenebildiği için iki değer web
    protokol ailesi olarak değerlendirilir.
    """

    if protocol is None:
        return ""

    clean_protocol = str(
        protocol
    ).strip().lower()

    if clean_protocol.startswith("rtsp"):
        return "rtsp"

    if clean_protocol in WEB_PROTOCOLS:
        return "http"

    if clean_protocol.startswith("http"):
        return "http"

    return clean_protocol


def _get_shodan_module(banner):
    """
    Shodan modül adını güvenli biçimde okur.
    """

    if not isinstance(banner, dict):
        return ""

    metadata = banner.get(
        "_shodan",
        {}
    )

    if not isinstance(metadata, dict):
        return ""

    return str(
        metadata.get(
            "module",
            ""
        )
        or ""
    ).strip().lower()


def _compare_value(
    observed_value,
    expected_value,
    operator,
    case_sensitive
):
    """
    Gözlenen Shodan değeriyle fingerprint
    string'ini karşılaştırır.
    """

    observed_text = str(
        observed_value or ""
    )

    expected_text = str(
        expected_value or ""
    )

    if not observed_text:
        return False

    if not expected_text:
        return False

    if not case_sensitive:
        observed_text = (
            observed_text.casefold()
        )

        expected_text = (
            expected_text.casefold()
        )

    if operator == "contains":
        return (
            expected_text
            in observed_text
        )

    if operator == "equals":
        return (
            observed_text.strip()
            == expected_text.strip()
        )

    raise ValueError(
        "Desteklenmeyen fingerprint "
        f"operatörü: {operator}"
    )


def _evaluate_rule(banner, rule):
    """
    Tek bir fingerprint kuralını Shodan
    kaydı üzerinde değerlendirir.

    Kuraldaki alanlardan en az birinde
    eşleşme bulunması yeterlidir.
    """

    fields = rule.get(
        "fields",
        []
    )

    expected_value = rule.get(
        "value",
        ""
    )

    operator = rule.get(
        "operator",
        "contains"
    )

    case_sensitive = rule.get(
        "case_sensitive",
        False
    )

    matched_fields = []

    for field in fields:
        observed_value = (
            _get_nested_value(
                banner,
                field
            )
        )

        if _compare_value(
            observed_value=(
                observed_value
            ),
            expected_value=(
                expected_value
            ),
            operator=operator,
            case_sensitive=(
                case_sensitive
            )
        ):
            matched_fields.append(
                field
            )

    matched = bool(
        matched_fields
    )

    return {
        "rule_id": rule.get(
            "id",
            ""
        ),
        "description": rule.get(
            "description",
            ""
        ),
        "matched": matched,
        "operator": operator,
        "expected_value": (
            expected_value
        ),
        "matched_fields": (
            matched_fields
        ),
        "score": (
            rule.get(
                "score",
                0
            )
            if matched
            else 0
        ),
        "possible_score": rule.get(
            "score",
            0
        )
    }


def _calculate_confidence(
    score,
    maximum_score
):
    """
    Toplam mümkün skora göre anlaşılır
    kanıt seviyesi üretir.
    """

    if maximum_score <= 0:
        return "none"

    percentage = (
        score
        / maximum_score
        * 100
    )

    if percentage >= 80:
        return "high"

    if percentage >= 50:
        return "medium"

    if percentage > 0:
        return "low"

    return "none"


def _build_match_explanation(
    fingerprint,
    observed_port,
    observed_protocol,
    port_match,
    protocol_match,
    matched_rules,
    missing_required_rules,
    score,
    maximum_score,
    minimum_score,
    matched
):
    """
    Teknik eşleşme sonucunu insan tarafından
    okunabilir Türkçe açıklamaya dönüştürür.
    """

    expected_ports = fingerprint[
        "service"
    ]["ports"]

    expected_protocol = fingerprint[
        "service"
    ]["protocol"]

    explanation_parts = []

    if port_match:
        explanation_parts.append(
            f"Shodan tarafından gözlemlenen "
            f"{observed_port} numaralı port, "
            "fingerprint içinde tanımlanan "
            "portlardan biridir."
        )
    else:
        expected_port_text = ", ".join(
            str(port)
            for port in expected_ports
        )

        explanation_parts.append(
            f"Gözlemlenen port "
            f"{observed_port or 'bilinmiyor'}, "
            "beklenen portlarla eşleşmedi: "
            f"{expected_port_text}."
        )

    if protocol_match:
        explanation_parts.append(
            f"Gözlemlenen "
            f"{observed_protocol or 'bilinmeyen'} "
            "protokolü, beklenen "
            f"{expected_protocol} protokolüyle "
            "uyumludur."
        )
    else:
        explanation_parts.append(
            f"Gözlemlenen protokol "
            f"{observed_protocol or 'bilinmiyor'}, "
            f"beklenen {expected_protocol} "
            "protokolüyle eşleşmedi."
        )

    if matched_rules:
        rule_parts = []

        for rule_result in matched_rules:
            field_text = ", ".join(
                rule_result[
                    "matched_fields"
                ]
            )

            rule_parts.append(
                f"{rule_result['rule_id']} "
                f"({rule_result['expected_value']} "
                f"→ {field_text})"
            )

        explanation_parts.append(
            "Eşleşen kurallar: "
            + "; ".join(rule_parts)
            + "."
        )
    else:
        explanation_parts.append(
            "Hiçbir banner string kuralı "
            "eşleşmedi."
        )

    if missing_required_rules:
        explanation_parts.append(
            "Karşılanmayan zorunlu kurallar: "
            + ", ".join(
                missing_required_rules
            )
            + "."
        )

    explanation_parts.append(
        f"Kanıt skoru {score}/"
        f"{maximum_score}; gerekli eşik "
        f"{minimum_score}."
    )

    if matched:
        explanation_parts.append(
            "Kayıt fingerprint ile eşleşmiş "
            "kabul edildi."
        )
    else:
        explanation_parts.append(
            "Kayıt fingerprint ile eşleşmiş "
            "kabul edilmedi."
        )

    return " ".join(
        explanation_parts
    )


def match_fingerprint(
    banner,
    fingerprint
):
    """
    Tek bir Shodan kaydını tek bir gelişmiş
    fingerprint ile karşılaştırır.

    Eşleşme için:
    - Port eşleşmelidir.
    - Protokol eşleşmelidir.
    - Bütün zorunlu kurallar karşılanmalıdır.
    - Minimum skor eşiğine ulaşılmalıdır.
    """

    if not isinstance(banner, dict):
        raise TypeError(
            "Banner bir nesne olmalıdır."
        )

    if not isinstance(
        fingerprint,
        dict
    ):
        raise TypeError(
            "Fingerprint bir nesne olmalıdır."
        )

    fingerprint_id = fingerprint.get(
        "id",
        ""
    )

    service = fingerprint.get(
        "service",
        {}
    )

    expected_ports = service.get(
        "ports",
        []
    )

    expected_protocol = (
        _normalize_protocol(
            service.get(
                "protocol",
                ""
            )
        )
    )

    observed_port = banner.get(
        "port"
    )

    port_match = (
        observed_port
        in expected_ports
    )

    observed_protocol = (
        _normalize_protocol(
            get_application_protocol(
                banner
            )
        )
    )

    protocol_match = (
        bool(observed_protocol)
        and observed_protocol
        == expected_protocol
    )

    configured_modules = [
        str(module).strip().lower()
        for module in service.get(
            "shodan_modules",
            []
        )
    ]

    observed_module = (
        _get_shodan_module(
            banner
        )
    )

    if not configured_modules:
        module_match = None

    elif not observed_module:
        module_match = None

    else:
        module_match = (
            observed_module
            in configured_modules
        )

    rule_results = []

    for rule in fingerprint.get(
        "match_rules",
        []
    ):
        rule_results.append(
            _evaluate_rule(
                banner,
                rule
            )
        )

    matched_rules = [
        rule_result
        for rule_result in rule_results
        if rule_result["matched"]
    ]

    matched_rule_ids = [
        rule_result["rule_id"]
        for rule_result in matched_rules
    ]

    matched_rule_id_keys = {
        rule_id.casefold()
        for rule_id in matched_rule_ids
    }

    match_policy = fingerprint.get(
        "match_policy",
        {}
    )

    required_rule_ids = (
        match_policy.get(
            "required_rule_ids",
            []
        )
    )

    missing_required_rules = [
        rule_id
        for rule_id in required_rule_ids
        if rule_id.casefold()
        not in matched_rule_id_keys
    ]

    score = sum(
        rule_result["score"]
        for rule_result in rule_results
    )

    maximum_score = sum(
        rule_result[
            "possible_score"
        ]
        for rule_result in rule_results
    )

    minimum_score = (
        match_policy.get(
            "minimum_score",
            1
        )
    )

    score_match = (
        score >= minimum_score
    )

    required_rules_match = (
        not missing_required_rules
    )

    matched = all([
        port_match,
        protocol_match,
        required_rules_match,
        score_match
    ])

    matched_patterns = []

    matched_fields = []

    for rule_result in matched_rules:
        expected_value = rule_result[
            "expected_value"
        ]

        if (
            expected_value
            not in matched_patterns
        ):
            matched_patterns.append(
                expected_value
            )

        for field in rule_result[
            "matched_fields"
        ]:
            if field not in matched_fields:
                matched_fields.append(
                    field
                )

    confidence = (
        _calculate_confidence(
            score,
            maximum_score
        )
    )

    match_explanation = (
        _build_match_explanation(
            fingerprint=(
                fingerprint
            ),
            observed_port=(
                observed_port
            ),
            observed_protocol=(
                observed_protocol
            ),
            port_match=port_match,
            protocol_match=(
                protocol_match
            ),
            matched_rules=(
                matched_rules
            ),
            missing_required_rules=(
                missing_required_rules
            ),
            score=score,
            maximum_score=(
                maximum_score
            ),
            minimum_score=(
                minimum_score
            ),
            matched=matched
        )
    )

    return {
        "matched": matched,
        "fingerprint_id": (
            fingerprint_id
        ),
        "vendor": fingerprint.get(
            "vendor",
            ""
        ),
        "product_family": (
            fingerprint.get(
                "product_family",
                ""
            )
        ),
        "model": fingerprint.get(
            "model",
            ""
        ),
        "device_type": (
            fingerprint.get(
                "device_type",
                ""
            )
        ),

        "observed_port": (
            observed_port
            if observed_port is not None
            else ""
        ),
        "expected_ports": list(
            expected_ports
        ),
        "port_match": port_match,

        "observed_protocol": (
            observed_protocol
        ),
        "expected_protocol": (
            expected_protocol
        ),
        "protocol_match": (
            protocol_match
        ),

        "observed_shodan_module": (
            observed_module
        ),
        "expected_shodan_modules": (
            configured_modules
        ),
        "module_match": (
            module_match
        ),

        "match_score": score,
        "maximum_score": (
            maximum_score
        ),
        "minimum_score": (
            minimum_score
        ),
        "score_match": score_match,
        "confidence": confidence,

        "required_rules_match": (
            required_rules_match
        ),
        "missing_required_rule_ids": (
            missing_required_rules
        ),

        "matched_rule_ids": (
            matched_rule_ids
        ),
        "matched_patterns": (
            matched_patterns
        ),
        "matched_fields": (
            matched_fields
        ),
        "rule_results": (
            rule_results
        ),

        "match_explanation": (
            match_explanation
        )
    }


def match_fingerprints(
    banner,
    fingerprints,
    allowed_fingerprint_ids=None
):
    """
    Bir Shodan kaydını birden fazla
    fingerprint ile karşılaştırır.

    allowed_fingerprint_ids verilirse sadece
    sorguyu üreten fingerprintler kontrol
    edilir.

    Eşleşen sonuçlar kanıt yüzdesine ve
    toplam skora göre sıralanır.
    """

    if not isinstance(
        fingerprints,
        list
    ):
        raise TypeError(
            "Fingerprints bir liste "
            "olmalıdır."
        )

    if allowed_fingerprint_ids is None:
        allowed_keys = None

    else:
        if not isinstance(
            allowed_fingerprint_ids,
            list
        ):
            raise TypeError(
                "allowed_fingerprint_ids "
                "bir liste olmalıdır."
            )

        allowed_keys = {
            str(fingerprint_id).casefold()
            for fingerprint_id in (
                allowed_fingerprint_ids
            )
        }

    evaluations = []

    for fingerprint in fingerprints:
        fingerprint_id = str(
            fingerprint.get(
                "id",
                ""
            )
        )

        if not fingerprint.get(
            "enabled",
            True
        ):
            continue

        if (
            allowed_keys is not None
            and fingerprint_id.casefold()
            not in allowed_keys
        ):
            continue

        evaluations.append(
            match_fingerprint(
                banner,
                fingerprint
            )
        )

    matched_evaluations = [
        evaluation
        for evaluation in evaluations
        if evaluation["matched"]
    ]

    def sort_key(evaluation):
        maximum_score = evaluation[
            "maximum_score"
        ]

        if maximum_score:
            percentage = (
                evaluation[
                    "match_score"
                ]
                / maximum_score
            )
        else:
            percentage = 0

        return (
            percentage,
            evaluation["match_score"]
        )

    matched_evaluations.sort(
        key=sort_key,
        reverse=True
    )

    best_match = (
        matched_evaluations[0]
        if matched_evaluations
        else None
    )

    return {
        "matched": bool(
            best_match
        ),
        "best_match": best_match,
        "matched_count": len(
            matched_evaluations
        ),
        "matched_fingerprints": (
            matched_evaluations
        ),
        "evaluated_count": len(
            evaluations
        ),
        "evaluations": evaluations
    }