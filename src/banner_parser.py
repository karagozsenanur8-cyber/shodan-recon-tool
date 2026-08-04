import json
from pathlib import Path


CONFIDENCE_SCORES = {
    "high": 90,
    "medium": 70,
    "low": 50
}


FIELD_ALIASES = {
    "server_header": (
        "server_header",
        "http.server"
    ),
    "auth_realm": (
        "auth_realm",
        "rtsp.auth_realm"
    ),
    "product": (
        "product",
    ),
    "version": (
        "version",
    ),
    "raw_data": (
        "data",
    )
}


def load_fingerprints(file_path):
    """
    Fingerprint JSON dosyasını yükler, temel şemayı
    doğrular ve fingerprint listesini döndürür.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Fingerprint dosyası bulunamadı: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    fingerprints = data.get("fingerprints")

    if not isinstance(fingerprints, list):
        raise ValueError(
            "'fingerprints' alanı bir liste olmalıdır."
        )

    required_fields = {
        "id",
        "vendor",
        "device_type",
        "match_patterns"
    }

    used_ids = set()

    for index, fingerprint in enumerate(fingerprints):
        if not isinstance(fingerprint, dict):
            raise ValueError(
                f"{index}. fingerprint bir nesne olmalıdır."
            )

        missing_fields = required_fields - fingerprint.keys()

        if missing_fields:
            missing_text = ", ".join(sorted(missing_fields))

            raise ValueError(
                f"{fingerprint.get('id', index)} kaydında "
                f"eksik alanlar: {missing_text}"
            )

        fingerprint_id = str(fingerprint["id"]).strip()

        if not fingerprint_id:
            raise ValueError(
                "Fingerprint id boş bırakılamaz."
            )

        if fingerprint_id in used_ids:
            raise ValueError(
                f"Tekrarlanan fingerprint id: {fingerprint_id}"
            )

        used_ids.add(fingerprint_id)

        match_patterns = fingerprint["match_patterns"]

        if not isinstance(match_patterns, list) or not match_patterns:
            raise ValueError(
                f"{fingerprint_id} en az bir match pattern içermelidir."
            )

    return fingerprints


def get_nested_value(data, field_path):
    """
    'http.server' gibi noktalı alan yollarını okur.
    """

    current_value = data

    for part in field_path.split("."):
        if not isinstance(current_value, dict):
            return ""

        current_value = current_value.get(part, "")

    return current_value


def get_shodan_module(banner):
    """
    Banner içindeki Shodan modül adını döndürür.
    """

    shodan_metadata = banner.get("_shodan", {})

    if not isinstance(shodan_metadata, dict):
        return ""

    return str(
        shodan_metadata.get("module", "")
    ).strip().lower()


def get_application_protocol(banner):
    """
    Açık protocol alanını veya Shodan modülünü
    temel uygulama protokolüne dönüştürür.
    """

    protocol = banner.get("protocol")

    if protocol:
        normalized_protocol = str(protocol).strip().lower()
    else:
        normalized_protocol = get_shodan_module(banner)

    if normalized_protocol.startswith("rtsp"):
        return "rtsp"

    if (
        normalized_protocol.startswith("http")
        or normalized_protocol.startswith("https")
    ):
        return "http"

    return normalized_protocol


def get_expected_ports(fingerprint):
    """
    Yeni expected_ports alanını okur; eski port
    alanıyla geriye dönük uyumluluğu korur.
    """

    expected_ports = fingerprint.get("expected_ports")

    if isinstance(expected_ports, list):
        return [
            port
            for port in expected_ports
            if isinstance(port, int)
            and 1 <= port <= 65535
        ]

    legacy_port = fingerprint.get("port")

    if isinstance(legacy_port, int):
        return [legacy_port]

    return []


def get_expected_protocols(fingerprint):
    """
    Yeni protocols alanını okur; eski protocol
    alanıyla geriye dönük uyumluluğu korur.
    """

    protocols = fingerprint.get("protocols")

    if isinstance(protocols, list):
        return {
            str(protocol).strip().lower()
            for protocol in protocols
            if str(protocol).strip()
        }

    legacy_protocol = str(
        fingerprint.get("protocol", "")
    ).strip().lower()

    if legacy_protocol:
        return {legacy_protocol}

    return set()


def get_rule_searchable_text(banner, rule_type):
    """
    Bir pattern kuralı için structured alanları ve
    ham Shodan banner metnini birleştirir.
    """

    field_paths = FIELD_ALIASES.get(
        rule_type,
        (rule_type,)
    )

    values = []

    for field_path in field_paths:
        value = get_nested_value(banner, field_path)

        if value not in (None, ""):
            values.append(str(value))

    raw_data = banner.get("data", "")

    if raw_data:
        values.append(str(raw_data))

    return "\n".join(values)


def score_to_confidence(score):
    """
    Sayısal güven puanını metin seviyesine çevirir.
    """

    if score >= 80:
        return "high"

    if score >= 60:
        return "medium"

    return "low"


def evaluate_fingerprint(banner, fingerprint):
    """
    Tek fingerprint kaydını değerlendirir.

    match_mode='any':
        Kurallardan en az birinin eşleşmesi yeterlidir.

    match_mode='all':
        Geçerli kuralların tamamının eşleşmesi gerekir.

    Port, protokol ve Shodan modülü destekleyici
    kanıt olarak değerlendirilir.
    """

    banner_protocol = get_application_protocol(
        banner
    )

    expected_protocols = get_expected_protocols(
        fingerprint
    )

    protocol_match = (
        not expected_protocols
        or banner_protocol in expected_protocols
    )

    if banner_protocol and not protocol_match:
        return None

    valid_rules = []
    matched_rules = []

    for match_rule in fingerprint.get(
        "match_patterns",
        []
    ):
        if not isinstance(match_rule, dict):
            continue

        rule_type = str(
            match_rule.get("type", "")
        ).strip()

        expected_pattern = str(
            match_rule.get("pattern", "")
        ).strip()

        if not rule_type or not expected_pattern:
            continue

        valid_rules.append(
            match_rule
        )

        searchable_text = get_rule_searchable_text(
            banner,
            rule_type
        )

        if (
            expected_pattern.lower()
            in searchable_text.lower()
        ):
            matched_rules.append(
                match_rule
            )

    if not valid_rules:
        return None

    match_mode = str(
        fingerprint.get(
            "match_mode",
            "any"
        )
    ).strip().lower()

    if match_mode not in {
        "any",
        "all"
    }:
        match_mode = "any"

    if not matched_rules:
        return None

    if (
        match_mode == "all"
        and len(matched_rules) != len(valid_rules)
    ):
        return None

    strongest_rule = max(
        matched_rules,
        key=lambda rule: CONFIDENCE_SCORES.get(
            str(
                rule.get(
                    "confidence",
                    "low"
                )
            ).lower(),
            50
        )
    )

    score = CONFIDENCE_SCORES.get(
        str(
            strongest_rule.get(
                "confidence",
                "low"
            )
        ).lower(),
        50
    )

    expected_ports = get_expected_ports(
        fingerprint
    )

    observed_port = banner.get(
        "port"
    )

    port_match = (
        not expected_ports
        or observed_port in expected_ports
    )

    if expected_ports and not port_match:
        score -= 15

    if expected_protocols and not banner_protocol:
        score -= 10

    observed_module = get_shodan_module(
        banner
    )

    expected_modules = {
        str(module).strip().lower()
        for module in fingerprint.get(
            "observed_shodan_modules",
            []
        )
        if str(module).strip()
    }

    module_match = (
        not expected_modules
        or not observed_module
        or observed_module in expected_modules
    )

    if (
        expected_modules
        and observed_module
        and not module_match
    ):
        score -= 10

    score = max(
        0,
        min(score, 100)
    )

    return {
        "fingerprint": fingerprint,
        "score": score,
        "confidence": score_to_confidence(
            score
        ),
        "port_match": port_match,
        "protocol_match": protocol_match,
        "module_match": module_match,
        "matched_pattern": strongest_rule.get(
            "pattern",
            ""
        ),
        "matched_rule_count": len(
            matched_rules
        ),
        "required_rule_count": len(
            valid_rules
        ),
        "match_mode": match_mode
    }


def identify_device(banner, fingerprints):
    """
    Bütün fingerprintleri değerlendirir ve en yüksek
    puanlı cihaz eşleşmesini döndürür.
    """

    if not isinstance(banner, dict):
        raise TypeError(
            "Banner bir sözlük olmalıdır."
        )

    if not isinstance(fingerprints, list):
        raise TypeError(
            "Fingerprints bir liste olmalıdır."
        )

    evaluations = []

    for fingerprint in fingerprints:
        if not isinstance(fingerprint, dict):
            continue

        evaluation = evaluate_fingerprint(
            banner,
            fingerprint
        )

        if evaluation:
            evaluations.append(evaluation)

    observed_protocol = get_application_protocol(banner)

    if not evaluations:
        return {
            "matched": False,
            "observed_port": banner.get("port", ""),
            "observed_protocol": observed_protocol
        }

    best_match = max(
        evaluations,
        key=lambda item: item["score"]
    )

    fingerprint = best_match["fingerprint"]
    product = str(banner.get("product") or "").strip()
    version = str(banner.get("version") or "").strip()
    model = str(banner.get("model") or product).strip()

    return {
        "matched": True,
        "fingerprint_id": fingerprint.get("id"),
        "fingerprint_name": fingerprint.get("name", ""),
        "vendor": fingerprint.get("vendor"),
        "device_type": fingerprint.get("device_type"),
        "service": fingerprint.get("service", ""),
        "confidence": best_match["confidence"],
        "confidence_score": best_match["score"],
        "matched_pattern": best_match["matched_pattern"],
        "port_match": best_match["port_match"],
        "protocol_match": best_match["protocol_match"],
        "module_match": best_match["module_match"],
        "observed_port": banner.get("port", ""),
        "observed_protocol": observed_protocol,
        "shodan_module": get_shodan_module(banner),
        "product": product,
        "model": model,
        "version": version
    }