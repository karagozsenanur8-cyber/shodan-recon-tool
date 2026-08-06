import json
from copy import deepcopy
from pathlib import Path


SUPPORTED_SCHEMA_VERSION = "1.0"

EXPECTED_FILE_TYPE = (
    "shodan_camera_fingerprints"
)

SUPPORTED_PROTOCOLS = {
    "http",
    "https",
    "rtsp",
    "ftp",
    "ssh",
    "telnet",
    "tcp",
    "udp"
}

SUPPORTED_TERM_MODES = {
    "any",
    "all"
}

SUPPORTED_OPERATORS = {
    "contains",
    "equals"
}

SUPPORTED_FIELDS = {
    "data",
    "product",
    "version",
    "title",
    "server_header",
    "auth_realm",
    "http.server",
    "http.title",
    "http.html",
    "ssl.cert.subject.cn",
    "ssl.cert.issuer.cn"
}


def _require_dictionary(value, field_name):
    """
    Değerin sözlük olduğunu doğrular.
    """

    if not isinstance(value, dict):
        raise ValueError(
            f"'{field_name}' alanı bir nesne "
            "olmalıdır."
        )

    return value


def _require_list(value, field_name):
    """
    Değerin liste olduğunu doğrular.
    """

    if not isinstance(value, list):
        raise ValueError(
            f"'{field_name}' alanı bir liste "
            "olmalıdır."
        )

    return value


def _require_text(
    value,
    field_name,
    allow_empty=False
):
    """
    Metin alanını doğrular ve çevresindeki
    gereksiz boşlukları kaldırır.
    """

    if not isinstance(value, str):
        raise ValueError(
            f"'{field_name}' alanı metin "
            "olmalıdır."
        )

    clean_value = value.strip()

    if not allow_empty and not clean_value:
        raise ValueError(
            f"'{field_name}' alanı boş "
            "bırakılamaz."
        )

    return clean_value


def _require_boolean(value, field_name):
    """
    Boolean alanını doğrular.
    """

    if not isinstance(value, bool):
        raise ValueError(
            f"'{field_name}' alanı true veya "
            "false olmalıdır."
        )

    return value


def _require_integer(
    value,
    field_name,
    minimum=None,
    maximum=None
):
    """
    Tam sayı alanını ve isteğe bağlı sınırlarını
    doğrular.
    """

    if (
        not isinstance(value, int)
        or isinstance(value, bool)
    ):
        raise ValueError(
            f"'{field_name}' alanı tam sayı "
            "olmalıdır."
        )

    if (
        minimum is not None
        and value < minimum
    ):
        raise ValueError(
            f"'{field_name}' alanı en az "
            f"{minimum} olmalıdır."
        )

    if (
        maximum is not None
        and value > maximum
    ):
        raise ValueError(
            f"'{field_name}' alanı en fazla "
            f"{maximum} olmalıdır."
        )

    return value


def _normalize_unique_text_list(
    values,
    field_name,
    allow_empty=False,
    lowercase=False
):
    """
    Metin listesini doğrular, temizler ve
    yinelenen değerleri kaldırır.
    """

    _require_list(
        values,
        field_name
    )

    if not values and not allow_empty:
        raise ValueError(
            f"'{field_name}' alanında en az "
            "bir değer bulunmalıdır."
        )

    normalized_values = []
    used_values = set()

    for index, value in enumerate(values):
        clean_value = _require_text(
            value,
            f"{field_name}[{index}]"
        )

        if lowercase:
            clean_value = (
                clean_value.lower()
            )

        duplicate_key = (
            clean_value.casefold()
        )

        if duplicate_key in used_values:
            continue

        used_values.add(
            duplicate_key
        )

        normalized_values.append(
            clean_value
        )

    if (
        not normalized_values
        and not allow_empty
    ):
        raise ValueError(
            f"'{field_name}' alanında en az "
            "bir geçerli değer bulunmalıdır."
        )

    return normalized_values


def _normalize_ports(
    ports,
    fingerprint_id
):
    """
    Fingerprint port listesini doğrular.
    """

    field_name = (
        f"{fingerprint_id}.service.ports"
    )

    _require_list(
        ports,
        field_name
    )

    if not ports:
        raise ValueError(
            f"'{field_name}' alanında en az "
            "bir port bulunmalıdır."
        )

    normalized_ports = []
    used_ports = set()

    for index, port in enumerate(ports):
        clean_port = _require_integer(
            port,
            f"{field_name}[{index}]",
            minimum=1,
            maximum=65535
        )

        if clean_port in used_ports:
            continue

        used_ports.add(
            clean_port
        )

        normalized_ports.append(
            clean_port
        )

    return normalized_ports


def _normalize_discovery(
    discovery,
    fingerprint_id
):
    """
    Shodan keşif ayarlarını doğrular.
    """

    field_name = (
        f"{fingerprint_id}.discovery"
    )

    discovery = _require_dictionary(
        discovery,
        field_name
    )

    terms = _normalize_unique_text_list(
        discovery.get("terms"),
        f"{field_name}.terms"
    )

    term_mode = _require_text(
        discovery.get(
            "term_mode",
            "any"
        ),
        f"{field_name}.term_mode"
    ).lower()

    if term_mode not in (
        SUPPORTED_TERM_MODES
    ):
        supported_text = ", ".join(
            sorted(
                SUPPORTED_TERM_MODES
            )
        )

        raise ValueError(
            f"'{field_name}.term_mode' "
            f"desteklenmiyor: {term_mode}. "
            f"Desteklenen değerler: "
            f"{supported_text}"
        )

    return {
        "terms": terms,
        "term_mode": term_mode
    }


def _normalize_match_rule(
    rule,
    fingerprint_id,
    rule_index
):
    """
    Tek bir eşleşme kuralını doğrular.
    """

    base_name = (
        f"{fingerprint_id}."
        f"match_rules[{rule_index}]"
    )

    rule = _require_dictionary(
        rule,
        base_name
    )

    rule_id = _require_text(
        rule.get("id"),
        f"{base_name}.id"
    )

    description = _require_text(
        rule.get(
            "description",
            ""
        ),
        f"{base_name}.description",
        allow_empty=True
    )

    fields = _normalize_unique_text_list(
        rule.get("fields"),
        f"{base_name}.fields",
        lowercase=True
    )

    unsupported_fields = [
        field
        for field in fields
        if field not in SUPPORTED_FIELDS
    ]

    if unsupported_fields:
        unsupported_text = ", ".join(
            unsupported_fields
        )

        raise ValueError(
            f"'{base_name}.fields' içinde "
            "desteklenmeyen alanlar var: "
            f"{unsupported_text}"
        )

    operator = _require_text(
        rule.get("operator"),
        f"{base_name}.operator"
    ).lower()

    if operator not in (
        SUPPORTED_OPERATORS
    ):
        supported_text = ", ".join(
            sorted(
                SUPPORTED_OPERATORS
            )
        )

        raise ValueError(
            f"'{base_name}.operator' "
            f"desteklenmiyor: {operator}. "
            f"Desteklenen değerler: "
            f"{supported_text}"
        )

    value = _require_text(
        rule.get("value"),
        f"{base_name}.value"
    )

    case_sensitive = _require_boolean(
        rule.get(
            "case_sensitive",
            False
        ),
        f"{base_name}.case_sensitive"
    )

    score = _require_integer(
        rule.get("score"),
        f"{base_name}.score",
        minimum=1,
        maximum=100
    )

    return {
        "id": rule_id,
        "description": description,
        "fields": fields,
        "operator": operator,
        "value": value,
        "case_sensitive": (
            case_sensitive
        ),
        "score": score
    }


def _normalize_match_rules(
    rules,
    fingerprint_id
):
    """
    Fingerprint eşleşme kurallarını doğrular.
    """

    field_name = (
        f"{fingerprint_id}.match_rules"
    )

    _require_list(
        rules,
        field_name
    )

    if not rules:
        raise ValueError(
            f"'{field_name}' alanında en az "
            "bir kural bulunmalıdır."
        )

    normalized_rules = []
    used_rule_ids = set()

    for index, rule in enumerate(rules):
        normalized_rule = (
            _normalize_match_rule(
                rule,
                fingerprint_id,
                index
            )
        )

        rule_id = normalized_rule[
            "id"
        ]

        duplicate_key = (
            rule_id.casefold()
        )

        if duplicate_key in used_rule_ids:
            raise ValueError(
                f"'{fingerprint_id}' "
                "fingerprint kaydında yinelenen "
                f"kural kimliği var: {rule_id}"
            )

        used_rule_ids.add(
            duplicate_key
        )

        normalized_rules.append(
            normalized_rule
        )

    return normalized_rules


def _normalize_match_policy(
    policy,
    fingerprint_id,
    rules
):
    """
    Eşleşme skoru ve zorunlu kuralları doğrular.
    """

    field_name = (
        f"{fingerprint_id}.match_policy"
    )

    policy = _require_dictionary(
        policy,
        field_name
    )

    minimum_score = _require_integer(
        policy.get("minimum_score"),
        f"{field_name}.minimum_score",
        minimum=1,
        maximum=100
    )

    required_rule_ids = (
        _normalize_unique_text_list(
            policy.get(
                "required_rule_ids",
                []
            ),
            (
                f"{field_name}."
                "required_rule_ids"
            ),
            allow_empty=True
        )
    )

    known_rule_ids = {
        rule["id"].casefold():
        rule["id"]
        for rule in rules
    }

    for required_rule_id in (
        required_rule_ids
    ):
        if (
            required_rule_id.casefold()
            not in known_rule_ids
        ):
            raise ValueError(
                f"'{fingerprint_id}' "
                "fingerprint kaydındaki zorunlu "
                f"kural tanımlı değil: "
                f"{required_rule_id}"
            )

    maximum_score = sum(
        rule["score"]
        for rule in rules
    )

    if minimum_score > maximum_score:
        raise ValueError(
            f"'{fingerprint_id}' fingerprint "
            f"kaydında minimum_score "
            f"{minimum_score}, ulaşılabilecek "
            f"toplam skor {maximum_score} "
            "değerinden büyüktür."
        )

    return {
        "minimum_score": minimum_score,
        "required_rule_ids": (
            required_rule_ids
        )
    }


def _normalize_fingerprint(
    fingerprint,
    index
):
    """
    Tek bir fingerprint kaydını doğrular
    ve normalize eder.
    """

    base_name = (
        f"fingerprints[{index}]"
    )

    fingerprint = _require_dictionary(
        fingerprint,
        base_name
    )

    fingerprint_id = _require_text(
        fingerprint.get("id"),
        f"{base_name}.id"
    )

    enabled = _require_boolean(
        fingerprint.get(
            "enabled",
            True
        ),
        f"{fingerprint_id}.enabled"
    )

    vendor = _require_text(
        fingerprint.get("vendor"),
        f"{fingerprint_id}.vendor"
    )

    product_family = _require_text(
        fingerprint.get(
            "product_family",
            ""
        ),
        (
            f"{fingerprint_id}."
            "product_family"
        ),
        allow_empty=True
    )

    model = _require_text(
        fingerprint.get(
            "model",
            ""
        ),
        f"{fingerprint_id}.model",
        allow_empty=True
    )

    device_type = _require_text(
        fingerprint.get(
            "device_type",
            "IP Camera"
        ),
        f"{fingerprint_id}.device_type"
    )

    service = _require_dictionary(
        fingerprint.get("service"),
        f"{fingerprint_id}.service"
    )

    protocol = _require_text(
        service.get("protocol"),
        (
            f"{fingerprint_id}."
            "service.protocol"
        )
    ).lower()

    if protocol not in SUPPORTED_PROTOCOLS:
        supported_text = ", ".join(
            sorted(
                SUPPORTED_PROTOCOLS
            )
        )

        raise ValueError(
            f"'{fingerprint_id}.service."
            f"protocol' desteklenmiyor: "
            f"{protocol}. Desteklenen "
            f"protokoller: {supported_text}"
        )

    ports = _normalize_ports(
        service.get("ports"),
        fingerprint_id
    )

    shodan_modules = (
        _normalize_unique_text_list(
            service.get(
                "shodan_modules",
                []
            ),
            (
                f"{fingerprint_id}.service."
                "shodan_modules"
            ),
            allow_empty=True,
            lowercase=True
        )
    )

    discovery = _normalize_discovery(
        fingerprint.get("discovery"),
        fingerprint_id
    )

    match_rules = (
        _normalize_match_rules(
            fingerprint.get(
                "match_rules"
            ),
            fingerprint_id
        )
    )

    match_policy = (
        _normalize_match_policy(
            fingerprint.get(
                "match_policy"
            ),
            fingerprint_id,
            match_rules
        )
    )

    notes = _require_text(
        fingerprint.get(
            "notes",
            ""
        ),
        f"{fingerprint_id}.notes",
        allow_empty=True
    )

    reference_urls = (
        _normalize_unique_text_list(
            fingerprint.get(
                "reference_urls",
                []
            ),
            (
                f"{fingerprint_id}."
                "reference_urls"
            ),
            allow_empty=True
        )
    )

    return {
        "id": fingerprint_id,
        "enabled": enabled,
        "vendor": vendor,
        "product_family": (
            product_family
        ),
        "model": model,
        "device_type": device_type,
        "service": {
            "protocol": protocol,
            "ports": ports,
            "shodan_modules": (
                shodan_modules
            )
        },
        "discovery": discovery,
        "match_policy": (
            match_policy
        ),
        "match_rules": match_rules,
        "notes": notes,
        "reference_urls": (
            reference_urls
        )
    }


def validate_fingerprint_document(data):
    """
    Yüklenmiş fingerprint belgesinin tamamını
    doğrular ve normalize edilmiş kopyasını
    döndürür.
    """

    data = _require_dictionary(
        data,
        "document"
    )

    schema_version = _require_text(
        data.get("schema_version"),
        "schema_version"
    )

    if (
        schema_version
        != SUPPORTED_SCHEMA_VERSION
    ):
        raise ValueError(
            "Desteklenmeyen fingerprint "
            f"schema_version değeri: "
            f"{schema_version}. Desteklenen "
            f"sürüm: {SUPPORTED_SCHEMA_VERSION}"
        )

    file_type = _require_text(
        data.get("file_type"),
        "file_type"
    )

    if file_type != EXPECTED_FILE_TYPE:
        raise ValueError(
            "Geçersiz fingerprint file_type "
            f"değeri: {file_type}. Beklenen "
            f"değer: {EXPECTED_FILE_TYPE}"
        )

    organization = _require_text(
        data.get(
            "organization",
            ""
        ),
        "organization",
        allow_empty=True
    )

    description = _require_text(
        data.get(
            "description",
            ""
        ),
        "description",
        allow_empty=True
    )

    fingerprints = _require_list(
        data.get("fingerprints"),
        "fingerprints"
    )

    if not fingerprints:
        raise ValueError(
            "'fingerprints' alanında en az "
            "bir fingerprint bulunmalıdır."
        )

    normalized_fingerprints = []
    used_fingerprint_ids = set()

    for index, fingerprint in enumerate(
        fingerprints
    ):
        normalized_fingerprint = (
            _normalize_fingerprint(
                fingerprint,
                index
            )
        )

        fingerprint_id = (
            normalized_fingerprint["id"]
        )

        duplicate_key = (
            fingerprint_id.casefold()
        )

        if (
            duplicate_key
            in used_fingerprint_ids
        ):
            raise ValueError(
                "Yinelenen fingerprint kimliği "
                f"bulundu: {fingerprint_id}"
            )

        used_fingerprint_ids.add(
            duplicate_key
        )

        normalized_fingerprints.append(
            normalized_fingerprint
        )

    return {
        "schema_version": schema_version,
        "file_type": file_type,
        "organization": organization,
        "description": description,
        "fingerprints": (
            normalized_fingerprints
        )
    }


def load_fingerprint_document(file_path):
    """
    Fingerprint JSON dosyasını yükler,
    doğrular ve normalize edilmiş belgeyi
    döndürür.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            "Fingerprint dosyası "
            f"bulunamadı: {path}"
        )

    if not path.is_file():
        raise ValueError(
            "Fingerprint yolu bir dosyayı "
            f"göstermelidir: {path}"
        )

    try:
        with path.open(
            "r",
            encoding="utf-8"
        ) as file:
            data = json.load(file)

    except json.JSONDecodeError as error:
        raise ValueError(
            "Fingerprint dosyası geçerli JSON "
            f"değil. Satır {error.lineno}, "
            f"sütun {error.colno}: "
            f"{error.msg}"
        ) from None

    return validate_fingerprint_document(
        deepcopy(data)
    )