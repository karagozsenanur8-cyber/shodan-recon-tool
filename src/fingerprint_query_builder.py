def _normalize_countries(countries):
    """
    Ülke kodlarını doğrular, büyük harfe
    dönüştürür ve tekrarları kaldırır.

    Boş liste verilirse ülke filtresi
    kullanılmaz.
    """

    if countries is None:
        return []

    if not isinstance(countries, list):
        raise TypeError(
            "Countries bir liste olmalıdır."
        )

    normalized_countries = []
    used_countries = set()

    for index, country in enumerate(
        countries
    ):
        if not isinstance(country, str):
            raise TypeError(
                "Ülke kodları metin "
                "olmalıdır."
            )

        clean_country = (
            country.strip().upper()
        )

        if (
            len(clean_country) != 2
            or not clean_country.isalpha()
        ):
            raise ValueError(
                "Geçersiz ülke kodu: "
                f"{country}"
            )

        if clean_country in used_countries:
            continue

        used_countries.add(
            clean_country
        )

        normalized_countries.append(
            clean_country
        )

    return normalized_countries


def _validate_discovery_term(term):
    """
    Shodan sorgusunda kullanılacak keşif
    string'inin güvenli olduğunu doğrular.

    String her zaman çift tırnak içine
    alınacağı için kullanıcının string içine
    yeni sorgu parçaları eklemesine izin
    verilmez.
    """

    if not isinstance(term, str):
        raise TypeError(
            "Discovery term metin "
            "olmalıdır."
        )

    clean_term = term.strip()

    if not clean_term:
        raise ValueError(
            "Discovery term boş "
            "bırakılamaz."
        )

    if '"' in clean_term:
        raise ValueError(
            "Discovery term çift tırnak "
            "karakteri içeremez: "
            f"{clean_term}"
        )

    if "\r" in clean_term:
        raise ValueError(
            "Discovery term satır sonu "
            "karakteri içeremez."
        )

    if "\n" in clean_term:
        raise ValueError(
            "Discovery term satır sonu "
            "karakteri içeremez."
        )

    return clean_term


def _quote_term(term):
    """
    Keşif string'ini Shodan exact phrase
    biçimine dönüştürür.
    """

    clean_term = (
        _validate_discovery_term(term)
    )

    return f'"{clean_term}"'


def _build_query(
    port,
    terms,
    country=None
):
    """
    Tek bir port, string grubu ve isteğe bağlı
    ülke kodundan Shodan sorgusu üretir.
    """

    if (
        not isinstance(port, int)
        or isinstance(port, bool)
    ):
        raise TypeError(
            "Port tam sayı olmalıdır."
        )

    if port < 1 or port > 65535:
        raise ValueError(
            "Port 1 ile 65535 arasında "
            "olmalıdır."
        )

    if not isinstance(terms, list):
        raise TypeError(
            "Terms bir liste olmalıdır."
        )

    if not terms:
        raise ValueError(
            "En az bir discovery term "
            "bulunmalıdır."
        )

    query_parts = [
        f"port:{port}"
    ]

    for term in terms:
        query_parts.append(
            _quote_term(term)
        )

    if country is not None:
        query_parts.append(
            f"country:{country}"
        )

    return " ".join(query_parts)


def _create_query_entry(
    fingerprint,
    port,
    terms,
    country
):
    """
    Sorgunun kendisini ve hangi fingerprint
    tarafından üretildiğini birlikte saklar.
    """

    query = _build_query(
        port=port,
        terms=terms,
        country=country
    )

    return {
        "query": query,
        "fingerprint_ids": [
            fingerprint["id"]
        ],
        "vendor": (
            fingerprint["vendor"]
        ),
        "model": (
            fingerprint.get(
                "model",
                ""
            )
        ),
        "device_type": (
            fingerprint.get(
                "device_type",
                ""
            )
        ),
        "protocol": (
            fingerprint["service"][
                "protocol"
            ]
        ),
        "port": port,
        "country": country or "",
        "discovery_terms": list(
            terms
        )
    }


def _merge_duplicate_entries(entries):
    """
    Aynı Shodan sorgusunu birden fazla
    fingerprint üretmişse sorguyu tekilleştirir.

    Sorgu bir kez çalıştırılır ancak sorguya
    bağlı bütün fingerprint kimlikleri korunur.
    """

    merged_entries = []
    entry_by_query = {}

    for entry in entries:
        query = entry["query"]

        if query not in entry_by_query:
            copied_entry = {
                key: (
                    list(value)
                    if isinstance(value, list)
                    else value
                )
                for key, value in (
                    entry.items()
                )
            }

            entry_by_query[query] = (
                copied_entry
            )

            merged_entries.append(
                copied_entry
            )

            continue

        existing_entry = (
            entry_by_query[query]
        )

        for fingerprint_id in entry[
            "fingerprint_ids"
        ]:
            if fingerprint_id not in (
                existing_entry[
                    "fingerprint_ids"
                ]
            ):
                existing_entry[
                    "fingerprint_ids"
                ].append(
                    fingerprint_id
                )

    return merged_entries


def build_fingerprint_query_plan(
    fingerprint_document,
    countries=None
):
    """
    Doğrulanmış fingerprint belgesinden
    Shodan sorgu planı üretir.

    term_mode=any:
        Her string ayrı sorgulanır.

    term_mode=all:
        Bütün stringler aynı sorguda aranır.

    Devre dışı fingerprintler için sorgu
    üretilmez.
    """

    if not isinstance(
        fingerprint_document,
        dict
    ):
        raise TypeError(
            "Fingerprint document bir "
            "nesne olmalıdır."
        )

    fingerprints = (
        fingerprint_document.get(
            "fingerprints"
        )
    )

    if not isinstance(
        fingerprints,
        list
    ):
        raise ValueError(
            "Fingerprint document içinde "
            "geçerli fingerprints listesi "
            "bulunamadı."
        )

    normalized_countries = (
        _normalize_countries(
            countries
        )
    )

    country_values = (
        normalized_countries
        if normalized_countries
        else [None]
    )

    entries = []
    enabled_fingerprint_count = 0

    for fingerprint in fingerprints:
        if not isinstance(
            fingerprint,
            dict
        ):
            raise ValueError(
                "Fingerprint kayıtları "
                "nesne olmalıdır."
            )

        if not fingerprint.get(
            "enabled",
            True
        ):
            continue

        enabled_fingerprint_count += 1

        service = fingerprint.get(
            "service",
            {}
        )

        ports = service.get(
            "ports",
            []
        )

        discovery = fingerprint.get(
            "discovery",
            {}
        )

        terms = discovery.get(
            "terms",
            []
        )

        term_mode = discovery.get(
            "term_mode",
            "any"
        )

        if term_mode == "any":
            term_groups = [
                [term]
                for term in terms
            ]

        elif term_mode == "all":
            term_groups = [
                list(terms)
            ]

        else:
            raise ValueError(
                "Desteklenmeyen term_mode "
                f"değeri: {term_mode}"
            )

        for port in ports:
            for country in country_values:
                for term_group in (
                    term_groups
                ):
                    entry = (
                        _create_query_entry(
                            fingerprint=(
                                fingerprint
                            ),
                            port=port,
                            terms=(
                                term_group
                            ),
                            country=country
                        )
                    )

                    entries.append(
                        entry
                    )

    unique_entries = (
        _merge_duplicate_entries(
            entries
        )
    )

    return {
        "organization": (
            fingerprint_document.get(
                "organization",
                ""
            )
        ),
        "total_fingerprint_count": len(
            fingerprints
        ),
        "enabled_fingerprint_count": (
            enabled_fingerprint_count
        ),
        "disabled_fingerprint_count": (
            len(fingerprints)
            - enabled_fingerprint_count
        ),
        "countries": (
            normalized_countries
        ),
        "generated_query_count": len(
            entries
        ),
        "unique_query_count": len(
            unique_entries
        ),
        "queries": unique_entries
    }