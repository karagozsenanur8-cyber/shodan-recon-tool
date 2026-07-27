def build_base_query(vendor, port=None):
    """
    Vendor ve isteğe bağlı port bilgisinden
    temel bir Shodan sorgusu üretir.
    """

    if not isinstance(vendor, str):
        raise TypeError(
            "Vendor metin olarak verilmelidir."
        )

    clean_vendor = vendor.strip()

    if not clean_vendor:
        raise ValueError(
            "Vendor boş bırakılamaz."
        )

    if ":" in clean_vendor:
        raise ValueError(
            "Vendor alanında Shodan filtresi kullanılamaz."
        )

    query_parts = [
        f'"{clean_vendor}"'
    ]

    if port is not None:
        if not isinstance(port, int):
            raise TypeError(
                "Port tam sayı olmalıdır."
            )

        if port < 1 or port > 65535:
            raise ValueError(
                "Port 1 ile 65535 arasında olmalıdır."
            )

        query_parts.append(
            f"port:{port}"
        )

    return " ".join(query_parts)

def granularize_by_countries(vendor, countries, port=None):
    """
    Temel sorguyu ISO alpha-2 ülke kodlarına göre
    ayrı Shodan sorgularına böler.
    """

    if not isinstance(countries, list):
        raise TypeError(
            "Countries bir liste olmalıdır."
        )

    if not countries:
        raise ValueError(
            "En az bir ülke kodu verilmelidir."
        )

    base_query = build_base_query(
        vendor,
        port
    )

    queries = []
    used_countries = set()

    for country in countries:
        if not isinstance(country, str):
            raise TypeError(
                "Ülke kodları metin olmalıdır."
            )

        clean_country = country.strip().upper()

        if (
            len(clean_country) != 2
            or not clean_country.isalpha()
        ):
            raise ValueError(
                f"Geçersiz ülke kodu: {country}"
            )

        if clean_country in used_countries:
            continue

        used_countries.add(clean_country)

        queries.append(
            f"{base_query} country:{clean_country}"
        )

    return queries

def granularize_by_ports(vendor, ports):
    """
    Vendor sorgusunu farklı portlara göre
    ayrı Shodan sorgularına böler.
    """

    if not isinstance(ports, list):
        raise TypeError(
            "Ports bir liste olmalıdır."
        )

    if not ports:
        raise ValueError(
            "En az bir port verilmelidir."
        )

    queries = []
    used_ports = set()

    for port in ports:
        if not isinstance(port, int):
            raise TypeError(
                "Port değerleri tam sayı olmalıdır."
            )

        if port < 1 or port > 65535:
            raise ValueError(
                f"Geçersiz port: {port}"
            )

        if port in used_ports:
            continue

        used_ports.add(port)

        queries.append(
            build_base_query(
                vendor,
                port
            )
        )

    return queries