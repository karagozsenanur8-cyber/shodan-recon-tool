import json
from pathlib import Path


def load_fingerprints(file_path):
    """
    Fingerprint JSON dosyasını yükler ve
    fingerprint listesini döndürür.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Fingerprint dosyası bulunamadı: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    if "fingerprints" not in data:
        raise ValueError(
            "JSON dosyasında 'fingerprints' alanı bulunamadı."
        )

    if not isinstance(data["fingerprints"], list):
        raise ValueError(
            "'fingerprints' alanı bir liste olmalıdır."
        )

    return data["fingerprints"]


def get_application_protocol(banner):
    """
    Banner içindeki uygulama protokolünü bulur
    ve Shodan modül adını temel protokole dönüştürür.
    """

    protocol = banner.get("protocol")

    if protocol:
        return str(protocol).strip().lower()

    shodan_metadata = banner.get(
        "_shodan",
        {}
    )

    if not isinstance(shodan_metadata, dict):
        return ""

    module = shodan_metadata.get("module")

    if not module:
        return ""

    normalized_module = str(
        module
    ).strip().lower()

    if normalized_module.startswith("rtsp"):
        return "rtsp"

    if normalized_module.startswith("http"):
        return "http"

    return normalized_module


def identify_device(banner, fingerprints):
    """
    Banner verisini fingerprint kurallarıyla karşılaştırır.
    Eşleşen cihazın bilgilerini döndürür.
    """

    banner_protocol = get_application_protocol(banner)

    for fingerprint in fingerprints:
        port_matches = (
            banner.get("port") == fingerprint.get("port")
        )

        fingerprint_protocol = str(
            fingerprint.get("protocol", "")
        ).lower()

        protocol_matches = (
            banner_protocol == fingerprint_protocol
        )

        if not port_matches or not protocol_matches:
            continue

        for match_rule in fingerprint.get("match_patterns", []):
            rule_type = match_rule.get("type")
            expected_pattern = str(
                match_rule.get("pattern", "")
            )

            structured_value = banner.get(rule_type, "")
            raw_data = banner.get("data", "")

            searchable_text = (
                f"{structured_value or ''}\n"
                f"{raw_data or ''}"
            )

            if expected_pattern.lower() in searchable_text.lower():
                return {
                    "matched": True,
                    "fingerprint_id": fingerprint.get("id"),
                    "vendor": fingerprint.get("vendor"),
                    "device_type": fingerprint.get("device_type"),
                    "confidence": match_rule.get("confidence")
                }

    return {
        "matched": False
    }