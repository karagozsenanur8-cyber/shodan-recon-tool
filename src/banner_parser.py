import json
from pathlib import Path


def load_fingerprints(file_path):
    """
    fingerprints.json dosyasını okur
    ve fingerprint listesini döndürür.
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

def identify_device(banner, fingerprints):
    """
    Bir banner bilgisini fingerprint kurallarıyla karşılaştırır.
    Eşleşen cihazın bilgilerini döndürür.
    """

    for fingerprint in fingerprints:
        port_matches = banner.get("port") == fingerprint.get("port")

        protocol_matches = (
            banner.get("protocol", "").lower()
            == fingerprint.get("protocol", "").lower()
        )

        if not port_matches or not protocol_matches:
            continue

        for match_rule in fingerprint.get("match_patterns", []):
            rule_type = match_rule.get("type")
            expected_pattern = match_rule.get("pattern", "")

            banner_value = banner.get(rule_type, "")

            if expected_pattern.lower() in banner_value.lower():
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

