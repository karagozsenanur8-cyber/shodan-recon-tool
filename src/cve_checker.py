import json
from pathlib import Path


def load_cves(file_path):
    """
    CVE JSON dosyasını yükler ve CVE listesini döndürür.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"CVE veri tabanı bulunamadı: {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    if "cves" not in data:
        raise ValueError(
            "JSON dosyasında 'cves' alanı bulunamadı."
        )

    if not isinstance(data["cves"], list):
        raise ValueError(
            "'cves' alanı bir liste olmalıdır."
        )

    required_fields = {
        "id",
        "vendor",
        "severity",
        "cvss_score",
        "description",
        "source_url"
    }

    for index, cve in enumerate(data["cves"]):
        if not isinstance(cve, dict):
            raise ValueError(
                f"{index}. CVE kaydı bir nesne olmalıdır."
            )

        missing_fields = required_fields - cve.keys()

        if missing_fields:
            missing_text = ", ".join(sorted(missing_fields))

            raise ValueError(
                f"{cve.get('id', index)} kaydında eksik alanlar: "
                f"{missing_text}"
            )

    return data["cves"]

def find_candidate_cves(device, cves):
    """
    Tanınmış cihazın vendor bilgisine göre
    incelenmesi gereken aday CVE kayıtlarını döndürür.

    Bu fonksiyon cihazın kesin olarak zafiyetli
    olduğunu iddia etmez.
    """

    if not device.get("matched"):
        return []

    device_vendor = str(
        device.get("vendor", "")
    ).strip().lower()

    if not device_vendor:
        return []

    candidates = []

    for cve in cves:
        cve_vendor = str(
            cve.get("vendor", "")
        ).strip().lower()

        if device_vendor == cve_vendor:
            candidate = cve.copy()

            candidate["match_status"] = "candidate"
            candidate["match_reason"] = (
                "Vendor eşleşti ancak model ve build "
                "bilgisi doğrulanmadı."
            )

            candidates.append(candidate)

    return candidates