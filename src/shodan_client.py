from collections import Counter
from ipaddress import ip_address
import os
from urllib.parse import quote

import requests
from dotenv import load_dotenv

from src.banner_parser import identify_device
from src.paths import application_path


SHODAN_API_INFO_URL = "https://api.shodan.io/api-info"
SHODAN_HOST_COUNT_URL = "https://api.shodan.io/shodan/host/count"
SHODAN_HOST_SEARCH_URL = "https://api.shodan.io/shodan/host/search"
SHODAN_HOST_URL = "https://api.shodan.io/shodan/host"


def load_api_key():
    """API anahtarını .env dosyasından okur."""

    load_dotenv(
    dotenv_path=application_path(
        ".env"
    )
)

    api_key = os.getenv("SHODAN_API_KEY", "").strip()

    if not api_key:
        raise RuntimeError(
            "SHODAN_API_KEY .env dosyasında bulunamadı."
        )

    return api_key


def get_api_info(api_key):
    """Shodan plan ve kredi bilgilerini getirir."""

    try:
        response = requests.get(
            SHODAN_API_INFO_URL,
            params={"key": api_key},
            timeout=10
        )
    except requests.RequestException:
        raise RuntimeError(
            "Shodan API bağlantısı kurulamadı."
        ) from None

    if response.status_code in (401, 403):
        raise RuntimeError(
            "Shodan API anahtarı geçersiz veya yetkisiz."
        )

    if response.status_code != 200:
        raise RuntimeError(
            "Shodan API isteği başarısız oldu. "
            f"HTTP durum kodu: {response.status_code}"
        )

    try:
        result = response.json()
    except ValueError:
        raise RuntimeError(
            "Shodan geçerli JSON döndürmedi."
        ) from None

    if not isinstance(result, dict):
        raise RuntimeError(
            "Shodan API bilgisi geçerli bir nesne değil."
        )

    return result


def count_hosts(api_key, query):
    """
    Sorguya uyan toplam kayıt sayısını getirir.
    Ayrıntılı cihaz kayıtlarını indirmez.
    """

    clean_query = _validate_query(query)

    try:
        response = requests.get(
            SHODAN_HOST_COUNT_URL,
            params={
                "key": api_key,
                "query": clean_query
            },
            timeout=10
        )
    except requests.RequestException:
        raise RuntimeError(
            "Shodan count isteği gönderilemedi."
        ) from None

    if response.status_code in (401, 403):
        raise RuntimeError(
            "Hesap bu Shodan count sorgusunu çalıştırmaya "
            "yetkili değil."
        )

    if response.status_code == 429:
        raise RuntimeError(
            "Shodan istek sınırına ulaşıldı. Daha sonra tekrar deneyin."
        )

    if response.status_code != 200:
        raise RuntimeError(
            "Shodan count isteği başarısız oldu. "
            f"HTTP durum kodu: {response.status_code}"
        )

    try:
        result = response.json()
    except ValueError:
        raise RuntimeError(
            "Shodan geçerli JSON döndürmedi."
        ) from None

    if not isinstance(result, dict) or "total" not in result:
        raise RuntimeError(
            "Shodan cevabında 'total' alanı bulunamadı."
        )

    return result["total"]


def search_hosts(api_key, query, page=1):
    """Bir Shodan arama sorgusunun seçilen sayfasını getirir."""

    clean_query = _validate_query(query)

    if not isinstance(page, int) or isinstance(page, bool):
        raise TypeError("Sayfa numarası tam sayı olmalıdır.")

    if page < 1:
        raise ValueError("Sayfa numarası en az 1 olmalıdır.")

    try:
        response = requests.get(
            SHODAN_HOST_SEARCH_URL,
            params={
                "key": api_key,
                "query": clean_query,
                "page": page,
                "minify": "true"
            },
            timeout=20
        )
    except requests.RequestException:
        raise RuntimeError(
            "Shodan search isteği gönderilemedi."
        ) from None

    if response.status_code in (401, 403):
        raise RuntimeError(
            "Shodan hesabı bu ayrıntılı aramayı çalıştırmaya "
            "yetkili değil."
        )

    if response.status_code == 429:
        raise RuntimeError(
            "Shodan istek sınırına ulaşıldı. Daha sonra tekrar deneyin."
        )

    if response.status_code != 200:
        raise RuntimeError(
            "Shodan search isteği başarısız oldu. "
            f"HTTP durum kodu: {response.status_code}"
        )

    try:
        result = response.json()
    except ValueError:
        raise RuntimeError(
            "Shodan geçerli JSON döndürmedi."
        ) from None

    if not isinstance(result, dict):
        raise RuntimeError("Shodan search cevabı geçerli değil.")

    matches = result.get("matches")

    if not isinstance(matches, list):
        raise RuntimeError(
            "Shodan cevabında geçerli 'matches' listesi bulunamadı."
        )

    return {
        "total": result.get("total", 0),
        "page": page,
        "matches": matches
    }


def get_host_information(api_key, ip_value):
    """
    Global public IP için Shodan'ın daha önce topladığı host kaydını getirir.

    Hedef cihaza doğrudan bağlanmaz ve aktif tarama başlatmaz.
    Shodan'da kayıt yoksa ``visible`` değeri False olan bir sonuç döndürür.
    """

    public_ip = _validate_public_ip(ip_value)
    encoded_ip = quote(public_ip, safe=":")
    request_url = f"{SHODAN_HOST_URL}/{encoded_ip}"

    try:
        response = requests.get(
            request_url,
            params={
                "key": api_key,
                "history": "false",
                "minify": "false"
            },
            timeout=20
        )
    except requests.RequestException:
        raise RuntimeError(
            "Shodan host isteği gönderilemedi."
        ) from None

    if response.status_code in (401, 403):
        raise RuntimeError(
            "Shodan API anahtarı geçersiz veya host sorgusuna yetkisiz."
        )

    if response.status_code == 404:
        return {
            "visible": False,
            "ip": public_ip,
            "ports": [],
            "hostnames": [],
            "organization": "",
            "last_update": "",
            "data": []
        }

    if response.status_code == 429:
        raise RuntimeError(
            "Shodan istek sınırına ulaşıldı. Daha sonra tekrar deneyin."
        )

    if response.status_code != 200:
        raise RuntimeError(
            "Shodan host isteği başarısız oldu. "
            f"HTTP durum kodu: {response.status_code}"
        )

    try:
        result = response.json()
    except ValueError:
        raise RuntimeError(
            "Shodan host isteği geçerli JSON döndürmedi."
        ) from None

    if not isinstance(result, dict):
        raise RuntimeError("Shodan host cevabı geçerli bir nesne değil.")

    banners = result.get("data", [])

    if not isinstance(banners, list):
        raise RuntimeError(
            "Shodan host cevabında geçerli 'data' listesi bulunamadı."
        )

    ports = result.get("ports", [])
    hostnames = result.get("hostnames", [])

    return {
        "visible": True,
        "ip": str(result.get("ip_str") or public_ip),
        "ports": ports if isinstance(ports, list) else [],
        "hostnames": hostnames if isinstance(hostnames, list) else [],
        "organization": str(result.get("org") or ""),
        "last_update": str(result.get("last_update") or ""),
        "data": [banner for banner in banners if isinstance(banner, dict)]
    }


def analyze_matches(matches, fingerprints):
    """Shodan banner listesinin anonim özetini çıkarır."""

    module_counts = Counter()
    vendor_counts = Counter()
    product_known_count = 0
    raw_data_count = 0
    dahua_in_data_count = 0
    dahua_rtsp_in_data_count = 0
    recognized_count = 0

    for match in matches:
        if not isinstance(match, dict):
            continue

        shodan_metadata = match.get("_shodan", {})
        if not isinstance(shodan_metadata, dict):
            shodan_metadata = {}

        module = shodan_metadata.get("module", "bilinmiyor")
        module_counts[module] += 1

        if match.get("product"):
            product_known_count += 1

        raw_data = str(match.get("data") or "")
        if raw_data:
            raw_data_count += 1

        lower_data = raw_data.lower()
        if "dahua" in lower_data:
            dahua_in_data_count += 1
        if "dahuartsp" in lower_data:
            dahua_rtsp_in_data_count += 1

        device = identify_device(match, fingerprints)
        if device.get("matched"):
            recognized_count += 1
            vendor_counts[device.get("vendor", "bilinmiyor")] += 1

    return {
        "product_known_count": product_known_count,
        "raw_data_count": raw_data_count,
        "dahua_in_data_count": dahua_in_data_count,
        "dahua_rtsp_in_data_count": dahua_rtsp_in_data_count,
        "recognized_count": recognized_count,
        "module_counts": module_counts,
        "vendor_counts": vendor_counts
    }


def _validate_query(query):
    if not isinstance(query, str):
        raise TypeError("Query metin olmalıdır.")

    clean_query = query.strip()
    if not clean_query:
        raise ValueError("Query boş bırakılamaz.")

    return clean_query


def _validate_public_ip(ip_value):
    if not isinstance(ip_value, str):
        raise TypeError("IP adresi metin olmalıdır.")

    clean_ip = ip_value.strip()
    if not clean_ip:
        raise ValueError("IP adresi boş bırakılamaz.")

    try:
        parsed_ip = ip_address(clean_ip)
    except ValueError:
        raise ValueError(f"Geçersiz IP adresi: {clean_ip}") from None

    if not parsed_ip.is_global:
        raise ValueError(
            "Shodan host kontrolü yalnızca global public IP adresleriyle "
            "yapılabilir."
        )

    return str(parsed_ip)