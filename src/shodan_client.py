from collections import Counter
import os

import requests
from dotenv import load_dotenv

from src.banner_parser import (
    identify_device,
    load_fingerprints
)
from src.cve_checker import load_cves
from src.reporter import (
    build_report_rows,
    write_csv_report,
    write_summary_csv_report
)


SHODAN_API_INFO_URL = (
    "https://api.shodan.io/api-info"
)

SHODAN_HOST_COUNT_URL = (
    "https://api.shodan.io/shodan/host/count"
)

SHODAN_HOST_SEARCH_URL = (
    "https://api.shodan.io/shodan/host/search"
)


def load_api_key():
    """
    API anahtarını .env dosyasından okur.
    """

    load_dotenv()

    api_key = os.getenv(
        "SHODAN_API_KEY",
        ""
    ).strip()

    if not api_key:
        raise RuntimeError(
            "SHODAN_API_KEY .env dosyasında bulunamadı."
        )

    return api_key


def get_api_info(api_key):
    """
    Shodan API plan ve kredi bilgilerini getirir.
    """

    try:
        response = requests.get(
            SHODAN_API_INFO_URL,
            params={
                "key": api_key
            },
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
        return response.json()
    except ValueError:
        raise RuntimeError(
            "Shodan geçerli JSON döndürmedi."
        ) from None


def count_hosts(api_key, query):
    """
    Sorguya uyan toplam sonuç sayısını getirir.
    Cihaz kayıtlarını indirmez.
    """

    if not isinstance(query, str):
        raise TypeError(
            "Query metin olmalıdır."
        )

    clean_query = query.strip()

    if not clean_query:
        raise ValueError(
            "Query boş bırakılamaz."
        )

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
            "Hesap bu Shodan count sorgusunu "
            "çalıştırmaya yetkili değil."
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

    if "total" not in result:
        raise RuntimeError(
            "Shodan cevabında 'total' alanı bulunamadı."
        )

    return result["total"]


def search_hosts(api_key, query, page=1):
    """
    Shodan'dan istenen sayfadaki ayrıntılı
    sonuçları getirir.

    Her sayfa en fazla 100 kayıt içerir.

    Bu fonksiyon yalnızca Shodan veritabanını okur;
    hedef cihazlara doğrudan bağlantı kurmaz.
    """

    if not isinstance(query, str):
        raise TypeError(
            "Query metin olmalıdır."
        )

    clean_query = query.strip()

    if not clean_query:
        raise ValueError(
            "Query boş bırakılamaz."
        )

    if not isinstance(page, int):
        raise TypeError(
            "Sayfa numarası tam sayı olmalıdır."
        )

    if page < 1:
        raise ValueError(
            "Sayfa numarası en az 1 olmalıdır."
        )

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
            "Shodan hesabı bu ayrıntılı aramayı "
            "çalıştırmaya yetkili değil."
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

    matches = result.get("matches")

    if not isinstance(matches, list):
        raise RuntimeError(
            "Shodan cevabında geçerli 'matches' "
            "listesi bulunamadı."
        )

    return {
        "total": result.get("total", 0),
        "page": page,
        "matches": matches
    }


def analyze_matches(matches, fingerprints):
    """
    Shodan sonuçlarının anonim özetini çıkarır
    ve mevcut fingerprint'lerle tanınanları sayar.
    """

    module_counts = Counter()
    vendor_counts = Counter()

    product_known_count = 0
    raw_data_count = 0
    dahua_in_data_count = 0
    dahua_rtsp_in_data_count = 0
    recognized_count = 0

    for match in matches:
        shodan_metadata = match.get(
            "_shodan",
            {}
        )

        if not isinstance(shodan_metadata, dict):
            shodan_metadata = {}

        module = shodan_metadata.get(
            "module",
            "bilinmiyor"
        )

        module_counts[module] += 1

        product = match.get("product")

        if product:
            product_known_count += 1

        raw_data = str(
            match.get("data") or ""
        )

        if raw_data:
            raw_data_count += 1

        lower_data = raw_data.lower()

        if "dahua" in lower_data:
            dahua_in_data_count += 1

        if "dahuartsp" in lower_data:
            dahua_rtsp_in_data_count += 1

        device = identify_device(
            match,
            fingerprints
        )

        if device.get("matched"):
            recognized_count += 1

            vendor = device.get(
                "vendor",
                "bilinmiyor"
            )

            vendor_counts[vendor] += 1

    return {
        "product_known_count": product_known_count,
        "raw_data_count": raw_data_count,
        "dahua_in_data_count": dahua_in_data_count,
        "dahua_rtsp_in_data_count": (
            dahua_rtsp_in_data_count
        ),
        "recognized_count": recognized_count,
        "module_counts": module_counts,
        "vendor_counts": vendor_counts
    }


if __name__ == "__main__":
    key = load_api_key()
    api_info = get_api_info(key)

    print("Shodan bağlantısı başarılı.")

    print(
        "Plan:",
        api_info.get("plan", "bilinmiyor")
    )

    print(
        "Query kredisi:",
        api_info.get("query_credits", "bilinmiyor")
    )

    print(
        "Scan kredisi:",
        api_info.get("scan_credits", "bilinmiyor")
    )

    count_query = '"Dahua" port:554 country:TR'

    print("\nCount sorgusu:")
    print(count_query)

    total = count_hosts(
        key,
        count_query
    )

    print(
        "Eşleşen toplam kayıt:",
        total
    )

    search_query = count_query

    print("\nİlk ayrıntılı search sorgusu:")
    print(search_query)

    search_result = search_hosts(
        key,
        search_query
    )

    matches = search_result["matches"]

    fingerprints = load_fingerprints(
        "config/fingerprints.json"
    )

    cves = load_cves(
        "config/cve_database.json"
    )

    summary = analyze_matches(
        matches,
        fingerprints
    )

    report_rows = build_report_rows(
        matches=matches,
        fingerprints=fingerprints,
        cves=cves,
        query=search_query,
        shodan_total=search_result["total"]
    )

    report_path = write_csv_report(
        rows=report_rows,
        output_directory="output"
    )

    summary_report_path = write_summary_csv_report(
        rows=report_rows,
        output_directory="output"
    )

    print(
        "Shodan toplam eşleşme:",
        search_result["total"]
    )

    print(
        "Bu istekte gelen kayıt sayısı:",
        len(matches)
    )

    print("\nİlk 100 kaydın anonim özeti:")

    print(
        "Product bilgisi bulunan:",
        summary["product_known_count"]
    )

    print(
        "Ham data bulunan:",
        summary["raw_data_count"]
    )

    print(
        "Ham data içinde 'Dahua' geçen:",
        summary["dahua_in_data_count"]
    )

    print(
        "Ham data içinde 'DahuaRtsp' geçen:",
        summary["dahua_rtsp_in_data_count"]
    )

    print(
        "Banner Parser tarafından tanınan:",
        summary["recognized_count"]
    )

    print("Tanınan vendor dağılımı:")

    if summary["vendor_counts"]:
        for vendor, count in summary[
            "vendor_counts"
        ].most_common():
            print(
                f"- {vendor}: {count}"
            )
    else:
        print(
            "- Hiçbir kayıt tanınmadı"
        )

    print("Shodan modülü dağılımı:")

    for module, count in summary[
        "module_counts"
    ].most_common():
        print(
            f"- {module}: {count}"
        )

    if matches:
        first_match = matches[0]

        print("\nİlk kayıtta bulunan alanlar:")

        print(
            sorted(first_match.keys())
        )

        print(
            "Port:",
            first_match.get(
                "port",
                "bilinmiyor"
            )
        )

        print(
            "Transport:",
            first_match.get(
                "transport",
                "bilinmiyor"
            )
        )

        print(
            "Product:",
            first_match.get(
                "product",
                "bilinmiyor"
            )
        )

        shodan_metadata = first_match.get(
            "_shodan",
            {}
        )

        if not isinstance(shodan_metadata, dict):
            shodan_metadata = {}

        print(
            "Shodan modülü:",
            shodan_metadata.get(
                "module",
                "bilinmiyor"
            )
        )

        raw_data = first_match.get(
            "data",
            ""
        )

        print(
            "Ham data mevcut mu?:",
            bool(raw_data)
        )

        print(
            "Ham data uzunluğu:",
            len(raw_data)
        )

    else:
        print(
            "Bu sorgu için ayrıntılı kayıt dönmedi."
        )

    print("\nDetaylı CSV raporu oluşturuldu:")
    print(report_path)

    print("\nÖzet CSV raporu oluşturuldu:")
    print(summary_report_path)