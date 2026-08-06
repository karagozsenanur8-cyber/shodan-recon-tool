from copy import deepcopy
import os
import re
import unicodedata

import requests
from dotenv import load_dotenv
from src.paths import application_path


NVD_CVE_API_URL = (
    "https://services.nvd.nist.gov/rest/json/cves/2.0"
)

NVD_NOTICE = (
    "This product uses data from the NVD API but is not "
    "endorsed or certified by the NVD."
)

NVD_CACHE = {}


def load_nvd_api_key():
    """
    Uygulamanın ana klasöründeki .env dosyasından
    isteğe bağlı NVD API anahtarını yükler.
    """

    load_dotenv(
        dotenv_path=application_path(
            ".env"
        )
    )

    return os.getenv(
        "NVD_API_KEY",
        ""
    ).strip()


def normalize_search_value(
    value,
    field_name
):
    """
    Vendor ve model değerlerini doğrular.
    """

    if not isinstance(value, str):
        raise TypeError(
            f"{field_name} metin olmalıdır."
        )

    clean_value = " ".join(
        value.split()
    )

    if not clean_value:
        raise ValueError(
            f"{field_name} boş bırakılamaz."
        )

    if len(clean_value) > 120:
        raise ValueError(
            f"{field_name} en fazla "
            "120 karakter olabilir."
        )

    return clean_value


def normalize_cpe_component(
    value,
    field_name
):
    """
    Vendor veya modeli CPE 2.3 bileşenine
    dönüştürür.
    """

    clean_value = normalize_search_value(
        value,
        field_name
    )

    ascii_value = unicodedata.normalize(
        "NFKD",
        clean_value
    ).encode(
        "ascii",
        "ignore"
    ).decode(
        "ascii"
    )

    normalized = (
        ascii_value
        .casefold()
        .replace(" ", "_")
    )

    normalized = re.sub(
        r"[^a-z0-9._-]+",
        "_",
        normalized
    )

    normalized = re.sub(
        r"_+",
        "_",
        normalized
    ).strip(
        "_.-"
    )

    if not normalized:
        raise ValueError(
            f"{field_name} geçerli bir CPE "
            "bileşenine dönüştürülemedi."
        )

    return normalized


def build_virtual_match_string(
    vendor,
    model
):
    """
    Vendor ve model bilgisinden NVD'nin kabul ettiği
    CPE 2.3 virtual match string üretir.
    """

    cpe_vendor = normalize_cpe_component(
        vendor,
        "Vendor"
    )

    cpe_product = normalize_cpe_component(
        model,
        "Model"
    )

    return (
        "cpe:2.3:*:"
        f"{cpe_vendor}:"
        f"{cpe_product}:"
        "*:*:*:*:*:*:*:*"
    )


def get_english_description(cve):
    """
    NVD kaydındaki İngilizce açıklamayı seçer.
    """

    descriptions = cve.get(
        "descriptions",
        []
    )

    if not isinstance(
        descriptions,
        list
    ):
        return ""

    for description in descriptions:
        if not isinstance(
            description,
            dict
        ):
            continue

        if description.get("lang") == "en":
            return str(
                description.get(
                    "value",
                    ""
                )
            ).strip()

    return ""


def get_cvss_data(cve):
    """
    Bulunabilen en yeni CVSS metriğini seçer.

    Aynı CVE için birden fazla değerlendirme varsa:
    1. NVD/NIST metriği
    2. Primary olarak işaretlenen metrik
    3. İlk geçerli metrik

    tercih edilir.
    """

    metrics = cve.get(
        "metrics",
        {}
    )

    if not isinstance(metrics, dict):
        metrics = {}

    metric_options = (
        (
            "cvssMetricV40",
            "4.0"
        ),
        (
            "cvssMetricV31",
            "3.1"
        ),
        (
            "cvssMetricV30",
            "3.0"
        ),
        (
            "cvssMetricV2",
            "2.0"
        )
    )

    for (
        metric_name,
        fallback_version
    ) in metric_options:
        metric_entries = metrics.get(
            metric_name,
            []
        )

        if not isinstance(
            metric_entries,
            list
        ):
            continue

        valid_entries = []

        for metric_entry in metric_entries:
            if not isinstance(
                metric_entry,
                dict
            ):
                continue

            cvss_data = metric_entry.get(
                "cvssData",
                {}
            )

            if not isinstance(
                cvss_data,
                dict
            ):
                continue

            score = cvss_data.get(
                "baseScore"
            )

            if not isinstance(
                score,
                (int, float)
            ):
                continue

            source = str(
                metric_entry.get(
                    "source",
                    ""
                )
            ).strip()

            metric_type = str(
                metric_entry.get(
                    "type",
                    ""
                )
            ).strip()

            source_lower = source.casefold()

            if (
                source_lower == "nvd@nist.gov"
                or source_lower.endswith(
                    "@nist.gov"
                )
            ):
                source_priority = 0
            elif metric_type.casefold() == "primary":
                source_priority = 1
            else:
                source_priority = 2

            valid_entries.append(
                {
                    "priority": (
                        source_priority
                    ),
                    "entry": metric_entry,
                    "cvss_data": cvss_data,
                    "score": score,
                    "source": source,
                    "type": metric_type
                }
            )

        if not valid_entries:
            continue

        selected = min(
            valid_entries,
            key=lambda item: item[
                "priority"
            ]
        )

        metric_entry = selected[
            "entry"
        ]

        cvss_data = selected[
            "cvss_data"
        ]

        severity = str(
            cvss_data.get(
                "baseSeverity",
                metric_entry.get(
                    "baseSeverity",
                    "UNKNOWN"
                )
            )
        ).upper()

        return {
            "cvss_score": float(
                selected["score"]
            ),
            "cvss_version": str(
                cvss_data.get(
                    "version",
                    fallback_version
                )
            ),
            "cvss_vector": str(
                cvss_data.get(
                    "vectorString",
                    ""
                )
            ),
            "severity": severity,
            "cvss_source": selected[
                "source"
            ],
            "cvss_metric_type": selected[
                "type"
            ]
        }

    return {
        "cvss_score": None,
        "cvss_version": "",
        "cvss_vector": "",
        "severity": "UNKNOWN",
        "cvss_source": "",
        "cvss_metric_type": ""
    }

def get_cwe(cve):
    """
    İlk anlamlı CWE değerini döndürür.
    """

    weaknesses = cve.get(
        "weaknesses",
        []
    )

    if not isinstance(
        weaknesses,
        list
    ):
        return ""

    for weakness in weaknesses:
        if not isinstance(
            weakness,
            dict
        ):
            continue

        descriptions = weakness.get(
            "description",
            []
        )

        if not isinstance(
            descriptions,
            list
        ):
            continue

        for description in descriptions:
            if not isinstance(
                description,
                dict
            ):
                continue

            value = str(
                description.get(
                    "value",
                    ""
                )
            ).strip()

            if value:
                return value

    return ""


def convert_nvd_record(
    vulnerability,
    vendor,
    model
):
    """
    Tek NVD kaydını projenin aday CVE
    biçimine dönüştürür.
    """

    if not isinstance(
        vulnerability,
        dict
    ):
        return None

    cve = vulnerability.get(
        "cve",
        {}
    )

    if not isinstance(cve, dict):
        return None

    cve_id = str(
        cve.get(
            "id",
            ""
        )
    ).strip().upper()

    status = str(
        cve.get(
            "vulnStatus",
            ""
        )
    ).strip().lower()

    description = get_english_description(
        cve
    )

    if not cve_id.startswith("CVE-"):
        return None

    if (
        status == "rejected"
        or description.upper().startswith(
            "** REJECT **"
        )
    ):
        return None

    cvss = get_cvss_data(
        cve
    )

    return {
        "id": cve_id,
        "vendor": vendor,
        "product_family": model,
        "severity": cvss[
            "severity"
        ],
        "cvss_score": cvss[
            "cvss_score"
        ],
        "cvss_version": cvss[
            "cvss_version"
        ],
        "cvss_vector": cvss[
            "cvss_vector"
        ],
                "cvss_source": cvss[
            "cvss_source"
        ],
        "cvss_metric_type": cvss[
            "cvss_metric_type"
        ],
        "cwe": get_cwe(
            cve
        ),
        "description": description,
        "recommendation": (
            "Verify the exact model and firmware "
            "against the vendor advisory before "
            "treating this online result as applicable."
        ),
        "published_date": str(
            cve.get(
                "published",
                ""
            )
        )[:10],
        "source_url": (
            "https://nvd.nist.gov/vuln/detail/"
            f"{cve_id}"
        ),
        "match_status": (
            "online_cpe_candidate"
        ),
        "match_reason": (
            "The inventory vendor and model matched "
            "NVD CPE applicability data. The observed "
            "firmware version was not proven vulnerable."
        ),
        "evidence_source": (
            "nvd_cpe_match"
        ),
        "banner_verified": False,
        "searched_vendor": vendor,
        "searched_model": model
    }


def search_nvd_cves(
    vendor,
    model,
    api_key=None,
    max_results=20,
    timeout=30,
    use_cache=True
):
    """
    Vendor ve model için NVD CPE verisi üzerinden
    aday CVE kayıtlarını arar.

    Sonuçlar kesin zafiyet doğrulaması değildir.
    """

    clean_vendor = normalize_search_value(
        vendor,
        "Vendor"
    )

    clean_model = normalize_search_value(
        model,
        "Model"
    )

    if not isinstance(
        max_results,
        int
    ):
        raise TypeError(
            "max_results tam sayı olmalıdır."
        )

    if not 1 <= max_results <= 100:
        raise ValueError(
            "max_results 1 ile 100 "
            "arasında olmalıdır."
        )

    cache_key = (
        clean_vendor.casefold(),
        clean_model.casefold(),
        max_results
    )

    if (
        use_cache
        and cache_key in NVD_CACHE
    ):
        cached_result = deepcopy(
            NVD_CACHE[cache_key]
        )

        cached_result[
            "from_cache"
        ] = True

        return cached_result

    headers = {
        "Accept": "application/json",
        "User-Agent": (
            "shodan-iot-recon-tool/1.0"
        )
    }

    clean_api_key = str(
        api_key or ""
    ).strip()

    if clean_api_key:
        headers[
            "apiKey"
        ] = clean_api_key

    virtual_match_string = (
        build_virtual_match_string(
            clean_vendor,
            clean_model
        )
    )

    try:
        response = requests.get(
            NVD_CVE_API_URL,
            params={
                "virtualMatchString": (
                    virtual_match_string
                ),
                "resultsPerPage": (
                    max_results
                ),
                "startIndex": 0
            },
            headers=headers,
            timeout=timeout
        )
    except requests.RequestException:
        raise RuntimeError(
            "NVD API bağlantısı kurulamadı. "
            "Yerel CVE kontrolü kullanılmaya "
            "devam edebilir."
        ) from None

    if response.status_code == 429:
        raise RuntimeError(
            "NVD API hız sınırı aşıldı. "
            "Daha sonra tekrar deneyin."
        )

    if response.status_code in (
        401,
        403
    ):
        raise RuntimeError(
            "NVD API isteği yetkilendirilemedi. "
            "NVD_API_KEY değerini kontrol edin "
            "veya anahtarsız kullanın."
        )

    if response.status_code != 200:
        raise RuntimeError(
            "NVD API isteği başarısız oldu. "
            "HTTP durum kodu: "
            f"{response.status_code}"
        )

    try:
        payload = response.json()
    except ValueError:
        raise RuntimeError(
            "NVD API geçerli JSON döndürmedi."
        ) from None

    vulnerabilities = payload.get(
        "vulnerabilities",
        []
    )

    if not isinstance(
        vulnerabilities,
        list
    ):
        raise RuntimeError(
            "NVD cevabında vulnerabilities "
            "listesi bulunamadı."
        )

    candidates = []

    for vulnerability in vulnerabilities:
        candidate = convert_nvd_record(
            vulnerability,
            clean_vendor,
            clean_model
        )

        if candidate:
            candidates.append(
                candidate
            )

    result = {
        "query": virtual_match_string,
        "search_strategy": (
            "virtual_match_string"
        ),
        "total_results": int(
            payload.get(
                "totalResults",
                0
            ) or 0
        ),
        "cves": candidates,
        "from_cache": False,
        "notice": NVD_NOTICE
    }

    if use_cache:
        NVD_CACHE[
            cache_key
        ] = deepcopy(
            result
        )

    return result