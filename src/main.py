import argparse
import sys
from datetime import datetime, timezone
from uuid import uuid4
from src.nvd_client import (
    load_nvd_api_key
)

from src.banner_parser import load_fingerprints
from src.cve_checker import load_cves
from src.html_reporter import write_html_report
from src.inventory_analyzer import analyze_inventory
from src.inventory_loader import load_inventory
from src.inventory_reporter import (
    write_inventory_csv_report,
    write_inventory_html_report,
    write_inventory_summary_csv_report
)
from src.query_granularizer import (
    build_base_query,
    granularize_by_countries,
    granularize_by_ports
)
from src.reporter import (
    build_report_rows,
    write_csv_report,
    write_summary_csv_report
)
from src.shodan_client import load_api_key, search_hosts
from src.paths import application_path

from src.fingerprint_discovery import (
    run_fingerprint_query_plan
)
from src.fingerprint_loader import (
    load_fingerprint_document
)
from src.fingerprint_query_builder import (
    build_fingerprint_query_plan
)

FINGERPRINT_FILE = application_path(
    "config",
    "fingerprints.json"
)

CVE_FILE = application_path(
    "config",
    "cve_database.json"
)

OUTPUT_DIRECTORY = application_path(
    "output"
)

MAX_PAGE_LIMIT = 10


def parse_comma_separated_ports(value):
    """
    80,443,554 şeklindeki metni benzersiz port listesine dönüştürür.
    """

    if value is None:
        return []

    ports = []

    for item in value.split(","):
        cleaned = item.strip()

        if not cleaned:
            continue

        try:
            port = int(cleaned)
        except ValueError:
            raise argparse.ArgumentTypeError(
                f"Geçersiz port değeri: {cleaned}"
            ) from None

        if not 1 <= port <= 65535:
            raise argparse.ArgumentTypeError(
                f"Port 1 ile 65535 arasında olmalıdır: {port}"
            )

        if port not in ports:
            ports.append(port)

    if not ports:
        raise argparse.ArgumentTypeError(
            "En az bir geçerli port verilmelidir."
        )

    return ports


def parse_comma_separated_countries(value):
    """
    TR,DE,US şeklindeki metni benzersiz ülke kodlarına dönüştürür.
    """

    if value is None:
        return []

    countries = []

    for item in value.split(","):
        country = item.strip().upper()

        if not country:
            continue

        if len(country) != 2 or not country.isalpha():
            raise argparse.ArgumentTypeError(
                f"Ülke kodu iki harften oluşmalıdır: {country}"
            )

        if country not in countries:
            countries.append(country)

    if not countries:
        raise argparse.ArgumentTypeError(
            "En az bir geçerli ülke kodu verilmelidir."
        )

    return countries


def build_queries(vendor, ports=None, countries=None):
    """
    Vendor, port ve ülke bilgilerinden Shodan sorguları üretir.
    """

    ports = ports or []
    countries = countries or []

    if ports and countries:
        queries = []

        for port in ports:
            queries.extend(
                granularize_by_countries(
                    vendor=vendor,
                    countries=countries,
                    port=port
                )
            )

        return queries

    if ports:
        return granularize_by_ports(
            vendor=vendor,
            ports=ports
        )

    if countries:
        return granularize_by_countries(
            vendor=vendor,
            countries=countries
        )

    return [
        build_base_query(vendor)
    ]


def remove_duplicate_rows(rows):
    """
    Aynı IP, port ve transport değerine sahip satırları tekilleştirir.
    """

    unique_rows = []
    used_keys = set()

    for row in rows:
        key = (
            str(row.get("ip", "")).strip(),
            str(row.get("port", "")).strip(),
            str(row.get("transport", "")).strip().lower()
        )

        if key in used_keys:
            continue

        used_keys.add(key)
        unique_rows.append(row)

    return unique_rows


def create_argument_parser():
    """
    Komut satırı argümanlarını tanımlar.
    """

    parser = argparse.ArgumentParser(
        prog="shodan-recon",
        description=(
            "Shodan verilerini pasif olarak "
            "sorgulayan, cihaz fingerprint "
            "eşleştirmesi yapan ve aday CVE "
            "raporları oluşturan IoT recon "
            "aracı."
        )
    )

    source_group = (
        parser.add_mutually_exclusive_group(
            required=True
        )
    )

    source_group.add_argument(
        "--vendor",
        help=(
            "Aranacak üretici. "
            "Örnek: Dahua"
        )
    )

    source_group.add_argument(
        "--inventory",
        help=(
            "Public IP ve public port içeren "
            "şirket kamera JSON dosyası. "
            "Örnek: company_cameras.json"
        )
    )

    source_group.add_argument(
        "--fingerprint-file",
        help=(
            "Port, protokol ve ayırt edici "
            "banner stringleri içeren gelişmiş "
            "fingerprint JSON dosyası. Program "
            "bu kurallardan Shodan sorguları "
            "üretir ve bulunan public IP "
            "adreslerini raporlar."
        )
    )

    parser.add_argument(
        "--ports",
        type=parse_comma_separated_ports,
        default=[],
        help=(
            "Virgülle ayrılmış portlar. "
            "Yalnızca vendor modunda "
            "kullanılır. Örnek: 80,443,554"
        )
    )

    parser.add_argument(
        "--countries",
        type=(
            parse_comma_separated_countries
        ),
        default=[],
        help=(
            "Virgülle ayrılmış ISO alpha-2 "
            "ülke kodları. Vendor ve "
            "fingerprint modlarında "
            "kullanılabilir. "
            "Örnek: TR,DE,US"
        )
    )

    parser.add_argument(
        "--pages",
        type=int,
        default=1,
        help=(
            "Her sorgu için alınacak sayfa "
            "sayısı. Varsayılan: 1, "
            "en fazla: 10"
        )
    )

    parser.add_argument(
        "--format",
        choices=[
            "detailed",
            "summary",
            "both",
            "html",
            "all"
        ],
        default="both",
        help=(
            "detailed: ayrıntılı CSV, "
            "summary: özet CSV, "
            "both: iki CSV, "
            "html: HTML, "
            "all: iki CSV ve HTML. "
            "Varsayılan: both"
        )
    )

    parser.add_argument(
        "--execute",
        action="store_true",
        help=(
            "Üretilen sorguları Shodan API "
            "üzerinde gerçekten çalıştırır."
        )
    )

    parser.add_argument(
        "--max-queries",
        type=int,
        default=10,
        help=(
            "Tek çalıştırmada izin verilen "
            "en yüksek genel sorgu sayısı. "
            "Varsayılan: 10"
        )
    )

    parser.add_argument(
        "--max-assets",
        type=int,
        default=500,
        help=(
            "Envanter modunda izin verilen "
            "en yüksek benzersiz public IP "
            "sayısı. Varsayılan: 500"
        )
    )

    parser.add_argument(
        "--online-cve",
        action="store_true",
        help=(
            "Yerel CVE kaydı bulunamadığında "
            "envanterdeki vendor ve model ile "
            "NVD API üzerinde CPE tabanlı aday "
            "CVE araması yapar. Şimdilik "
            "yalnızca envanter modunda "
            "kullanılabilir."
        )
    )

    parser.add_argument(
        "--max-nvd-results",
        type=int,
        default=20,
        help=(
            "Her benzersiz vendor-model NVD "
            "sorgusu için alınabilecek en "
            "yüksek CVE sayısı. "
            "Varsayılan: 20, en fazla: 100"
        )
    )

    return parser


def validate_execution_limits(
    parser,
    queries,
    max_queries,
    pages
):
    """
    Kontrolsüz sayıda Shodan isteği gönderilmesini engeller.
    """

    if max_queries < 1:
        parser.error(
            "--max-queries en az 1 olmalıdır."
        )

    if len(queries) > max_queries:
        parser.error(
            f"{len(queries)} sorgu üretildi ancak izin verilen sınır "
            f"{max_queries}. Port veya ülke sayısını azaltın ya da "
            "--max-queries değerini bilinçli olarak artırın."
        )

    if pages < 1:
        parser.error(
            "--pages en az 1 olmalıdır."
        )

    if pages > MAX_PAGE_LIMIT:
        parser.error(
            f"--pages en fazla {MAX_PAGE_LIMIT} olabilir."
        )


def print_queries(queries, pages):
    """
    Üretilen sorguları çalıştırmadan önce terminalde gösterir.
    """

    print("Üretilen Shodan sorguları:\n")

    for index, query in enumerate(
        queries,
        start=1
    ):
        print(
            f"{index}. {query}"
        )

    print(
        f"\nToplam sorgu sayısı: {len(queries)}"
    )

    print(
        f"Her sorgu için en fazla sayfa: {pages}"
    )

    print(
        "Olası en yüksek search isteği: "
        f"{len(queries) * pages}"
    )


def run_queries(
    api_key,
    queries,
    fingerprints,
    cves,
    pages=1
):
    """
    Genel Shodan sorgularını çalıştırır ve sonuçları birleştirir.
    """

    all_rows = []

    successful_query_count = 0
    failed_query_count = 0
    requested_page_count = 0

    run_id = uuid4().hex[:12]

    collected_at = datetime.now(
        timezone.utc
    ).isoformat()

    for query_index, query in enumerate(
        queries,
        start=1
    ):
        print(
            f"\n[{query_index}/{len(queries)}] "
            "Sorgu çalıştırılıyor:"
        )

        print(query)

        query_failed = False

        for page in range(
            1,
            pages + 1
        ):
            print(
                f"Sayfa {page} isteniyor..."
            )

            try:
                result = search_hosts(
                    api_key,
                    query,
                    page=page
                )
            except (
                RuntimeError,
                TypeError,
                ValueError
            ) as error:
                query_failed = True

                print(
                    f"Sayfa {page} alınamadı: {error}",
                    file=sys.stderr
                )

                break

            requested_page_count += 1

            matches = result["matches"]
            shodan_total = result["total"]

            print(
                f"Shodan toplam eşleşme: {shodan_total}"
            )

            print(
                "Bu sayfada alınan kayıt: "
                f"{len(matches)}"
            )

            if not matches:
                print(
                    "Bu sayfada kayıt bulunmadı. "
                    "Sayfalama durduruldu."
                )

                break

            rows = build_report_rows(
                matches=matches,
                fingerprints=fingerprints,
                cves=cves,
                query=query,
                shodan_total=shodan_total,
                run_id=run_id,
                collected_at=collected_at
            )

            all_rows.extend(rows)

            if len(matches) < 100:
                print(
                    "Son sayfaya ulaşıldı."
                )

                break

            if page * 100 >= shodan_total:
                print(
                    "Shodan toplam sonuç sayısına ulaşıldı."
                )

                break

        if query_failed:
            failed_query_count += 1
        else:
            successful_query_count += 1

    unique_rows = remove_duplicate_rows(
        all_rows
    )

    returned_count = len(
        unique_rows
    )

    for row in unique_rows:
        row["run_id"] = run_id
        row["collected_at"] = collected_at
        row["returned_count"] = returned_count

    return {
        "rows": unique_rows,
        "run_id": run_id,
        "collected_at": collected_at,
        "successful_query_count": (
            successful_query_count
        ),
        "failed_query_count": (
            failed_query_count
        ),
        "requested_page_count": (
            requested_page_count
        )
    }


def write_requested_reports(
    rows,
    report_format
):
    """
    Genel Shodan araması için istenen raporları oluşturur.
    """

    created_reports = []

    if report_format in {
        "detailed",
        "both",
        "all"
    }:
        path = write_csv_report(
            rows,
            OUTPUT_DIRECTORY
        )

        created_reports.append(
            (
                "Ayrıntılı CSV",
                path
            )
        )

    if report_format in {
        "summary",
        "both",
        "all"
    }:
        path = write_summary_csv_report(
            rows,
            OUTPUT_DIRECTORY
        )

        created_reports.append(
            (
                "Özet CSV",
                path
            )
        )

    if report_format in {
        "html",
        "all"
    }:
        path = write_html_report(
            rows,
            OUTPUT_DIRECTORY
        )

        created_reports.append(
            (
                "HTML",
                path
            )
        )

    return created_reports


def write_inventory_requested_reports(
    analysis,
    report_format
):
    """
    Şirket envanteri için istenen raporları oluşturur.
    """

    created_reports = []

    if report_format in {
        "detailed",
        "both",
        "all"
    }:
        path = write_inventory_csv_report(
            analysis,
            OUTPUT_DIRECTORY
        )

        created_reports.append(
            (
                "Envanter ayrıntılı CSV",
                path
            )
        )

    if report_format in {
        "summary",
        "both",
        "all"
    }:
        path = write_inventory_summary_csv_report(
            analysis,
            OUTPUT_DIRECTORY
        )

        created_reports.append(
            (
                "Envanter özet CSV",
                path
            )
        )

    if report_format in {
        "html",
        "all"
    }:
        path = write_inventory_html_report(
            analysis,
            OUTPUT_DIRECTORY
        )

        created_reports.append(
            (
                "Envanter HTML",
                path
            )
        )

    return created_reports


def get_searchable_inventory_ips(inventory):
    """
    API isteği gönderilebilecek benzersiz public IP listesini döndürür.
    """

    cameras = inventory.get(
        "cameras",
        []
    )

    searchable_ips = {
        str(
            camera.get(
                "public_ip"
            )
            or ""
        )
        for camera in cameras
        if (
            isinstance(camera, dict)
            and camera.get(
                "shodan_searchable"
            )
            and camera.get(
                "public_ip"
            )
        )
    }

    return sorted(
        searchable_ips
    )
def _print_fingerprint_file_summary(
    fingerprint_document,
    query_plan
):
    """
    Yüklenen gelişmiş fingerprint dosyasının
    ve üretilen sorguların özetini gösterir.
    """

    print(
        "Fingerprint dosyası yüklendi:\n"
    )

    print(
        "- Organizasyon:",
        fingerprint_document.get(
            "organization"
        )
        or "belirtilmedi"
    )

    print(
        "- Açıklama:",
        fingerprint_document.get(
            "description"
        )
        or "belirtilmedi"
    )

    print(
        "- Toplam fingerprint:",
        query_plan[
            "total_fingerprint_count"
        ]
    )

    print(
        "- Etkin fingerprint:",
        query_plan[
            "enabled_fingerprint_count"
        ]
    )

    print(
        "- Devre dışı fingerprint:",
        query_plan[
            "disabled_fingerprint_count"
        ]
    )

    print(
        "- Üretilen ham sorgu:",
        query_plan[
            "generated_query_count"
        ]
    )

    print(
        "- Benzersiz Shodan sorgusu:",
        query_plan[
            "unique_query_count"
        ]
    )

def run_inventory_mode(
    parser,
    args
):
    """
    Şirket kamera envanterini doğrular, sorgular ve raporlar.
    """
    if (
        args.max_nvd_results < 1
        or args.max_nvd_results > 100
    ):
        parser.error(
            "--max-nvd-results 1 ile 100 "
            "arasında olmalıdır."
        )
    if args.max_assets < 1:
        parser.error(
            "--max-assets en az 1 olmalıdır."
        )

    if args.ports or args.countries:
        parser.error(
            "--ports ve --countries envanter modunda kullanılamaz. "
            "IP ve port değerleri envanter dosyasından okunur."
        )

    try:
        inventory = load_inventory(
            args.inventory
        )
    except (
        FileNotFoundError,
        ValueError
    ) as error:
        print(
            f"Envanter hatası: {error}",
            file=sys.stderr
        )

        raise SystemExit(1) from None

    inventory_summary = inventory[
        "summary"
    ]

    searchable_ips = get_searchable_inventory_ips(
        inventory
    )

    print(
        "Şirket kamera envanteri yüklendi:\n"
    )

    print(
        "- Şirket:",
        inventory.get(
            "company"
        )
        or "belirtilmedi"
    )

    print(
        "- Toplam kamera kaydı:",
        inventory_summary[
            "total_count"
        ]
    )

    print(
        "- Geçerli kayıt:",
        inventory_summary[
            "valid_count"
        ]
    )

    print(
        "- Hatalı kayıt:",
        inventory_summary[
            "invalid_count"
        ]
    )

    print(
        "- Shodan'da sorgulanabilir kamera:",
        inventory_summary[
            "shodan_searchable_count"
        ]
    )

    print(
        "- Benzersiz public IP isteği:",
        len(searchable_ips)
    )

    if len(searchable_ips) > args.max_assets:
        parser.error(
            f"Envanter {len(searchable_ips)} benzersiz public IP "
            f"içeriyor; izin verilen sınır {args.max_assets}. "
            "Dosyayı küçültün veya --max-assets değerini "
            "bilinçli olarak artırın."
        )

    if not args.execute:
        print(
            "\nÖn izleme tamamlandı."
        )

        print(
            "Shodan API isteği gönderilmedi."
        )

        if args.online_cve:
            print(
                "NVD API isteği gönderilmedi."
            )

            print(
                "Gerçek çalıştırmada yerel CVE "
                "sonucu bulunmayan vendor-model "
                "kayıtları NVD üzerinde aranacak."
            )

        print(
            "Gerçek envanter kontrolü için "
            "--execute ekleyin."
        )

        return

    if not searchable_ips:
        print(
            "Envanterde Shodan'da sorgulanabilecek "
            "public IP yok.",
            file=sys.stderr
        )

        raise SystemExit(1)

    try:
        api_key = load_api_key()

        nvd_api_key = (
            load_nvd_api_key()
            if args.online_cve
            else ""
        )

        fingerprints = load_fingerprints(
            FINGERPRINT_FILE
        )

        cves = load_cves(
            CVE_FILE
        )
    except (
        RuntimeError,
        FileNotFoundError,
        ValueError
    ) as error:
        print(
            f"Başlatma hatası: {error}",
            file=sys.stderr
        )

        raise SystemExit(1) from None

    print(
        "\nPasif Shodan envanter kontrolü başlatılıyor..."
    )

    analysis = analyze_inventory(
        inventory=inventory,
        api_key=api_key,
        fingerprints=fingerprints,
        cves=cves,
        online_cve=args.online_cve,
        nvd_api_key=nvd_api_key,
        max_nvd_results=(
            args.max_nvd_results
        )
    )
    reports = write_inventory_requested_reports(
        analysis,
        args.format
    )

    summary = analysis[
        "summary"
    ]

    print(
        "\nEnvanter çalışma özeti:"
    )

    print(
        "- Toplam kamera:",
        summary[
            "total_asset_count"
        ]
    )

    print(
        "- Sorgulanan benzersiz public IP:",
        summary[
            "unique_public_ip_query_count"
        ]
    )

    print(
        "- Shodan'da IP görünen:",
        summary[
            "shodan_visible_count"
        ]
    )

    print(
        "- Envanter portu görünen:",
        summary[
            "port_visible_count"
        ]
    )

    print(
        "- Fingerprint ile tanınan:",
        summary[
            "recognized_count"
        ]
    )

    print(
        "- Aday CVE bulunan kamera:",
        summary[
            "candidate_cve_asset_count"
        ]
    )
    print(
        "- NVD kontrolü denenen kamera:",
        summary.get(
            "online_cve_attempted_count",
            0
        )
    )

    print(
        "- Gerçek NVD API isteği:",
        summary.get(
            "nvd_request_count",
            0
        )
    )

    print(
        "- NVD kontrol hatası:",
        summary.get(
            "online_cve_error_count",
            0
        )
    )

    print(
        "- Sorgusu başarısız kamera:",
        summary[
            "lookup_failed_count"
        ]
    )

    print(
        "\nOluşturulan raporlar:"
    )

    for report_name, report_path in reports:
        print(
            f"- {report_name}: {report_path}"
        )

def run_fingerprint_mode(
    parser,
    args
):
    """
    Haricî fingerprint dosyasındaki port ve
    string kurallarından Shodan sorguları
    üretir, sonuçları doğrular ve raporlar.
    """

    if args.ports:
        parser.error(
            "--ports fingerprint-file "
            "modunda kullanılamaz. Portlar "
            "fingerprint JSON dosyasındaki "
            "service.ports alanından okunur."
        )

    if args.online_cve:
        parser.error(
            "--online-cve şimdilik yalnızca "
            "--inventory ile kullanılabilir."
        )

    try:
        fingerprint_document = (
            load_fingerprint_document(
                args.fingerprint_file
            )
        )

        query_plan = (
            build_fingerprint_query_plan(
                fingerprint_document,
                countries=(
                    args.countries
                )
            )
        )

    except (
        FileNotFoundError,
        TypeError,
        ValueError
    ) as error:
        print(
            "Fingerprint dosyası hatası: "
            f"{error}",
            file=sys.stderr
        )

        raise SystemExit(1) from None

    _print_fingerprint_file_summary(
        fingerprint_document,
        query_plan
    )

    query_entries = query_plan[
        "queries"
    ]

    queries = [
        entry["query"]
        for entry in query_entries
    ]

    if not queries:
        print(
            "\nEtkin fingerprintlerden "
            "Shodan sorgusu üretilemedi.",
            file=sys.stderr
        )

        raise SystemExit(1)

    validate_execution_limits(
        parser=parser,
        queries=queries,
        max_queries=args.max_queries,
        pages=args.pages
    )

    print()

    print_queries(
        queries,
        args.pages
    )

    if not args.execute:
        print(
            "\nÖn izleme tamamlandı."
        )

        print(
            "Shodan API isteği gönderilmedi."
        )

        print(
            "Fingerprint kuralları henüz "
            "gerçek Shodan kayıtları üzerinde "
            "değerlendirilmedi."
        )

        print(
            "Gerçek fingerprint keşfi için "
            "--execute ekleyin."
        )

        return

    try:
        api_key = load_api_key()

        cves = load_cves(
            CVE_FILE
        )

    except (
        RuntimeError,
        FileNotFoundError,
        ValueError
    ) as error:
        print(
            f"Başlatma hatası: {error}",
            file=sys.stderr
        )

        raise SystemExit(1) from None

    fingerprints = (
        fingerprint_document[
            "fingerprints"
        ]
    )

    result = (
        run_fingerprint_query_plan(
            api_key=api_key,
            query_plan=query_plan,
            fingerprints=fingerprints,
            cves=cves,
            pages=args.pages
        )
    )

    rows = result[
        "rows"
    ]

    if not rows:
        print(
            "\nShodan sorguları tamamlandı "
            "ancak raporlanabilecek kayıt "
            "bulunamadı.",
            file=sys.stderr
        )

        raise SystemExit(1)

    reports = write_requested_reports(
        rows,
        args.format
    )

    unique_ips = {
        str(
            row.get(
                "ip",
                ""
            )
        ).strip()
        for row in rows
        if str(
            row.get(
                "ip",
                ""
            )
        ).strip()
    }

    observed_ports = {
        str(
            row.get(
                "port",
                ""
            )
        ).strip()
        for row in rows
        if str(
            row.get(
                "port",
                ""
            )
        ).strip()
    }

    print(
        "\nFingerprint keşif özeti:"
    )

    print(
        "- Başarılı sorgu:",
        result[
            "successful_query_count"
        ]
    )

    print(
        "- Başarısız sorgu:",
        result[
            "failed_query_count"
        ]
    )

    print(
        "- Alınan Shodan sayfası:",
        result[
            "requested_page_count"
        ]
    )

    print(
        "- Benzersiz rapor satırı:",
        result[
            "returned_count"
        ]
    )

    print(
        "- Bulunan benzersiz public IP:",
        len(unique_ips)
    )

    print(
        "- Gözlemlenen benzersiz port:",
        len(observed_ports)
    )

    print(
        "- Fingerprint ile doğrulanan:",
        result[
            "recognized_count"
        ]
    )

    print(
        "- Yerel doğrulamadan geçemeyen:",
        result[
            "rejected_count"
        ]
    )

    print(
        "- Aday CVE bulunan:",
        result[
            "candidate_cve_count"
        ]
    )

    print(
        "\nTeknik uyarı:"
    )

    print(
        "Listelenen IP ve portlar Shodan "
        "tarafından kayıtların timestamp "
        "tarihinde gözlemlenmiştir. Bu sonuçlar "
        "portların şu anda açık olduğunu veya "
        "cihazların belirli bir müşteriye ait "
        "olduğunu tek başına kanıtlamaz."
    )

    print(
        "\nOluşturulan raporlar:"
    )

    for report_name, report_path in reports:
        print(
            f"- {report_name}: "
            f"{report_path}"
        )
def run_vendor_mode(
    parser,
    args
):
    """
    Vendor, port ve ülke tabanlı genel Shodan aramasını çalıştırır.
    """
    if args.online_cve:
        parser.error(
            "--online-cve yalnızca "
            "--inventory ile kullanılabilir."
        )
    try:
        queries = build_queries(
            args.vendor,
            args.ports,
            args.countries
        )
    except (
        TypeError,
        ValueError
    ) as error:
        parser.error(
            str(error)
        )

    validate_execution_limits(
        parser,
        queries,
        args.max_queries,
        args.pages
    )

    print_queries(
        queries,
        args.pages
    )

    if not args.execute:
        print(
            "\nÖn izleme tamamlandı."
        )

        print(
            "Shodan API isteği gönderilmedi."
        )

        print(
            "Gerçek arama için --execute ekleyin."
        )

        return

    try:
        api_key = load_api_key()

        fingerprints = load_fingerprints(
            FINGERPRINT_FILE
        )

        cves = load_cves(
            CVE_FILE
        )
    except (
        RuntimeError,
        FileNotFoundError,
        ValueError
    ) as error:
        print(
            f"Başlatma hatası: {error}",
            file=sys.stderr
        )

        raise SystemExit(1) from None

    result = run_queries(
        api_key,
        queries,
        fingerprints,
        cves,
        args.pages
    )

    rows = result[
        "rows"
    ]

    if not rows:
        print(
            "\nRaporlanabilecek kayıt bulunamadı.",
            file=sys.stderr
        )

        raise SystemExit(1)

    reports = write_requested_reports(
        rows,
        args.format
    )

    recognized_count = sum(
        str(
            row.get(
                "matched",
                ""
            )
        ).strip().upper() == "TRUE"
        for row in rows
    )

    candidate_count = sum(
        str(
            row.get(
                "cve_match_status",
                ""
            )
        ).strip().lower() == "candidate"
        for row in rows
    )

    print(
        "\nÇalışma özeti:"
    )

    print(
        "- Başarılı sorgu:",
        result[
            "successful_query_count"
        ]
    )

    print(
        "- Başarısız sorgu:",
        result[
            "failed_query_count"
        ]
    )

    print(
        "- Alınan Shodan sayfası:",
        result[
            "requested_page_count"
        ]
    )

    print(
        "- Benzersiz kayıt:",
        len(rows)
    )

    print(
        "- Tanınan cihaz:",
        recognized_count
    )

    print(
        "- Aday CVE bulunan cihaz:",
        candidate_count
    )

    print(
        "\nOluşturulan raporlar:"
    )

    for report_name, report_path in reports:
        print(
            f"- {report_name}: {report_path}"
        )


def main():
    """
    Programın ana giriş noktasıdır.
    """

    parser = create_argument_parser()

    args = parser.parse_args()

    if args.inventory:
        run_inventory_mode(
            parser,
            args
        )

        return

    if args.fingerprint_file:
        run_fingerprint_mode(
            parser,
            args
        )

        return

    run_vendor_mode(
        parser,
        args
    )


if __name__ == "__main__":
    main()