import argparse
import sys
from datetime import datetime, timezone
from uuid import uuid4

from src.banner_parser import load_fingerprints
from src.cve_checker import load_cves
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
from src.shodan_client import (
    load_api_key,
    search_hosts
)


FINGERPRINT_FILE = "config/fingerprints.json"
CVE_FILE = "config/cve_database.json"
OUTPUT_DIRECTORY = "output"

MAX_PAGE_LIMIT = 10


def parse_comma_separated_ports(value):
    """
    '80,443,554' metnini [80, 443, 554]
    biçiminde bir listeye dönüştürür.
    """

    if value is None:
        return []

    ports = []

    for item in value.split(","):
        clean_item = item.strip()

        if not clean_item:
            continue

        try:
            port = int(clean_item)
        except ValueError:
            raise argparse.ArgumentTypeError(
                f"Geçersiz port değeri: {clean_item}"
            ) from None

        if port < 1 or port > 65535:
            raise argparse.ArgumentTypeError(
                "Port 1 ile 65535 arasında olmalıdır: "
                f"{port}"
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
    'TR,DE,US' metnini ['TR', 'DE', 'US']
    biçiminde bir listeye dönüştürür.
    """

    if value is None:
        return []

    countries = []

    for item in value.split(","):
        clean_country = item.strip().upper()

        if not clean_country:
            continue

        if (
            len(clean_country) != 2
            or not clean_country.isalpha()
        ):
            raise argparse.ArgumentTypeError(
                "Ülke kodu iki harften oluşmalıdır: "
                f"{clean_country}"
            )

        if clean_country not in countries:
            countries.append(clean_country)

    if not countries:
        raise argparse.ArgumentTypeError(
            "En az bir geçerli ülke kodu verilmelidir."
        )

    return countries


def build_queries(vendor, ports=None, countries=None):
    """
    CLI parametrelerinden çalıştırılacak
    Shodan sorgularını üretir.
    """

    ports = ports or []
    countries = countries or []

    if ports and countries:
        queries = []

        for port in ports:
            country_queries = granularize_by_countries(
                vendor=vendor,
                countries=countries,
                port=port
            )

            queries.extend(country_queries)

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
    Aynı IP, port ve transport bilgisine sahip
    kayıtların rapora birden fazla yazılmasını engeller.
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
    Command-line seçeneklerini tanımlar.
    """

    parser = argparse.ArgumentParser(
        prog="shodan-recon",
        description=(
            "Shodan verilerini pasif olarak sorgulayan, "
            "cihaz fingerprint eşleştirmesi yapan ve "
            "aday CVE raporları oluşturan IoT recon aracı."
        )
    )

    parser.add_argument(
        "--vendor",
        required=True,
        help="Aranacak üretici. Örnek: Dahua"
    )

    parser.add_argument(
        "--ports",
        type=parse_comma_separated_ports,
        default=[],
        help=(
            "Virgülle ayrılmış portlar. "
            "Örnek: 80,443,554"
        )
    )

    parser.add_argument(
        "--countries",
        type=parse_comma_separated_countries,
        default=[],
        help=(
            "Virgülle ayrılmış ISO alpha-2 ülke kodları. "
            "Örnek: TR,DE,US"
        )
    )

    parser.add_argument(
        "--pages",
        type=int,
        default=1,
        help=(
            "Her sorgu için alınacak en yüksek Shodan "
            "sayfa sayısı. Varsayılan: 1, en fazla: 10"
        )
    )

    parser.add_argument(
        "--format",
        choices=[
            "detailed",
            "summary",
            "both"
        ],
        default="both",
        help="Rapor biçimi. Varsayılan: both"
    )

    parser.add_argument(
        "--execute",
        action="store_true",
        help=(
            "Üretilen sorguları Shodan API üzerinde "
            "gerçekten çalıştırır."
        )
    )

    parser.add_argument(
        "--max-queries",
        type=int,
        default=10,
        help=(
            "Tek çalıştırmada izin verilen en yüksek "
            "sorgu sayısı. Varsayılan: 10"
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
    Kontrolsüz miktarda Shodan isteği
    gönderilmesini engeller.
    """

    if max_queries < 1:
        parser.error(
            "--max-queries en az 1 olmalıdır."
        )

    if len(queries) > max_queries:
        parser.error(
            f"{len(queries)} sorgu üretildi ancak "
            f"izin verilen sınır {max_queries}. "
            "Port veya ülke sayısını azaltın ya da "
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
    Üretilen sorguları ve olası API istek
    sayısını terminalde gösterir.
    """

    print("Üretilen Shodan sorguları:")
    print()

    for index, query in enumerate(
        queries,
        start=1
    ):
        print(f"{index}. {query}")

    maximum_request_count = (
        len(queries) * pages
    )

    print()
    print(
        f"Toplam sorgu sayısı: {len(queries)}"
    )
    print(
        f"Her sorgu için en fazla sayfa: {pages}"
    )
    print(
        "Olası en yüksek search isteği: "
        f"{maximum_request_count}"
    )


def run_queries(
    api_key,
    queries,
    fingerprints,
    cves,
    pages=1
):
    """
    Sorguları Shodan üzerinde çalıştırır.

    Her sorgu için belirtilen sayfa sayısına
    kadar kayıt alır. Tek CLI çalıştırmasındaki
    bütün satırlar aynı run_id ve collected_at
    değerlerini kullanır.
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
        print()
        print(
            f"[{query_index}/{len(queries)}] "
            "Sorgu çalıştırılıyor:"
        )
        print(query)

        query_failed = False
        query_received_data = False

        for page in range(
            1,
            pages + 1
        ):
            print(
                f"Sayfa {page} isteniyor..."
            )

            try:
                search_result = search_hosts(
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

            matches = search_result["matches"]
            shodan_total = search_result["total"]

            print(
                "Shodan toplam eşleşme: "
                f"{shodan_total}"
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

            query_received_data = True

            rows = build_report_rows(
                matches=matches,
                fingerprints=fingerprints,
                cves=cves,
                query=query,
                shodan_total=shodan_total
            )

            all_rows.extend(rows)

            if len(matches) < 100:
                print(
                    "Son sayfaya ulaşıldı."
                )

                break

            if page * 100 >= shodan_total:
                print(
                    "Shodan toplam sonuç sayısına "
                    "ulaşıldı."
                )

                break

        if query_failed:
            failed_query_count += 1
        elif query_received_data:
            successful_query_count += 1
        else:
            successful_query_count += 1

    unique_rows = remove_duplicate_rows(
        all_rows
    )

    returned_count = len(unique_rows)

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
    Kullanıcının seçtiği CSV raporlarını oluşturur.
    """

    created_reports = []

    if report_format in (
        "detailed",
        "both"
    ):
        detailed_path = write_csv_report(
            rows=rows,
            output_directory=OUTPUT_DIRECTORY
        )

        created_reports.append(
            ("Ayrıntılı CSV", detailed_path)
        )

    if report_format in (
        "summary",
        "both"
    ):
        summary_path = write_summary_csv_report(
            rows=rows,
            output_directory=OUTPUT_DIRECTORY
        )

        created_reports.append(
            ("Özet CSV", summary_path)
        )

    return created_reports


def main():
    """
    Command-line uygulamasının başlangıç noktası.
    """

    parser = create_argument_parser()
    args = parser.parse_args()

    try:
        queries = build_queries(
            vendor=args.vendor,
            ports=args.ports,
            countries=args.countries
        )
    except (TypeError, ValueError) as error:
        parser.error(str(error))

    validate_execution_limits(
        parser=parser,
        queries=queries,
        max_queries=args.max_queries,
        pages=args.pages
    )

    print_queries(
        queries=queries,
        pages=args.pages
    )

    if not args.execute:
        print()
        print("Ön izleme tamamlandı.")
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

    execution_result = run_queries(
        api_key=api_key,
        queries=queries,
        fingerprints=fingerprints,
        cves=cves,
        pages=args.pages
    )

    rows = execution_result["rows"]

    if not rows:
        print()
        print(
            "Raporlanabilecek kayıt bulunamadı.",
            file=sys.stderr
        )

        raise SystemExit(1)

    reports = write_requested_reports(
        rows=rows,
        report_format=args.format
    )

    recognized_count = sum(
        1
        for row in rows
        if str(
            row.get("matched", "")
        ).strip().upper() == "TRUE"
    )

    candidate_count = sum(
        1
        for row in rows
        if str(
            row.get("cve_match_status", "")
        ).strip().lower() == "candidate"
    )

    print()
    print("Çalışma özeti:")

    print(
        "- Başarılı sorgu: "
        f"{execution_result['successful_query_count']}"
    )

    print(
        "- Başarısız sorgu: "
        f"{execution_result['failed_query_count']}"
    )

    print(
        "- Alınan Shodan sayfası: "
        f"{execution_result['requested_page_count']}"
    )

    print(
        f"- Benzersiz kayıt: {len(rows)}"
    )

    print(
        f"- Tanınan cihaz: {recognized_count}"
    )

    print(
        "- Aday CVE bulunan cihaz: "
        f"{candidate_count}"
    )

    print()
    print("Oluşturulan raporlar:")

    for report_name, report_path in reports:
        print(
            f"- {report_name}: {report_path}"
        )


if __name__ == "__main__":
    main()