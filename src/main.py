import argparse
import sys
from datetime import datetime, timezone
from uuid import uuid4

from src.banner_parser import load_fingerprints
from src.cve_checker import load_cves
from src.html_reporter import write_html_report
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


FINGERPRINT_FILE = "config/fingerprints.json"
CVE_FILE = "config/cve_database.json"
OUTPUT_DIRECTORY = "output"
MAX_PAGE_LIMIT = 10


def parse_comma_separated_ports(value):
    """`80,443,554` metnini benzersiz port listesine dönüştürür."""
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
    """`TR,DE,US` metnini benzersiz ISO alpha-2 kodlarına dönüştürür."""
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
    """CLI parametrelerinden çalıştırılacak Shodan sorgularını üretir."""
    ports = ports or []
    countries = countries or []

    if ports and countries:
        queries = []
        for port in ports:
            queries.extend(granularize_by_countries(
                vendor=vendor,
                countries=countries,
                port=port
            ))
        return queries
    if ports:
        return granularize_by_ports(vendor=vendor, ports=ports)
    if countries:
        return granularize_by_countries(vendor=vendor, countries=countries)
    return [build_base_query(vendor)]


def remove_duplicate_rows(rows):
    """Aynı IP, port ve transport değerine sahip satırları tekilleştirir."""
    unique_rows = []
    used_keys = set()

    for row in rows:
        key = (
            str(row.get("ip", "")).strip(),
            str(row.get("port", "")).strip(),
            str(row.get("transport", "")).strip().lower()
        )
        if key not in used_keys:
            used_keys.add(key)
            unique_rows.append(row)
    return unique_rows


def create_argument_parser():
    parser = argparse.ArgumentParser(
        prog="shodan-recon",
        description=(
            "Shodan verilerini pasif olarak sorgulayan, cihaz fingerprint "
            "eşleştirmesi yapan ve aday CVE raporları oluşturan IoT recon aracı."
        )
    )
    parser.add_argument(
        "--vendor", required=True,
        help="Aranacak üretici. Örnek: Dahua"
    )
    parser.add_argument(
        "--ports", type=parse_comma_separated_ports, default=[],
        help="Virgülle ayrılmış portlar. Örnek: 80,443,554"
    )
    parser.add_argument(
        "--countries", type=parse_comma_separated_countries, default=[],
        help="Virgülle ayrılmış ISO alpha-2 ülke kodları. Örnek: TR,DE,US"
    )
    parser.add_argument(
        "--pages", type=int, default=1,
        help="Her sorgu için alınacak sayfa sayısı. Varsayılan: 1, en fazla: 10"
    )
    parser.add_argument(
        "--format",
        choices=["detailed", "summary", "both", "html", "all"],
        default="both",
        help=(
            "detailed: ayrıntılı CSV, summary: özet CSV, both: iki CSV, "
            "html: HTML, all: iki CSV ve HTML. Varsayılan: both"
        )
    )
    parser.add_argument(
        "--execute", action="store_true",
        help="Üretilen sorguları Shodan API üzerinde gerçekten çalıştırır."
    )
    parser.add_argument(
        "--max-queries", type=int, default=10,
        help="Tek çalıştırmada izin verilen en yüksek sorgu sayısı. Varsayılan: 10"
    )
    return parser


def validate_execution_limits(parser, queries, max_queries, pages):
    """Kontrolsüz sayıda Shodan isteği gönderilmesini engeller."""
    if max_queries < 1:
        parser.error("--max-queries en az 1 olmalıdır.")
    if len(queries) > max_queries:
        parser.error(
            f"{len(queries)} sorgu üretildi ancak izin verilen sınır "
            f"{max_queries}. Port veya ülke sayısını azaltın ya da "
            "--max-queries değerini bilinçli olarak artırın."
        )
    if pages < 1:
        parser.error("--pages en az 1 olmalıdır.")
    if pages > MAX_PAGE_LIMIT:
        parser.error(f"--pages en fazla {MAX_PAGE_LIMIT} olabilir.")


def print_queries(queries, pages):
    print("Üretilen Shodan sorguları:\n")
    for index, query in enumerate(queries, start=1):
        print(f"{index}. {query}")
    print(f"\nToplam sorgu sayısı: {len(queries)}")
    print(f"Her sorgu için en fazla sayfa: {pages}")
    print(f"Olası en yüksek search isteği: {len(queries) * pages}")


def run_queries(api_key, queries, fingerprints, cves, pages=1):
    """Sorguları sayfalı çalıştırır ve sonuçları tek çalışma kimliğinde toplar."""
    all_rows = []
    successful_query_count = 0
    failed_query_count = 0
    requested_page_count = 0
    run_id = uuid4().hex[:12]
    collected_at = datetime.now(timezone.utc).isoformat()

    for query_index, query in enumerate(queries, start=1):
        print(f"\n[{query_index}/{len(queries)}] Sorgu çalıştırılıyor:")
        print(query)
        query_failed = False

        for page in range(1, pages + 1):
            print(f"Sayfa {page} isteniyor...")
            try:
                result = search_hosts(api_key, query, page=page)
            except (RuntimeError, TypeError, ValueError) as error:
                query_failed = True
                print(f"Sayfa {page} alınamadı: {error}", file=sys.stderr)
                break

            requested_page_count += 1
            matches = result["matches"]
            shodan_total = result["total"]
            print(f"Shodan toplam eşleşme: {shodan_total}")
            print(f"Bu sayfada alınan kayıt: {len(matches)}")

            if not matches:
                print("Bu sayfada kayıt bulunmadı. Sayfalama durduruldu.")
                break

            all_rows.extend(build_report_rows(
                matches=matches,
                fingerprints=fingerprints,
                cves=cves,
                query=query,
                shodan_total=shodan_total,
                run_id=run_id,
                collected_at=collected_at
            ))

            if len(matches) < 100:
                print("Son sayfaya ulaşıldı.")
                break
            if page * 100 >= shodan_total:
                print("Shodan toplam sonuç sayısına ulaşıldı.")
                break

        if query_failed:
            failed_query_count += 1
        else:
            successful_query_count += 1

    unique_rows = remove_duplicate_rows(all_rows)
    returned_count = len(unique_rows)
    for row in unique_rows:
        row["run_id"] = run_id
        row["collected_at"] = collected_at
        row["returned_count"] = returned_count

    return {
        "rows": unique_rows,
        "run_id": run_id,
        "collected_at": collected_at,
        "successful_query_count": successful_query_count,
        "failed_query_count": failed_query_count,
        "requested_page_count": requested_page_count
    }


def write_requested_reports(rows, report_format):
    """CLI format seçimine göre CSV ve/veya HTML raporları oluşturur."""
    created_reports = []

    if report_format in {"detailed", "both", "all"}:
        path = write_csv_report(rows, OUTPUT_DIRECTORY)
        created_reports.append(("Ayrıntılı CSV", path))

    if report_format in {"summary", "both", "all"}:
        path = write_summary_csv_report(rows, OUTPUT_DIRECTORY)
        created_reports.append(("Özet CSV", path))

    if report_format in {"html", "all"}:
        path = write_html_report(rows, OUTPUT_DIRECTORY)
        created_reports.append(("HTML", path))

    return created_reports


def main():
    parser = create_argument_parser()
    args = parser.parse_args()

    try:
        queries = build_queries(args.vendor, args.ports, args.countries)
    except (TypeError, ValueError) as error:
        parser.error(str(error))

    validate_execution_limits(parser, queries, args.max_queries, args.pages)
    print_queries(queries, args.pages)

    if not args.execute:
        print("\nÖn izleme tamamlandı.")
        print("Shodan API isteği gönderilmedi.")
        print("Gerçek arama için --execute ekleyin.")
        return

    try:
        api_key = load_api_key()
        fingerprints = load_fingerprints(FINGERPRINT_FILE)
        cves = load_cves(CVE_FILE)
    except (RuntimeError, FileNotFoundError, ValueError) as error:
        print(f"Başlatma hatası: {error}", file=sys.stderr)
        raise SystemExit(1) from None

    result = run_queries(api_key, queries, fingerprints, cves, args.pages)
    rows = result["rows"]

    if not rows:
        print("\nRaporlanabilecek kayıt bulunamadı.", file=sys.stderr)
        raise SystemExit(1)

    reports = write_requested_reports(rows, args.format)
    recognized_count = sum(
        str(row.get("matched", "")).strip().upper() == "TRUE" for row in rows
    )
    candidate_count = sum(
        str(row.get("cve_match_status", "")).strip().lower() == "candidate"
        for row in rows
    )

    print("\nÇalışma özeti:")
    print(f"- Başarılı sorgu: {result['successful_query_count']}")
    print(f"- Başarısız sorgu: {result['failed_query_count']}")
    print(f"- Alınan Shodan sayfası: {result['requested_page_count']}")
    print(f"- Benzersiz kayıt: {len(rows)}")
    print(f"- Tanınan cihaz: {recognized_count}")
    print(f"- Aday CVE bulunan cihaz: {candidate_count}")
    print("\nOluşturulan raporlar:")
    for report_name, report_path in reports:
        print(f"- {report_name}: {report_path}")


if __name__ == "__main__":
    main()