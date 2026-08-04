import csv
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path


INVENTORY_DETAIL_FIELDS = [
    "asset_id",
    "location",
    "public_ip",
    "public_port",
    "status",
    "inventory_valid",
    "validation_errors",
    "shodan_visible",
    "port_visible",
    "shodan_last_update",
    "organization",
    "expected_vendor",
    "observed_vendor",
    "vendor_matches_inventory",
    "device_matched",
    "device_type",
    "fingerprint_id",
    "confidence",
    "confidence_score",
    "inventory_model",
    "observed_product",
    "inventory_firmware_version",
    "observed_version",
    "inventory_build_date",
    "banner_count",
    "candidate_cve_count",
    "candidate_cve_ids",
    "cve_match_levels",
    "cve_match_reasons",
    "lookup_error"
]


INVENTORY_SUMMARY_FIELDS = [
    "asset_id",
    "location",
    "public_ip",
    "public_port",
    "status",
    "shodan_visible",
    "port_visible",
    "expected_vendor",
    "observed_vendor",
    "inventory_model",
    "confidence",
    "candidate_cve_count",
    "candidate_cve_ids"
]


STATUS_LABELS = {
    "invalid_inventory": "Envanter hatalı",
    "not_searchable": "Shodan'da aranamaz",
    "lookup_failed": "Sorgu başarısız",
    "not_visible": "Shodan'da görünmüyor",
    "port_not_visible": "IP görünüyor, port görünmüyor",
    "visible_unrecognized": "Port görünüyor, cihaz tanınmadı",
    "visible_recognized": "Cihaz tanındı",
    "vendor_mismatch": "Vendor uyuşmazlığı"
}


def flatten_inventory_assets(analysis):
    """Envanter analizini CSV/HTML için düz satırlara dönüştürür."""

    if not isinstance(analysis, dict):
        raise TypeError("Inventory analysis bir sözlük olmalıdır.")

    assets = analysis.get("assets")
    if not isinstance(assets, list):
        raise ValueError("Inventory analysis içinde assets listesi yok.")

    rows = []

    for asset in assets:
        if not isinstance(asset, dict):
            continue

        candidates = asset.get("candidate_cves", [])
        if not isinstance(candidates, list):
            candidates = []

        row = asset.copy()
        row["validation_errors"] = _join_values(
            asset.get("validation_errors", [])
        )
        row["candidate_cve_ids"] = _join_values(
            asset.get("candidate_cve_ids", [])
        )
        row["cve_match_levels"] = _join_values(
            candidate.get("match_level", "")
            for candidate in candidates
            if isinstance(candidate, dict)
        )
        row["cve_match_reasons"] = _join_values(
            candidate.get("match_reason", "")
            for candidate in candidates
            if isinstance(candidate, dict)
        )
        row["status_label"] = STATUS_LABELS.get(
            asset.get("status", ""),
            asset.get("status", "")
        )
        rows.append(row)

    return rows


def write_inventory_csv_report(
    analysis,
    output_directory="output",
    filename=None
):
    """Her kamera için bütün analiz alanlarını içeren CSV üretir."""

    filename = filename or (
        f"inventory_results_{datetime.now():%Y%m%d_%H%M%S}.csv"
    )
    rows = flatten_inventory_assets(analysis)
    return _write_csv(
        rows,
        INVENTORY_DETAIL_FIELDS,
        output_directory,
        filename
    )


def write_inventory_summary_csv_report(
    analysis,
    output_directory="output",
    filename=None
):
    """Excel'de hızlı inceleme için daraltılmış envanter CSV'si üretir."""

    filename = filename or (
        f"inventory_summary_{datetime.now():%Y%m%d_%H%M%S}.csv"
    )
    rows = flatten_inventory_assets(analysis)
    return _write_csv(
        rows,
        INVENTORY_SUMMARY_FIELDS,
        output_directory,
        filename
    )


def write_inventory_html_report(
    analysis,
    output_directory="output",
    filename=None
):
    """Envanter kontrolü için çevrimdışı açılabilen HTML raporu üretir."""

    rows = flatten_inventory_assets(analysis)
    summary = analysis.get("summary", {})
    if not isinstance(summary, dict):
        summary = {}

    filename = filename or (
        f"inventory_report_{datetime.now():%Y%m%d_%H%M%S}.html"
    )
    output_path = Path(output_directory)
    output_path.mkdir(parents=True, exist_ok=True)
    report_path = output_path / filename

    status_counts = Counter(row.get("status", "") for row in rows)
    status_items = "".join(
        "<li><span>"
        + escape(STATUS_LABELS.get(status, status or "Bilinmiyor"))
        + "</span><strong>"
        + str(count)
        + "</strong></li>"
        for status, count in status_counts.most_common()
    ) or "<li>Sonuç bulunmuyor.</li>"

    table_rows = "".join(_render_asset_row(row) for row in rows)
    if not table_rows:
        table_rows = (
            '<tr><td colspan="10">Raporlanabilecek kamera yok.</td></tr>'
        )

    company = escape(str(analysis.get("company") or "Bilinmeyen şirket"))
    generated_at = escape(datetime.now(timezone.utc).isoformat())

    document = f"""<!doctype html>
<html lang="tr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Şirket Kamera Shodan Raporu</title>
  <style>
    body {{ font-family: Segoe UI, Arial, sans-serif; margin: 0; background: #f3f6fb; color: #172033; }}
    main {{ max-width: 1400px; margin: auto; padding: 28px; }}
    h1 {{ margin-bottom: 4px; }} .muted {{ color: #65728a; }}
    .warning {{ padding: 14px; background: #fff4ce; border-left: 5px solid #e4aa00; margin: 20px 0; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; }}
    .card, section {{ background: white; border: 1px solid #d8e0ec; border-radius: 10px; padding: 16px; margin-top: 16px; }}
    .card strong {{ display: block; font-size: 28px; color: #1553a6; }}
    ul {{ list-style: none; padding: 0; }} li {{ display: flex; justify-content: space-between; padding: 5px 0; }}
    .table-wrap {{ overflow-x: auto; }} table {{ width: 100%; border-collapse: collapse; min-width: 1100px; }}
    th, td {{ border-bottom: 1px solid #e1e6ef; text-align: left; padding: 9px; vertical-align: top; }}
    th {{ background: #e8eef8; }} code {{ white-space: nowrap; }}
    .ok {{ color: #08783e; font-weight: 700; }} .bad {{ color: #b42318; font-weight: 700; }}
  </style>
</head>
<body><main>
  <h1>Şirket Kamera Shodan Raporu</h1>
  <div class="muted">{company} · {generated_at}</div>
  <div class="warning"><strong>Teknik sınır:</strong> Bu rapor Shodan'ın pasif verisini gösterir. Bir kaydın görünmemesi cihazın internete kapalı olduğunu kesin kanıtlamaz; aday CVE kaydı da doğrulanmış zafiyet değildir.</div>
  <div class="cards">
    {_card("Toplam kamera", summary.get("total_asset_count", len(rows)))}
    {_card("Shodan'da IP görünen", summary.get("shodan_visible_count", 0))}
    {_card("Portu görünen", summary.get("port_visible_count", 0))}
    {_card("Tanınan cihaz", summary.get("recognized_count", 0))}
    {_card("Aday CVE bulunan", summary.get("candidate_cve_asset_count", 0))}
    {_card("Sorgulanan benzersiz IP", summary.get("unique_public_ip_query_count", 0))}
  </div>
  <section><h2>Durum dağılımı</h2><ul>{status_items}</ul></section>
  <section><h2>Kamera sonuçları</h2><div class="table-wrap"><table>
    <thead><tr><th>Asset</th><th>Konum</th><th>IP</th><th>Port</th><th>Durum</th><th>Beklenen vendor</th><th>Bulunan vendor</th><th>Model</th><th>Güven</th><th>Aday CVE</th></tr></thead>
    <tbody>{table_rows}</tbody>
  </table></div></section>
</main></body></html>"""

    report_path.write_text(document, encoding="utf-8")
    return report_path


def _write_csv(rows, fields, output_directory, filename):
    output_path = Path(output_directory)
    output_path.mkdir(parents=True, exist_ok=True)
    report_path = output_path / filename

    with report_path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fields,
            delimiter=";",
            extrasaction="ignore",
            lineterminator="\n"
        )
        writer.writeheader()
        for row in rows:
            writer.writerow({
                field: _protect_excel_formula(row.get(field, ""))
                for field in fields
            })

    return report_path


def _join_values(values):
    if values is None:
        return ""
    if isinstance(values, (str, bytes)):
        values = [values]

    result = []
    used = set()
    for value in values:
        clean_value = str(value or "").replace("\r", "\\r").replace(
            "\n", "\\n"
        ).strip()
        key = clean_value.casefold()
        if clean_value and key not in used:
            used.add(key)
            result.append(clean_value)
    return " | ".join(result)


def _protect_excel_formula(value):
    if isinstance(value, str) and value.lstrip().startswith(
        ("=", "+", "-", "@")
    ):
        return "'" + value
    return value


def _card(label, value):
    return (
        '<div class="card"><strong>'
        + escape(str(value))
        + "</strong><span>"
        + escape(label)
        + "</span></div>"
    )


def _render_asset_row(row):
    status = str(row.get("status") or "")
    css_class = "ok" if status == "visible_recognized" else "bad"
    values = [
        row.get("asset_id", ""),
        row.get("location", ""),
        row.get("public_ip", ""),
        row.get("public_port", ""),
        row.get("status_label", ""),
        row.get("expected_vendor", ""),
        row.get("observed_vendor", ""),
        row.get("inventory_model", ""),
        row.get("confidence", ""),
        row.get("candidate_cve_ids", "")
    ]
    cells = "".join(f"<td>{escape(str(value or '-'))}</td>" for value in values)
    return f'<tr class="{css_class}">{cells}</tr>'