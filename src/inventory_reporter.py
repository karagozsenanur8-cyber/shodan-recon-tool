import csv
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path


NVD_NOTICE = (
    "This product uses data from the NVD API but is not "
    "endorsed or certified by the NVD."
)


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
    "cve_match_statuses",
    "cve_evidence_sources",
    "cvss_sources",
    "cve_match_reasons",
    "online_cve_attempted",
    "online_cve_error",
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
    "candidate_cve_ids",
    "cve_evidence_sources",
    "online_cve_attempted",
    "online_cve_error"
]


STATUS_LABELS = {
    "invalid_inventory": "Envanter hatalı",
    "not_searchable": "Shodan'da aranamaz",
    "lookup_failed": "Sorgu başarısız",
    "not_visible": "Shodan'da görünmüyor",
    "port_not_visible": (
        "IP görünüyor, port görünmüyor"
    ),
    "visible_unrecognized": (
        "Port görünüyor, cihaz tanınmadı"
    ),
    "visible_recognized": "Cihaz tanındı",
    "vendor_mismatch": "Vendor uyuşmazlığı"
}


EVIDENCE_LABELS = {
    "local_database": "Yerel CVE kaydı",
    "inventory_declared": "Envanter vendor/model bilgisi",
    "banner_fingerprint": "Banner fingerprint eşleşmesi",
    "nvd_cpe_match": "NVD CPE eşleşmesi"
}


def flatten_inventory_assets(analysis):
    """
    Envanter analizini CSV ve HTML raporlarında
    kullanılabilecek düz satırlara dönüştürür.
    """

    if not isinstance(analysis, dict):
        raise TypeError(
            "Inventory analysis bir sözlük olmalıdır."
        )

    assets = analysis.get("assets")

    if not isinstance(assets, list):
        raise ValueError(
            "Inventory analysis içinde assets listesi yok."
        )

    rows = []

    for asset in assets:
        if not isinstance(asset, dict):
            continue

        candidates = asset.get(
            "candidate_cves",
            []
        )

        if not isinstance(candidates, list):
            candidates = []

        row = asset.copy()

        row["validation_errors"] = _join_values(
            asset.get(
                "validation_errors",
                []
            )
        )

        row["candidate_cve_ids"] = _join_values(
            asset.get(
                "candidate_cve_ids",
                []
            )
        )

        row["cve_match_levels"] = _join_values(
            candidate.get(
                "match_level",
                ""
            )
            for candidate in candidates
            if isinstance(candidate, dict)
        )

        row["cve_match_statuses"] = _join_values(
            candidate.get(
                "match_status",
                ""
            )
            for candidate in candidates
            if isinstance(candidate, dict)
        )

        row["cve_evidence_sources"] = _join_values(
            candidate.get(
                "evidence_source",
                ""
            )
            for candidate in candidates
            if isinstance(candidate, dict)
        )

        row["cvss_sources"] = _join_values(
            candidate.get(
                "cvss_source",
                ""
            )
            for candidate in candidates
            if isinstance(candidate, dict)
        )

        row["cve_match_reasons"] = _join_values(
            candidate.get(
                "match_reason",
                ""
            )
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
    """
    Her kamera için bütün analiz alanlarını
    içeren ayrıntılı CSV dosyası üretir.
    """

    filename = filename or (
        "inventory_results_"
        f"{datetime.now():%Y%m%d_%H%M%S}.csv"
    )

    rows = flatten_inventory_assets(
        analysis
    )

    return _write_csv(
        rows=rows,
        fields=INVENTORY_DETAIL_FIELDS,
        output_directory=output_directory,
        filename=filename
    )


def write_inventory_summary_csv_report(
    analysis,
    output_directory="output",
    filename=None
):
    """
    Excel'de hızlı inceleme için daha az
    sütun içeren özet CSV dosyası üretir.
    """

    filename = filename or (
        "inventory_summary_"
        f"{datetime.now():%Y%m%d_%H%M%S}.csv"
    )

    rows = flatten_inventory_assets(
        analysis
    )

    return _write_csv(
        rows=rows,
        fields=INVENTORY_SUMMARY_FIELDS,
        output_directory=output_directory,
        filename=filename
    )


def write_inventory_html_report(
    analysis,
    output_directory="output",
    filename=None
):
    """
    Tarayıcıda çevrimdışı açılabilen
    envanter HTML raporu üretir.
    """

    if not isinstance(analysis, dict):
        raise TypeError(
            "Inventory analysis bir sözlük olmalıdır."
        )

    rows = flatten_inventory_assets(
        analysis
    )

    summary = analysis.get(
        "summary",
        {}
    )

    if not isinstance(summary, dict):
        summary = {}

    filename = filename or (
        "inventory_report_"
        f"{datetime.now():%Y%m%d_%H%M%S}.html"
    )

    output_path = Path(
        output_directory
    )

    output_path.mkdir(
        parents=True,
        exist_ok=True
    )

    report_path = (
        output_path / filename
    )

    status_counts = Counter(
        row.get("status", "")
        for row in rows
    )

    status_items = "".join(
        (
            "<li>"
            f"<span>{escape(STATUS_LABELS.get(status, status or 'Bilinmiyor'))}</span>"
            f"<strong>{count}</strong>"
            "</li>"
        )
        for status, count
        in status_counts.most_common()
    )

    if not status_items:
        status_items = (
            "<li>Sonuç bulunmuyor.</li>"
        )

    table_rows = "".join(
        _render_asset_row(row)
        for row in rows
    )

    if not table_rows:
        table_rows = (
            '<tr><td colspan="11">'
            "Raporlanabilecek kamera yok."
            "</td></tr>"
        )

    company = escape(
        str(
            analysis.get("company")
            or "Bilinmeyen Şirket"
        )
    )

    generated_at = escape(
        datetime.now(
            timezone.utc
        ).isoformat()
    )

    nvd_was_used = (
        summary.get(
            "nvd_request_count",
            0
        ) > 0
        or any(
            _row_has_nvd_evidence(row)
            for row in rows
        )
    )

    nvd_notice_html = ""

    if nvd_was_used:
        nvd_notice_html = (
            '<div class="nvd-notice">'
            "<strong>NVD bildirimi:</strong> "
            f"{escape(NVD_NOTICE)}"
            "</div>"
        )

    document = f"""<!doctype html>
<html lang="tr">
<head>
  <meta charset="utf-8">
  <meta
    name="viewport"
    content="width=device-width, initial-scale=1"
  >
  <title>Şirket Kamera Envanteri Raporu</title>

  <style>
    * {{
      box-sizing: border-box;
    }}

    body {{
      margin: 0;
      background: #f3f6fb;
      color: #172033;
      font-family: "Segoe UI", Arial, sans-serif;
    }}

    main {{
      width: min(1500px, 96%);
      margin: 32px auto;
    }}

    h1 {{
      margin-bottom: 4px;
    }}

    h2 {{
      margin-top: 0;
    }}

    .subtitle {{
      color: #60708c;
      margin-top: 0;
    }}

    .warning,
    .nvd-notice {{
      margin: 18px 0;
      padding: 16px;
      border-radius: 8px;
      line-height: 1.6;
    }}

    .warning {{
      background: #fff3cd;
      border-left: 5px solid #e7ad00;
    }}

    .nvd-notice {{
      background: #e8f2ff;
      border-left: 5px solid #2878d0;
    }}

    .cards {{
      display: grid;
      grid-template-columns:
        repeat(auto-fit, minmax(180px, 1fr));
      gap: 14px;
      margin: 20px 0;
    }}

    .card {{
      padding: 18px;
      background: white;
      border: 1px solid #d7dfeb;
      border-radius: 10px;
    }}

    .card strong {{
      display: block;
      color: #1854a3;
      font-size: 28px;
      margin-bottom: 6px;
    }}

    .card span {{
      color: #60708c;
    }}

    section {{
      margin-top: 22px;
      padding: 20px;
      background: white;
      border: 1px solid #d7dfeb;
      border-radius: 10px;
    }}

    ul {{
      list-style: none;
      margin: 0;
      padding: 0;
    }}

    li {{
      display: flex;
      justify-content: space-between;
      padding: 8px 0;
      border-bottom: 1px solid #edf0f5;
    }}

    .table-wrap {{
      overflow-x: auto;
    }}

    table {{
      width: 100%;
      border-collapse: collapse;
      min-width: 1200px;
    }}

    th,
    td {{
      padding: 10px;
      border-bottom: 1px solid #dfe5ef;
      text-align: left;
      vertical-align: top;
    }}

    th {{
      background: #e9eff8;
      white-space: nowrap;
    }}

    tr.ok {{
      background: #f3fff6;
    }}

    tr.bad {{
      background: #fff8f8;
    }}

    .muted {{
      color: #60708c;
      font-size: 13px;
    }}
  </style>
</head>

<body>
<main>
  <h1>Şirket Kamera Envanteri Raporu</h1>

  <p class="subtitle">
    Şirket: {company}<br>
    Rapor zamanı (UTC): {generated_at}
  </p>

  <div class="warning">
    <strong>Teknik sınır:</strong>
    Bu rapor Shodan'ın daha önce topladığı pasif verileri
    kullanır. Bir cihazın görünmemesi cihazın internete kapalı
    olduğunu kesin olarak kanıtlamaz. Aday CVE bulunması da
    cihazın kesin olarak zafiyetli olduğu anlamına gelmez.
    Firmware ve build bilgisi ayrıca doğrulanmalıdır.
  </div>

  {nvd_notice_html}

  <div class="cards">
    {_card(
        "Toplam kamera",
        summary.get(
            "total_asset_count",
            len(rows)
        )
    )}

    {_card(
        "Shodan'da IP görünen",
        summary.get(
            "shodan_visible_count",
            0
        )
    )}

    {_card(
        "Portu görünen",
        summary.get(
            "port_visible_count",
            0
        )
    )}

    {_card(
        "Tanınan cihaz",
        summary.get(
            "recognized_count",
            0
        )
    )}

    {_card(
        "Aday CVE bulunan",
        summary.get(
            "candidate_cve_asset_count",
            0
        )
    )}

    {_card(
        "NVD isteği",
        summary.get(
            "nvd_request_count",
            0
        )
    )}

    {_card(
        "NVD sorgusu denenen",
        summary.get(
            "online_cve_attempted_count",
            0
        )
    )}

    {_card(
        "NVD hatası",
        summary.get(
            "online_cve_error_count",
            0
        )
    )}
  </div>

  <section>
    <h2>Durum dağılımı</h2>
    <ul>{status_items}</ul>
  </section>

  <section>
    <h2>Kamera ve aday CVE sonuçları</h2>

    <p class="muted">
      Kanıt kaynağı, CVE adayının hangi bilgiyle üretildiğini
      gösterir. NVD CPE eşleşmesi firmware doğrulaması değildir.
    </p>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Asset</th>
            <th>Konum</th>
            <th>IP</th>
            <th>Port</th>
            <th>Durum</th>
            <th>Beklenen vendor</th>
            <th>Bulunan vendor</th>
            <th>Model</th>
            <th>Güven</th>
            <th>Aday CVE</th>
            <th>Kanıt kaynağı</th>
          </tr>
        </thead>

        <tbody>
          {table_rows}
        </tbody>
      </table>
    </div>
  </section>
</main>
</body>
</html>
"""

    report_path.write_text(
        document,
        encoding="utf-8"
    )

    return report_path


def _write_csv(
    rows,
    fields,
    output_directory,
    filename
):
    output_path = Path(
        output_directory
    )

    output_path.mkdir(
        parents=True,
        exist_ok=True
    )

    report_path = (
        output_path / filename
    )

    with report_path.open(
        "w",
        encoding="utf-8-sig",
        newline=""
    ) as file:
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
                field: _protect_excel_formula(
                    row.get(
                        field,
                        ""
                    )
                )
                for field in fields
            })

    return report_path


def _join_values(values):
    if values is None:
        return ""

    if isinstance(
        values,
        (str, bytes)
    ):
        values = [values]

    result = []
    used = set()

    for value in values:
        clean_value = str(
            value or ""
        ).replace(
            "\r",
            "\\r"
        ).replace(
            "\n",
            "\\n"
        ).strip()

        key = clean_value.casefold()

        if (
            clean_value
            and key not in used
        ):
            used.add(key)
            result.append(
                clean_value
            )

    return " | ".join(result)


def _protect_excel_formula(value):
    if (
        isinstance(value, str)
        and value.lstrip().startswith(
            ("=", "+", "-", "@")
        )
    ):
        return "'" + value

    return value


def _card(label, value):
    return (
        '<div class="card">'
        f"<strong>{escape(str(value))}</strong>"
        f"<span>{escape(label)}</span>"
        "</div>"
    )


def _row_has_nvd_evidence(row):
    evidence = str(
        row.get(
            "cve_evidence_sources",
            ""
        )
    ).casefold()

    return "nvd_cpe_match" in evidence


def _render_asset_row(row):
    status = str(
        row.get("status")
        or ""
    )

    css_class = (
        "ok"
        if status == "visible_recognized"
        else "bad"
    )

    raw_evidence = str(
        row.get(
            "cve_evidence_sources",
            ""
        )
    )

    evidence_labels = []

    for evidence in raw_evidence.split("|"):
        clean_evidence = evidence.strip()

        if not clean_evidence:
            continue

        evidence_labels.append(
            EVIDENCE_LABELS.get(
                clean_evidence,
                clean_evidence
            )
        )

    evidence_text = (
        " | ".join(evidence_labels)
        or "-"
    )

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
        row.get("candidate_cve_ids", ""),
        evidence_text
    ]

    cells = "".join(
        f"<td>{escape(str(value or '-'))}</td>"
        for value in values
    )

    return (
        f'<tr class="{css_class}">'
        f"{cells}"
        "</tr>"
    )