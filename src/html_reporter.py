from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from string import Template

from src.paths import application_path


TEMPLATE_FILE = application_path(
    "templates",
    "report_template.html"
)


def _is_true(value):
    return (
        str(value)
        .strip()
        .upper()
        == "TRUE"
    )


def _count_values(
    rows,
    field,
    separator=None
):
    counts = Counter()

    for row in rows:
        raw = str(
            row.get(
                field,
                ""
            )
            or ""
        )

        values = (
            raw.split(separator)
            if separator
            else [raw]
        )

        for value in values:
            cleaned = value.strip()

            if cleaned:
                counts[cleaned] += 1

    return counts


def _render_list(
    counts,
    empty_text
):
    if not counts:
        return (
            '<li class="empty">'
            f"{escape(empty_text)}"
            "</li>"
        )

    return "".join(
        (
            "<li>"
            f"<span>{escape(str(name))}</span>"
            f"<strong>{count}</strong>"
            "</li>"
        )
        for name, count in (
            counts.most_common()
        )
    )


def _get_query_totals(rows):
    totals = {}

    for row in rows:
        query = str(
            row.get(
                "query",
                ""
            )
            or ""
        ).strip()

        if not query:
            continue

        try:
            total = int(
                row.get(
                    "shodan_total",
                    0
                )
                or 0
            )

        except (
            TypeError,
            ValueError
        ):
            total = 0

        totals[query] = max(
            totals.get(
                query,
                0
            ),
            total
        )

    return totals


def _render_queries(rows):
    totals = _get_query_totals(
        rows
    )

    if not totals:
        return (
            '<li class="empty">'
            "Sorgu bilgisi bulunmuyor."
            "</li>"
        )

    return "".join(
        (
            "<li>"
            f"<code>{escape(query)}</code>"
            f"<strong>{total:,}</strong>"
            "</li>"
        )
        for query, total in (
            totals.items()
        )
    )


def _render_evidence_cell(row):
    """
    Ana tablo satırında yalnızca kısa kanıt
    özetini gösterir. Uzun açıklama ayrı ve
    tam genişlikte bir satırda gösterilir.
    """

    confidence = str(
        row.get(
            "confidence",
            ""
        )
        or ""
    ).strip()

    score = row.get(
        "match_score",
        ""
    )

    maximum_score = row.get(
        "maximum_score",
        ""
    )

    parts = []

    if confidence:
        parts.append(
            "<strong>"
            f"{escape(confidence)}"
            "</strong>"
        )
    else:
        parts.append(
            "<strong>-</strong>"
        )

    if (
        score not in ("", None)
        and maximum_score
        not in ("", None)
    ):
        parts.append(
            '<div class="evidence-score">'
            "Skor: "
            f"{escape(str(score))}/"
            f"{escape(str(maximum_score))}"
            "</div>"
        )

    return (
        "<td>"
        + "".join(parts)
        + "</td>"
    )


def _render_table_rows(rows):
    """
    Ana cihaz satırlarını ve her cihazın
    tam genişlikte açılabilir eşleşme
    açıklamasını oluşturur.
    """

    if not rows:
        return (
            '<tr><td colspan="11" '
            'class="empty">'
            "Raporlanabilecek kayıt "
            "bulunmuyor."
            "</td></tr>"
        )

    rendered = []

    before_evidence_fields = [
        "ip",
        "port",
        "application_protocol",
        "vendor",
        "observed_model"
    ]

    after_evidence_fields = [
        "cve_ids",
        "cve_match_levels",
        "highest_severity",
        "recommendations"
    ]

    for row in rows:
        matched = _is_true(
            row.get(
                "matched",
                ""
            )
        )

        css_class = (
            "recognized"
            if matched
            else "unmatched"
        )

        status = (
            "Tanınan"
            if matched
            else "Tanınmayan"
        )

        cells = [
            (
                "<td>"
                f'<span class="badge {css_class}">'
                f"{status}"
                "</span>"
                "</td>"
            )
        ]

        for field in before_evidence_fields:
            value = row.get(
                field,
                ""
            )

            if (
                field
                in {
                    "vendor",
                    "observed_model"
                }
                and not value
            ):
                value = "Bilinmiyor"

            elif not value:
                value = "-"

            cells.append(
                "<td>"
                f"{escape(str(value))}"
                "</td>"
            )

        cells.append(
            _render_evidence_cell(
                row
            )
        )

        for field in after_evidence_fields:
            value = row.get(
                field,
                ""
            )

            if not value:
                value = "-"

            cells.append(
                "<td>"
                f"{escape(str(value))}"
                "</td>"
            )

        rendered.append(
            '<tr class="device-row">'
            + "".join(cells)
            + "</tr>"
        )

        explanation = str(
            row.get(
                "match_explanation",
                ""
            )
            or ""
        ).strip()

        matched_patterns = str(
            row.get(
                "matched_patterns",
                ""
            )
            or ""
        ).strip()

        matched_fields = str(
            row.get(
                "matched_fields",
                ""
            )
            or ""
        ).strip()

        fingerprint_id = str(
            row.get(
                "fingerprint_id",
                ""
            )
            or ""
        ).strip()

        if explanation:
            evidence_items = []

            if fingerprint_id:
                evidence_items.append(
                    "<strong>Fingerprint:</strong> "
                    f"<code>{escape(fingerprint_id)}</code>"
                )

            if matched_patterns:
                evidence_items.append(
                    "<strong>Eşleşen stringler:</strong> "
                    f"{escape(matched_patterns)}"
                )

            if matched_fields:
                evidence_items.append(
                    "<strong>Eşleşen alanlar:</strong> "
                    f"{escape(matched_fields)}"
                )

            evidence_summary = " &nbsp; | &nbsp; ".join(
                evidence_items
            )

            rendered.append(
                '<tr class="evidence-detail-row">'
                '<td colspan="11" '
                'style="padding: 8px 14px 16px 14px;">'
                '<details class="match-details">'
                "<summary>"
                "Bu kayıt neden eşleşti?"
                "</summary>"
                '<div style="'
                "margin-top: 10px;"
                "padding: 12px 14px;"
                "background: #f5f8fc;"
                "border-left: 4px solid #1f6feb;"
                "border-radius: 6px;"
                'line-height: 1.55;">'
                f'<div style="margin-bottom: 8px;">'
                f"{evidence_summary}"
                "</div>"
                f"<div>{escape(explanation)}</div>"
                "</div>"
                "</details>"
                "</td>"
                "</tr>"
            )

    return "".join(
        rendered
    )


def build_html_context(
    rows,
    report_title
):
    """
    Template'e gönderilecek güvenli HTML
    parçalarını ve rapor sayılarını üretir.
    """

    recognized = sum(
        _is_true(
            row.get(
                "matched",
                ""
            )
        )
        for row in rows
    )

    candidate = sum(
        str(
            row.get(
                "cve_match_status",
                ""
            )
        ).lower()
        == "candidate"
        for row in rows
    )

    model_count = sum(
        bool(
            str(
                row.get(
                    "observed_model",
                    ""
                )
            ).strip()
        )
        for row in rows
    )

    build_count = sum(
        bool(
            str(
                row.get(
                    "observed_build_date",
                    ""
                )
            ).strip()
        )
        for row in rows
    )

    return {
        "report_title": escape(
            report_title
        ),
        "generated_at": escape(
            datetime.now(
                timezone.utc
            ).isoformat()
        ),
        "record_count": len(rows),
        "recognized_count": (
            recognized
        ),
        "candidate_count": (
            candidate
        ),
        "model_count": model_count,
        "build_count": build_count,
        "query_items": (
            _render_queries(
                rows
            )
        ),
        "vendor_items": _render_list(
            _count_values(
                rows,
                "vendor"
            ),
            "Tanınan vendor yok."
        ),
        "severity_items": _render_list(
            _count_values(
                rows,
                "highest_severity"
            ),
            "Aday CVE yok."
        ),
        "level_items": _render_list(
            _count_values(
                rows,
                "cve_match_levels",
                " | "
            ),
            "Kanıt seviyesi yok."
        ),
        "table_rows": (
            _render_table_rows(
                rows
            )
        )
    }


def write_html_report(
    rows,
    output_directory="output",
    filename=None,
    report_title=(
        "Shodan IoT Recon Report"
    )
):
    """
    Çevrimdışı açılabilen ve güvenli HTML
    raporu oluşturur.
    """

    if not isinstance(rows, list):
        raise TypeError(
            "Rapor satırları bir liste "
            "olmalıdır."
        )

    if not TEMPLATE_FILE.exists():
        raise FileNotFoundError(
            "HTML template bulunamadı: "
            f"{TEMPLATE_FILE}"
        )

    filename = (
        filename
        or (
            "recon_report_"
            f"{datetime.now():%Y%m%d_%H%M%S}"
            ".html"
        )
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

    template = Template(
        TEMPLATE_FILE.read_text(
            encoding="utf-8"
        )
    )

    html_document = (
        template.safe_substitute(
            build_html_context(
                rows,
                report_title
            )
        )
    )

    report_path.write_text(
        html_document,
        encoding="utf-8"
    )

    return report_path