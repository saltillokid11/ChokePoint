"""Convert generated network analysis Markdown reports into styled PDF documents."""

from __future__ import annotations

import argparse
import html
import re
import sys
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

NAVY = colors.HexColor("#0f355c")
BLUE = colors.HexColor("#1d5fa7")
ZEBRA = colors.HexColor("#f3f6fa")
CODE_BG = colors.HexColor("#f4f6f8")
BORDER = colors.HexColor("#d8e0ea")
MUTED = colors.HexColor("#475569")
SEV_COLORS = {
    "HIGH": colors.HexColor("#b91c1c"),
    "MEDIUM": colors.HexColor("#1d5fa7"),
    "INFO": colors.HexColor("#0f766e"),
}


def _md_inline_to_rl(text: str) -> str:
    """Convert basic Markdown inline formatting (**bold**, *italic*, `code`) to ReportLab XML."""
    escaped = html.escape(text)
    # Inline code first (protect content)
    escaped = re.sub(
        r"`([^`]+)`",
        r'<font name="Courier" color="#1d5fa7">\1</font>',
        escaped,
    )
    # Bold
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", escaped)
    # Italic
    escaped = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<i>\1</i>", escaped)
    return escaped


def _build_styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "h1": ParagraphStyle(
            "NetEmH1",
            parent=base["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=20,
            leading=25,
            textColor=NAVY,
            spaceAfter=6,
        ),
        "h2": ParagraphStyle(
            "NetEmH2",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=14,
            leading=18,
            textColor=NAVY,
            spaceBefore=12,
            spaceAfter=4,
            keepWithNext=True,
        ),
        "h3": ParagraphStyle(
            "NetEmH3",
            parent=base["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=11,
            leading=15,
            textColor=BLUE,
            spaceBefore=8,
            spaceAfter=3,
            keepWithNext=True,
        ),
        "body": ParagraphStyle(
            "NetEmBody",
            parent=base["BodyText"],
            fontName="Helvetica",
            fontSize=9.5,
            leading=13.5,
            textColor=colors.HexColor("#1e293b"),
            spaceAfter=4,
        ),
        "italic": ParagraphStyle(
            "NetEmItalic",
            parent=base["BodyText"],
            fontName="Helvetica-Oblique",
            fontSize=9,
            leading=13,
            textColor=MUTED,
            spaceAfter=6,
        ),
        "bullet": ParagraphStyle(
            "NetEmBullet",
            parent=base["BodyText"],
            fontName="Helvetica",
            fontSize=9.5,
            leading=13.5,
            leftIndent=14,
            bulletIndent=4,
            spaceAfter=2,
            textColor=colors.HexColor("#1e293b"),
        ),
        "code": ParagraphStyle(
            "NetEmCode",
            parent=base["Code"],
            fontName="Courier",
            fontSize=7.8,
            leading=10.5,
            textColor=colors.HexColor("#1e293b"),
        ),
        "th": ParagraphStyle(
            "NetEmTH",
            parent=base["BodyText"],
            fontName="Helvetica-Bold",
            fontSize=8.5,
            leading=11,
            textColor=colors.white,
        ),
        "td": ParagraphStyle(
            "NetEmTD",
            parent=base["BodyText"],
            fontName="Helvetica",
            fontSize=8.2,
            leading=10.8,
            textColor=colors.HexColor("#1e293b"),
            wordWrap="CJK",
        ),
    }


def _make_table(rows: list[list[str]], styles: dict[str, ParagraphStyle], page_width: float) -> Table:
    ncols = max(len(r) for r in rows)
    normalized = [r + [""] * (ncols - len(r)) for r in rows]

    table_data: list[list[Any]] = []
    for idx, row in enumerate(normalized):
        style = styles["th"] if idx == 0 else styles["td"]
        table_data.append([Paragraph(_md_inline_to_rl(cell), style) for cell in row])

    # Heuristic column widths proportional to average text length
    weights: list[float] = []
    for c in range(ncols):
        max_len = max(len(normalized[r][c]) for r in range(min(len(normalized), 20)))
        weights.append(max(6.0, min(42.0, float(max_len))))
    total_w = sum(weights) or 1.0
    col_widths = [(w / total_w) * page_width for w in weights]

    tbl = Table(table_data, colWidths=col_widths, repeatRows=1)
    ts = [
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
    ]
    for r in range(1, len(table_data)):
        if r % 2 == 0:
            ts.append(("BACKGROUND", (0, r), (-1, r), ZEBRA))
    tbl.setStyle(TableStyle(ts))
    return tbl


def _draw_footer(canvas: Any, doc: Any) -> None:
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(MUTED)
    canvas.drawRightString(letter[0] - 0.65 * inch, 0.4 * inch, f"Page {doc.page}")
    canvas.drawString(0.65 * inch, 0.4 * inch, "ChokePoint — Network Traffic Analysis Report")
    canvas.restoreState()


def markdown_to_pdf(md_path: str | Path, pdf_path: str | Path | None = None) -> Path:
    """Convert a Markdown summary file into a styled PDF."""
    src = Path(md_path).resolve()
    if not src.exists():
        raise FileNotFoundError(f"Markdown file not found: {src}")

    out = Path(pdf_path).resolve() if pdf_path else src.with_suffix(".pdf")
    styles = _build_styles()
    usable_width = letter[0] - 1.3 * inch

    doc = SimpleDocTemplate(
        str(out),
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=src.stem,
    )

    story: list[Any] = []
    lines = src.read_text(encoding="utf-8", errors="replace").splitlines()
    i = 0
    while i < len(lines):
        raw_line = lines[i]
        stripped = raw_line.strip()

        if not stripped:
            i += 1
            continue

        # Horizontal rule
        if stripped in ("---", "***", "___"):
            story.append(Spacer(1, 4))
            story.append(HRFlowable(width="100%", thickness=0.6, color=BORDER, spaceBefore=2, spaceAfter=6))
            i += 1
            continue

        # Code block
        if stripped.startswith("```"):
            code_lines: list[str] = []
            i += 1
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            i += 1  # consume closing fence
            code_text = "\n".join(code_lines) or " "
            pre = Preformatted(code_text, styles["code"])
            box = Table([[pre]], colWidths=[usable_width])
            box.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, -1), CODE_BG),
                        ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
                        ("TOPPADDING", (0, 0), (-1, -1), 6),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                        ("LEFTPADDING", (0, 0), (-1, -1), 8),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ]
                )
            )
            story.append(box)
            story.append(Spacer(1, 6))
            continue

        # Markdown Table
        if stripped.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s:-]+\|", lines[i + 1].strip()):
            table_rows: list[list[str]] = []
            header_cells = [c.strip() for c in stripped.strip("|").split("|")]
            table_rows.append(header_cells)
            i += 2  # skip separator row
            while i < len(lines) and lines[i].strip().startswith("|"):
                row_cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                table_rows.append(row_cells)
                i += 1
            story.append(_make_table(table_rows, styles, usable_width))
            story.append(Spacer(1, 8))
            continue

        # Headings
        if stripped.startswith("# "):
            story.append(Paragraph(_md_inline_to_rl(stripped[2:].strip()), styles["h1"]))
            story.append(HRFlowable(width="100%", thickness=1.5, color=NAVY, spaceBefore=2, spaceAfter=8))
            i += 1
            continue

        if stripped.startswith("## "):
            story.append(Paragraph(_md_inline_to_rl(stripped[3:].strip()), styles["h2"]))
            i += 1
            continue

        if stripped.startswith("### "):
            heading_text = stripped[4:].strip()
            m_sev = re.match(r"^\[(HIGH|MEDIUM|INFO)\]\s*(.+)$", heading_text)
            if m_sev:
                sev, title = m_sev.group(1), m_sev.group(2)
                hex_c = SEV_COLORS.get(sev, BLUE).hexval()[2:]
                formatted = f'<font color="#{hex_c}">&#9632; {sev}:</font> {html.escape(title)}'
                story.append(Paragraph(formatted, styles["h3"]))
            else:
                story.append(Paragraph(_md_inline_to_rl(heading_text), styles["h3"]))
            i += 1
            continue

        # Bullet item
        if stripped.startswith("- ") or stripped.startswith("* "):
            bullet_text = stripped[2:].strip()
            story.append(Paragraph(_md_inline_to_rl(bullet_text), styles["bullet"], bulletText="•"))
            i += 1
            continue

        # Italicized subtitle / note line
        if stripped.startswith("*") and stripped.endswith("*") and not stripped.startswith("**") and len(stripped) > 2:
            story.append(Paragraph(_md_inline_to_rl(stripped[1:-1]), styles["italic"]))
            i += 1
            continue

        # Regular paragraph
        story.append(Paragraph(_md_inline_to_rl(stripped), styles["body"]))
        i += 1

    doc.build(story, onFirstPage=_draw_footer, onLaterPages=_draw_footer)
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert a Markdown network summary report to a styled PDF.")
    parser.add_argument("markdown", help="Path to the .md summary file")
    parser.add_argument("-o", "--output", help="Optional output .pdf file path")
    args = parser.parse_args(argv)

    try:
        out = markdown_to_pdf(args.markdown, pdf_path=args.output)
        print(f"PDF saved to: {out}")
        return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
