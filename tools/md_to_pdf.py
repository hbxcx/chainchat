#!/usr/bin/env python3
"""Convert delivery Markdown drafts to pdf (reportlab, embedded CID fonts).

Supports # / ## / ### headings, > quotes, - unordered lists, | tables, --- rules,
inline **bold** and `code`. Usage:
    python3 tools/md_to_pdf.py in.md out.pdf"""
from __future__ import annotations

import re
import sys

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (Paragraph, SimpleDocTemplate, Spacer, Table,
                                TableStyle)

# Prefer embedding real system fonts, so any reader can display the text;
# when unavailable, fall back to the built-in CID font (relies on the reader's Asian font pack).
_TTF_CANDIDATES = [
    ("/System/Library/Fonts/Supplemental/Arial Unicode.ttf", None),
    ("/System/Library/Fonts/Supplemental/Songti.ttc", 0),
    ("/System/Library/Fonts/Hiragino Sans GB.ttc", 0),
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", None),
]

FONT = "STSong-Light"
for path, idx in _TTF_CANDIDATES:
    try:
        import os
        if not os.path.exists(path):
            continue
        kw = {"subfontIndex": idx} if idx is not None else {}
        pdfmetrics.registerFont(TTFont("CCCJK", path, **kw))
        pdfmetrics.registerFontFamily("CCCJK", normal="CCCJK", bold="CCCJK",
                                      italic="CCCJK", boldItalic="CCCJK")
        FONT = "CCCJK"
        break
    except Exception:
        continue

if FONT == "STSong-Light":
    pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))

_INLINE_RE = re.compile(r"(\*\*.+?\*\*|`.+?`)")


def _render_inline(text: str) -> str:
    esc = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    # Escaped marker characters * and ` are unaffected and re-matched
    def repl(m):
        tok = m.group(1)
        if tok.startswith("**"):
            return f"<b>{tok[2:-2]}</b>"
        code = tok[1:-1]
        # Inline code uses the main font, since Courier has no glyphs for non-ASCII text and would render black boxes
        name = "Courier" if all(ord(c) < 128 for c in code) else FONT
        return f'<font name="{name}">{code}</font>'

    return _INLINE_RE.sub(repl, esc)


def _styles():
    base = dict(fontName=FONT, leading=15, fontSize=10)
    return {
        "h1": ParagraphStyle("h1", **{**base, "fontSize": 18, "leading": 22, "spaceAfter": 8}),
        "h2": ParagraphStyle("h2", **{**base, "fontSize": 14, "leading": 18, "spaceBefore": 10, "spaceAfter": 6}),
        "h3": ParagraphStyle("h3", **{**base, "fontSize": 11.5, "leading": 15, "spaceBefore": 6, "spaceAfter": 4}),
        "p": ParagraphStyle("p", **base, spaceAfter=4),
        "li": ParagraphStyle("li", **base, leftIndent=12, spaceAfter=3),
        "quote": ParagraphStyle("quote", **base, leftIndent=16, textColor=colors.grey),
        "cell": ParagraphStyle("cell", **{**base, "fontSize": 8.5, "leading": 11}),
        "cellh": ParagraphStyle("cellh", **{**base, "fontSize": 8.5, "leading": 11}),
    }


def convert(md_path: str, pdf_path: str) -> None:
    with open(md_path, "r", encoding="utf-8") as f:
        lines = f.read().splitlines()

    st = _styles()
    story: list = []
    table_buf: list[list[str]] = []

    def flush_table():
        nonlocal table_buf
        if not table_buf:
            return
        rows = []
        for r in table_buf:
            cells = [c.strip() for c in r.strip().strip("|").split("|")]
            if all(re.fullmatch(r":?-{2,}:?", c or "---") for c in cells):
                continue
            rows.append(cells)
        if not rows:
            table_buf = []
            return
        width = max(len(r) for r in rows)
        data = []
        for i, row in enumerate(rows):
            style = st["cellh"] if i == 0 else st["cell"]
            data.append([Paragraph(_render_inline(row[j] if j < len(row) else ""), style)
                         for j in range(width)])
        avail = 170 * mm
        t = Table(data, colWidths=[avail / width] * width, repeatRows=1)
        t.setStyle(TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EEEEEE")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(t)
        story.append(Spacer(1, 6))
        table_buf = []

    for raw in lines:
        line = raw.rstrip()
        if line.lstrip().startswith("|"):
            table_buf.append(line)
            continue
        flush_table()

        if not line.strip():
            continue
        if line.strip() == "---":
            story.append(Spacer(1, 4))
        elif line.startswith("### "):
            story.append(Paragraph(_render_inline(line[4:].strip()), st["h3"]))
        elif line.startswith("## "):
            story.append(Paragraph(_render_inline(line[3:].strip()), st["h2"]))
        elif line.startswith("# "):
            story.append(Paragraph(_render_inline(line[2:].strip()), st["h1"]))
        elif line.startswith("> "):
            story.append(Paragraph(_render_inline(line[2:].strip()), st["quote"]))
        elif line.lstrip().startswith("- "):
            story.append(Paragraph("• " + _render_inline(line.lstrip()[2:].strip()), st["li"]))
        else:
            story.append(Paragraph(_render_inline(line.strip()), st["p"]))

    flush_table()
    doc = SimpleDocTemplate(pdf_path, pagesize=A4,
                            leftMargin=20 * mm, rightMargin=20 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm)
    doc.build(story)
    print(f"pdf: {pdf_path}")


if __name__ == "__main__":
    convert(sys.argv[1], sys.argv[2])
