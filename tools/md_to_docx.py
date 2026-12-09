#!/usr/bin/env python3
"""Convert delivery Markdown drafts to docx (python-docx).

Supports # / ## / ### headings, > quotes, - unordered lists, | tables, --- rules,
inline **bold** and `code`. Usage:
    python3 tools/md_to_docx.py in.md out.docx"""
from __future__ import annotations

import re
import sys

from docx import Document
from docx.shared import Pt

_INLINE_RE = re.compile(r"(\*\*.+?\*\*|`.+?`)")


def _add_runs(paragraph, text: str) -> None:
    for part in _INLINE_RE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**"):
            r = paragraph.add_run(part[2:-2])
            r.bold = True
        elif part.startswith("`") and part.endswith("`"):
            r = paragraph.add_run(part[1:-1])
            r.font.name = "Courier New"
        else:
            paragraph.add_run(part)


def _flush_table(doc, rows):
    if not rows:
        return
    parsed = []
    for line in rows:
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        parsed.append(cells)
    # Drop separator rows |---|---|
    parsed = [r for r in parsed if not all(re.fullmatch(r":?-{2,}:?", c or "---") for c in r)]
    if not parsed:
        return
    width = max(len(r) for r in parsed)
    table = doc.add_table(rows=len(parsed), cols=width)
    table.style = "Table Grid"
    for i, row in enumerate(parsed):
        for j in range(width):
            cell = table.cell(i, j)
            cell.text = ""
            p = cell.paragraphs[0]
            _add_runs(p, row[j] if j < len(row) else "")
            if i == 0:
                for r in p.runs:
                    r.bold = True
    doc.add_paragraph()


def convert(md_path: str, docx_path: str) -> None:
    with open(md_path, "r", encoding="utf-8") as f:
        lines = f.read().splitlines()

    doc = Document()
    normal = doc.styles["Normal"]
    normal.font.name = "Helvetica"
    normal.font.size = Pt(10.5)

    table_buf: list[str] = []
    for raw in lines:
        line = raw.rstrip()
        if line.lstrip().startswith("|"):
            table_buf.append(line)
            continue
        if table_buf:
            _flush_table(doc, table_buf)
            table_buf = []

        if not line.strip():
            continue
        if line.strip() == "---":
            doc.add_paragraph("────────────────────")
        elif line.startswith("### "):
            doc.add_paragraph(line[4:].strip(), style="Heading 3")
        elif line.startswith("## "):
            doc.add_paragraph(line[3:].strip(), style="Heading 2")
        elif line.startswith("# "):
            doc.add_paragraph(line[2:].strip(), style="Heading 1")
        elif line.startswith("> "):
            p = doc.add_paragraph(style="Normal")
            p.paragraph_format.left_indent = Pt(18)
            _add_runs(p, line[2:].strip())
            for r in p.runs:
                r.italic = True
        elif line.lstrip().startswith("- "):
            p = doc.add_paragraph(style="List Bullet")
            _add_runs(p, line.lstrip()[2:].strip())
        else:
            p = doc.add_paragraph(style="Normal")
            _add_runs(p, line.strip())

    if table_buf:
        _flush_table(doc, table_buf)

    doc.save(docx_path)
    print(f"docx: {docx_path}")


if __name__ == "__main__":
    convert(sys.argv[1], sys.argv[2])
