# ruff: noqa: RUF001
"""Word report of persisted outcomes with no adapter logs or credential fields."""

from __future__ import annotations

from io import BytesIO

from authsvc.export.guards import FIELDS, validate_report


def build_report(report) -> bytes:
    from docx import Document
    from docx.enum.section import WD_ORIENT
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Cm, Pt

    validate_report(report)
    document = Document()
    document.core_properties.author = ""
    document.core_properties.last_modified_by = ""
    document.core_properties.title = "Отчёт о развёртывании"
    section = document.sections[0]
    section.orientation = WD_ORIENT.LANDSCAPE
    section.page_width, section.page_height = Cm(29.7), Cm(21)
    section.left_margin = section.right_margin = Cm(1.5)
    section.top_margin = section.bottom_margin = Cm(1.5)
    normal = document.styles["Normal"]
    normal.font.name = "Arial"
    normal.font.size = Pt(10)
    document.add_paragraph("Отчёт о развёртывании", "Title")
    document.add_paragraph(
        "Источник данных SQL. В отчёте приведены сохранённые состояния "
        "проектов, сред, планов, запусков и операций, доступные пользователю."
    )
    document.add_paragraph("Дата формирования " + report.generated_at.isoformat())
    titles = {
        "projects": "Проекты",
        "environments": "Среды",
        "plans": "Планы",
        "runs": "Запуски",
        "steps": "Операции",
        "audit": "Аудит",
    }
    for name, fields in FIELDS.items():
        document.add_heading(titles[name], level=1)
        rows = report.sections.get(name, ())
        if not rows:
            document.add_paragraph("Сохранённых записей нет.")
            continue
        table = document.add_table(rows=1, cols=len(fields))
        table.style = "Table Grid"
        for cell, field_name in zip(table.rows[0].cells, fields, strict=True):
            cell.text = field_name
        header = OxmlElement("w:tblHeader")
        table.rows[0]._tr.get_or_add_trPr().append(header)
        for record in rows:
            cells = table.add_row().cells
            for cell, field_name in zip(cells, fields, strict=True):
                value = record.get(field_name)
                cell.text = "" if value is None else str(value)
            no_split = OxmlElement("w:cantSplit")
            table.rows[-1]._tr.get_or_add_trPr().append(no_split)
        for row in table.rows:
            for cell in row.cells:
                for paragraph in cell.paragraphs:
                    for run in paragraph.runs:
                        run.font.size = Pt(8)
        # Repeatable headers and rows that stay together keep long audit tables legible.
        table._tbl.tblPr.append(OxmlElement("w:tblLayout"))
        table._tbl.tblPr[-1].set(qn("w:type"), "fixed")
    output = BytesIO()
    document.save(output)
    return output.getvalue()
