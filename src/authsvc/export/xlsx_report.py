"""XLSX export with text cells protected against formula interpretation."""

from __future__ import annotations

from io import BytesIO

from authsvc.export.guards import FIELDS, literal_text, validate_report


def build_report(report) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    validate_report(report)
    book = Workbook()
    book.remove(book.active)
    book.properties.creator = ""
    book.properties.lastModifiedBy = ""
    book.properties.title = "Deployment stored results"
    for section, fields in FIELDS.items():
        sheet = book.create_sheet(section.title())
        sheet.append(list(fields))
        for cell in sheet[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="24445C")
            cell.alignment = Alignment(wrap_text=True, vertical="top")
        for row in report.sections.get(section, ()):
            sheet.append([row.get(name) for name in fields])
            for cell in sheet[sheet.max_row]:
                if isinstance(cell.value, str):
                    cell.value = literal_text(cell.value)
                    cell.data_type = "s"
                    cell.quotePrefix = True
                cell.alignment = Alignment(wrap_text=True, vertical="top")
        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = sheet.dimensions
        for column, name in enumerate(fields, 1):
            sheet.column_dimensions[get_column_letter(column)].width = (
                38 if name.endswith("_id") or name == "id" else 26
            )
        sheet.sheet_properties.pageSetUpPr.fitToPage = True
        sheet.page_setup.orientation = "landscape"
        sheet.page_setup.fitToWidth = 1
        sheet.page_setup.fitToHeight = 0
    output = BytesIO()
    book.save(output)
    return output.getvalue()
