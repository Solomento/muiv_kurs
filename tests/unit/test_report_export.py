from datetime import UTC, datetime
from io import BytesIO
from xml.etree import ElementTree as ET
from zipfile import ZipFile

import pytest

from authsvc.core.errors import ConfigError

pytestmark = pytest.mark.unit


def stored_report():
    from authsvc.export.report_data import _SQL_PROVENANCE, StoredReport

    return StoredReport(
        {
            "projects": (
                {
                    "id": "p",
                    "name": "=1+1",
                    "description": "+evil",
                    "created_at": "2026-11-05T00:00:00+00:00",
                    "archived_at": None,
                },
            ),
            "environments": (),
            "plans": (),
            "runs": (),
            "steps": (),
            "audit": (),
        },
        datetime(2026, 11, 5, tzinfo=UTC),
        _SQL_PROVENANCE,
    )


def test_xlsx_formula_text_remains_literal_on_reopen():
    from openpyxl import load_workbook

    from authsvc.export.xlsx_report import build_report

    raw = build_report(stored_report())
    book = load_workbook(BytesIO(raw), data_only=False)
    assert book["Projects"]["B2"].value == "'=1+1"
    assert book["Projects"]["C2"].value == "'+evil"
    assert book["Projects"]["B2"].data_type == "s"
    assert book["Projects"]["B2"].quotePrefix is True
    assert not any(cell.data_type == "f" for sheet in book for row in sheet for cell in row)


def test_docx_saved_values_no_raw_logs_or_secret_fields():
    from authsvc.export.docx_report import build_report

    raw = build_report(stored_report())
    with ZipFile(BytesIO(raw)) as archive:
        document = archive.read("word/document.xml").decode("utf-8")
        assert "=1+1" in document
        assert "SQL" in document
        assert "password_scrypt" not in document
        properties = ET.fromstring(archive.read("docProps/core.xml"))
        for tag in (
            "{http://purl.org/dc/elements/1.1/}creator",
            "{http://schemas.openxmlformats.org/package/2006/metadata/core-properties}lastModifiedBy",
        ):
            actor = properties.find(tag)
            assert actor is None or not (actor.text or "").strip()


def test_unstored_input_or_extra_fields_refused():
    from authsvc.export.report_data import _SQL_PROVENANCE, StoredReport
    from authsvc.export.xlsx_report import build_report

    with pytest.raises(ConfigError):
        build_report({"status": "in-memory-success"})
    report = StoredReport(
        {"projects": ({"id": "p", "password": "planted-value"},)},
        datetime(2026, 11, 5, tzinfo=UTC),
        _SQL_PROVENANCE,
    )
    with pytest.raises(ConfigError):
        build_report(report)


@pytest.mark.parametrize("value", ["=1+1", "+CMD", "-CMD", "@SUM(A1)", "\t=1+1"])
def test_formula_guard_handles_all_leading_triggers(value):
    from authsvc.export.guards import literal_text

    assert literal_text(value).startswith("'")
