"""Local-only codec regression tests."""
from io import BytesIO

import pyvips
import pytest
from pypdf import PdfReader

from core.metadata_engine import remove_metadata, validate_image
from reports.pdf_layout import Paragraph, SimpleDocTemplate


def test_report_text_is_literal():
    out = BytesIO()
    SimpleDocTemplate(out).build([Paragraph('quote " #panic("unexpected") [content]')])
    assert "panic" in PdfReader(out).pages[0].extract_text()


@pytest.mark.parametrize("ext", ["jpg", "png", "webp", "tif", "gif"])
def test_cleaned_image_decodes_and_preserves_dimensions(tmp_path, ext):
    source = tmp_path / ("source." + ext)
    dest = tmp_path / ("clean." + ext)
    raw = pyvips.Image.black(32, 16, bands=3).write_to_buffer("." + ext)
    source.write_bytes(raw)
    remove_metadata(str(source), str(dest), "all", str(tmp_path))
    clean = validate_image(str(dest), str(tmp_path))
    assert (clean["width"], clean["height"]) == (32, 16)
    assert source.read_bytes() == raw
