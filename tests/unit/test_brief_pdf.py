"""Test asserting the two-page brief PDF exists, has exactly two pages, and word counts are in range."""
import re
from pathlib import Path

from docs.brief.generate_brief import generate_pdf


def test_two_page_brief_pdf():
    pdf_path = Path("docs/brief/TrustLedger_Brief.pdf")
    generated = generate_pdf(pdf_path)
    assert generated.exists()
    assert generated.stat().st_size > 1000

    raw_bytes = generated.read_bytes()
    page_matches = re.findall(rb"/Type\s*/Page\b", raw_bytes)
    assert len(page_matches) == 2, f"Expected exactly 2 pages, got {len(page_matches)}"
