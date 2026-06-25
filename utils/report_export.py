"""Report export utilities for Markdown and PDF."""

from __future__ import annotations

import io
from datetime import datetime
from pathlib import Path

from config import REPORTS_DIR


def save_markdown_report(content: str, scan_id: str) -> Path:
    """Save markdown report to the reports directory."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    path = REPORTS_DIR / f"security_report_{scan_id}_{timestamp}.md"
    path.write_text(content, encoding="utf-8")
    return path


def pdf_bytes_from_markdown(content: str) -> bytes:
    """Convert markdown report to PDF bytes (pure Python, works on Windows)."""
    import markdown
    from xhtml2pdf import pisa

    html_body = markdown.markdown(
        content,
        extensions=["tables", "fenced_code", "toc"],
    )
    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<style>
@page {{ size: A4; margin: 2cm; }}
body {{ font-family: Helvetica, Arial, sans-serif; line-height: 1.6; }}
h1, h2, h3 {{ color: #1a1a2e; }}
table {{ border-collapse: collapse; width: 100%; margin: 16px 0; }}
th, td {{ border: 1px solid #dddddd; padding: 8px; text-align: left; }}
th {{ background-color: #f4f4f4; }}
code {{ background-color: #f0f0f0; padding: 2px 6px; }}
pre {{ background-color: #f0f0f0; padding: 8px; }}
</style>
</head>
<body>{html_body}</body>
</html>"""

    buffer = io.BytesIO()
    status = pisa.CreatePDF(html, dest=buffer, encoding="utf-8")
    if status.err:
        raise RuntimeError(f"PDF export failed ({status.err})")

    return buffer.getvalue()
