"""Persian RTL PDF report (optional ``pdf`` extra: fpdf2 + uharfbuzz).

The core scanner stays zero-dependency; this module imports fpdf2 lazily
and raises :class:`PdfReportError` with a clear Persian message when the
extra or a Persian-capable system font is missing. No font binary is
bundled in the repository: a system font is discovered, or the user can
point at one with ``--font`` / ``BAZOOGUARD_FONT``.
"""

from __future__ import annotations

import os
import textwrap
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .models import ScanResult, Severity
from .scoring import grade, score

_SEVERITY_RGB = {
    Severity.CRITICAL: (220, 38, 38),
    Severity.HIGH: (234, 88, 12),
    Severity.MEDIUM: (217, 119, 6),
    Severity.LOW: (37, 99, 235),
    Severity.INFO: (100, 116, 139),
}
_INK = (15, 23, 42)
_MUTED = (100, 116, 139)
_TEAL = (13, 84, 79)
_LIGHT = (241, 245, 249)

# (regular, bold) candidate pairs; bold falls back to regular when absent.
_FONT_CANDIDATES: tuple[tuple[str, str], ...] = (
    # Vazirmatn, wherever the user installed it
    ("~/.fonts/Vazirmatn-Regular.ttf", "~/.fonts/Vazirmatn-Bold.ttf"),
    ("/usr/share/fonts/truetype/vazirmatn/Vazirmatn-Regular.ttf",
     "/usr/share/fonts/truetype/vazirmatn/Vazirmatn-Bold.ttf"),
    ("/usr/local/share/fonts/Vazirmatn-Regular.ttf",
     "/usr/local/share/fonts/Vazirmatn-Bold.ttf"),
    # Windows (Tahoma ships with every Windows and covers Persian)
    (r"C:\Windows\Fonts\tahoma.ttf", r"C:\Windows\Fonts\tahomabd.ttf"),
    (r"C:\Windows\Fonts\segoeui.ttf", r"C:\Windows\Fonts\segoeuib.ttf"),
    # macOS
    ("/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
     "/System/Library/Fonts/Supplemental/Arial Unicode.ttf"),
    ("/Library/Fonts/Arial Unicode.ttf", "/Library/Fonts/Arial Unicode.ttf"),
    ("/System/Library/Fonts/GeezaPro.ttc", "/System/Library/Fonts/GeezaPro.ttc"),
    # Linux: DejaVu covers both Persian and Latin glyphs; Noto Arabic
    # families lack Latin letters, so they are only a last resort.
    ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
     "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/dejavu/DejaVuSans.ttf",
     "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/TTF/DejaVuSans.ttf", "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf"),
    ("/usr/share/fonts/truetype/noto/NotoNaskhArabic-Regular.ttf",
     "/usr/share/fonts/truetype/noto/NotoNaskhArabic-Bold.ttf"),
    ("/usr/share/fonts/truetype/noto/NotoSansArabic-Regular.ttf",
     "/usr/share/fonts/truetype/noto/NotoSansArabic-Bold.ttf"),
    ("/usr/share/fonts/noto/NotoNaskhArabic-Regular.ttf",
     "/usr/share/fonts/noto/NotoNaskhArabic-Bold.ttf"),
)


class PdfReportError(RuntimeError):
    """PDF report cannot be produced (missing extra or font)."""


def find_font(explicit: str | None = None) -> tuple[Path, Path]:
    """Return (regular, bold) font paths or raise PdfReportError."""
    chosen = explicit or os.environ.get("BAZOOGUARD_FONT")
    if chosen:
        regular = Path(chosen).expanduser()
        if not regular.is_file():
            raise PdfReportError(f"خطا: فونت پیدا نشد: {chosen}")
        bold_guess = regular.with_name(
            regular.name.replace("Regular", "Bold").replace("-regular", "-bold")
        )
        return regular, bold_guess if bold_guess.is_file() else regular
    for regular_name, bold_name in _FONT_CANDIDATES:
        regular = Path(regular_name).expanduser()
        if regular.is_file():
            bold = Path(bold_name).expanduser()
            return regular, bold if bold.is_file() else regular
    raise PdfReportError(
        "خطا: فونت فارسی روی سیستم پیدا نشد. یک فونت فارسی (مثل Vazirmatn یا "
        "Noto Naskh Arabic) نصب کنید یا مسیرش را با --font بدهید."
    )


def _fa_number(value: object) -> str:
    return str(value).translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹"))


def render_pdf(result: ScanResult, font: str | None = None) -> bytes:
    """Render the scored Persian report as PDF bytes."""
    try:
        from fpdf import FPDF
    except ImportError as error:  # pragma: no cover - exercised via message
        raise PdfReportError(
            "خطا: برای گزارش PDF افزونهٔ pdf لازم است:\n"
            "  pip install \"bazooguard[pdf]\"\n"
            "نسخه‌های آمادهٔ Releases این قابلیت را داخلی دارند."
        ) from error
    regular, bold = find_font(font)
    value = score(result.findings)
    counts = result.counts()
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    class Report(FPDF):
        def footer(self) -> None:  # noqa: D102 - fpdf2 hook
            self.set_y(-14)
            self.set_text_shaping(True, direction="rtl")
            self.set_font("report", "", 8)
            self.set_text_color(*_MUTED)
            self.cell(
                0, 8,
                f"بازوگارد {_fa_number(__version__)} · فقط با اجازهٔ صاحب ربات تست کنید"
                f" · صفحهٔ {_fa_number(self.page_no())} از {{nb}}",
                align="C",
            )

    pdf = Report(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.set_margins(15, 14, 15)
    pdf.set_title("گزارش امنیت بازوگارد")
    pdf.set_author("BazooGuard")
    pdf.add_font("report", "", str(regular))
    pdf.add_font("report", "B", str(bold))
    try:
        pdf.set_text_shaping(True)  # complex-text shaping via uharfbuzz
    except Exception as error:  # missing uharfbuzz
        raise PdfReportError(
            "خطا: برای شکل‌دهی درست متن فارسی بستهٔ uharfbuzz لازم است:\n"
            "  pip install \"bazooguard[pdf]\""
        ) from error
    pdf.add_page()
    width = pdf.w - 30  # usable width inside margins

    def rtl(text: str, size: float = 11, bold_text: bool = False,
            color: tuple = _INK, height: float = 6.5, align: str = "R") -> None:
        pdf.set_text_shaping(True, direction="rtl")
        pdf.set_x(pdf.l_margin)
        pdf.set_font("report", "B" if bold_text else "", size)
        pdf.set_text_color(*color)
        pdf.multi_cell(width, height, text, align=align)

    def ltr(text: str, size: float = 9, color: tuple = _INK,
            height: float = 5.5) -> None:
        pdf.set_text_shaping(True, direction="ltr")
        pdf.set_x(pdf.l_margin)
        pdf.set_font("report", "", size)
        pdf.set_text_color(*color)
        for line in text.splitlines() or [""]:
            wrapped = textwrap.wrap(line.expandtabs(4), width=80, subsequent_indent="    ") or [""]
            for chunk in wrapped:
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(width, height, chunk, align="L")

    # Header band
    pdf.set_fill_color(*_INK)
    pdf.rect(0, 0, pdf.w, 46, style="F")
    pdf.set_y(10)
    rtl("گزارش امنیت بازوگارد", size=20, bold_text=True, color=(255, 255, 255), height=10)
    rtl(f"امتیاز امنیت: {_fa_number(value)} از {_fa_number(100)} · درجهٔ {grade(value)}",
        size=13, bold_text=True, color=(45, 212, 191), height=8)
    rtl(f"{_fa_number(result.files_scanned)} فایل بررسی شد",
        size=10, color=(203, 213, 225), height=6)
    pdf.set_y(50)
    ltr(f"{result.target}  ·  {generated}", size=9, color=_MUTED)
    if result.live_url:
        ltr(result.live_url, size=9, color=_MUTED)
    pdf.ln(2)

    # Severity summary strip
    labels = [(Severity.CRITICAL, counts["critical"]), (Severity.HIGH, counts["high"]),
              (Severity.MEDIUM, counts["medium"]), (Severity.LOW, counts["low"])]
    pdf.set_text_shaping(True, direction="rtl")
    cell_w = width / 4
    x_start = pdf.l_margin
    y = pdf.get_y()
    for index, (severity, count) in enumerate(labels):
        x = x_start + (3 - index) * cell_w  # RTL order: critical first on the right
        pdf.set_fill_color(*_SEVERITY_RGB[severity])
        pdf.rect(x + 1, y, cell_w - 2, 13, style="F")
        pdf.set_xy(x + 1, y + 1.5)
        pdf.set_font("report", "B", 11)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(cell_w - 2, 5, f"{severity.label_fa}: {_fa_number(count)}", align="C")
        pdf.set_xy(x + 1, y + 7)
        pdf.set_font("report", "", 8)
        pdf.cell(cell_w - 2, 5, severity.value.upper(), align="C")
    pdf.set_y(y + 17)

    if not result.findings:
        rtl("مشکلی پیدا نشد.", size=13, bold_text=True, color=_TEAL)
        rtl("در بررسی‌های بازوگارد چیزی دیده نشد؛ این تضمین امنیت کامل نیست.")
    for finding in result.sorted_findings():
        if pdf.get_y() > pdf.h - 55:
            pdf.add_page()
        color = _SEVERITY_RGB[finding.severity]
        pdf.set_text_shaping(True, direction="rtl")
        # severity badge + title
        badge_w = 26
        y = pdf.get_y()
        pdf.set_fill_color(*color)
        pdf.rect(pdf.w - 15 - badge_w, y, badge_w, 8, style="F")
        pdf.set_xy(pdf.w - 15 - badge_w, y + 1)
        pdf.set_font("report", "B", 10)
        pdf.set_text_color(255, 255, 255)
        pdf.cell(badge_w, 6, finding.severity.label_fa, align="C")
        pdf.set_xy(15, y)
        pdf.set_font("report", "B", 12)
        pdf.set_text_color(*_INK)
        pdf.cell(width - badge_w - 3, 8, finding.title_fa, align="R")
        pdf.set_y(y + 10)
        where = f"{finding.path}:{finding.line}" if finding.path else "live / general check"
        rtl(f"اطمینان: {finding.confidence.label_fa}", size=9, color=_MUTED, height=5)
        ltr(f"{finding.rule_id}  {where}", size=9, color=_MUTED, height=5)
        if finding.evidence:
            pdf.set_fill_color(254, 242, 242)
            evidence_y = pdf.get_y()
            ltr(finding.evidence, size=9, color=(153, 27, 27), height=5.5)
            pdf.rect(15, evidence_y - 1, width, pdf.get_y() - evidence_y + 2, style="D")
        rtl(f"چرا مهم است؟ {finding.explanation_fa}")
        rtl(f"راه اصلاح: {finding.fix_fa}")
        for label, code in finding.snippets:
            rtl(f"نمونه‌کد اصلاح ({label}):", size=10, bold_text=True, color=_TEAL, height=6)
            pdf.set_fill_color(*_LIGHT)
            code_y = pdf.get_y()
            ltr(code, size=8.5, height=5)
            pdf.rect(15, code_y - 1, width, pdf.get_y() - code_y + 2, style="D")
        pdf.ln(3)
        pdf.set_draw_color(226, 232, 240)
        pdf.line(15, pdf.get_y(), pdf.w - 15, pdf.get_y())
        pdf.ln(4)

    rtl("یادداشت مهم", size=12, bold_text=True, color=_TEAL)
    rtl("این گزارش برای ممیزی مجاز تهیه شده است: فقط روی ربات خودتان یا با اجازهٔ "
        "صریح صاحب آن تست کنید. بازوگارد هرگز توکن ربات را نمی‌خواهد و رمزهای "
        "پیدا‌شده را فقط به‌صورت اثر انگشت نمایش می‌دهد. این گزارش جایگزین تست "
        "نفوذ کامل نیست.")
    return bytes(pdf.output())
