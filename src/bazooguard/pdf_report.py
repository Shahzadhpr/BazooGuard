"""Persian RTL PDF report (optional ``pdf`` extra: fpdf2 + uharfbuzz).

The core scanner stays zero-dependency; this module imports fpdf2 lazily
and raises :class:`PdfReportError` with a clear English message when the
extra is missing. The Vazirmatn font (SIL OFL, see
``assets/fonts/OFL.txt``) is bundled with the package so the report looks
the same on every system; ``--font`` / ``BAZOOGUARD_FONT`` still override
it, and system fonts remain a fallback if the bundled files are absent.
"""

from __future__ import annotations

import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .models import Finding, ScanResult, Severity
from .scoring import grade, score

_SEVERITY_RGB = {
    Severity.CRITICAL: (220, 38, 38),
    Severity.HIGH: (234, 88, 12),
    Severity.MEDIUM: (202, 138, 4),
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


def bundled_font() -> tuple[Path, Path] | None:
    """Return the bundled Vazirmatn (regular, bold) paths, if present.

    Works from a source checkout, an installed wheel (package data), and a
    PyInstaller onefile binary (fonts added with ``--add-data`` land under
    ``sys._MEIPASS/bazooguard/assets/fonts``).
    """
    roots: list[Path] = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        roots.append(Path(meipass) / "bazooguard" / "assets" / "fonts")
    try:
        from importlib.resources import files

        roots.append(Path(str(files(__package__) / "assets" / "fonts")))
    except Exception:  # pragma: no cover - resources unavailable
        pass
    roots.append(Path(__file__).resolve().parent / "assets" / "fonts")
    for root in roots:
        regular = root / "Vazirmatn-Regular.ttf"
        bold = root / "Vazirmatn-Bold.ttf"
        if regular.is_file():
            return regular, bold if bold.is_file() else regular
    return None


def find_font(explicit: str | None = None) -> tuple[Path, Path]:
    """Return (regular, bold) font paths or raise PdfReportError.

    Priority: explicit ``--font`` / ``BAZOOGUARD_FONT``, then the bundled
    Vazirmatn, then system fonts as a fallback.
    """
    chosen = explicit or os.environ.get("BAZOOGUARD_FONT")
    if chosen:
        regular = Path(chosen).expanduser()
        if not regular.is_file():
            raise PdfReportError(f"Error: font not found: {chosen}")
        bold_guess = regular.with_name(
            regular.name.replace("Regular", "Bold").replace("-regular", "-bold")
        )
        return regular, bold_guess if bold_guess.is_file() else regular
    bundled = bundled_font()
    if bundled is not None:
        return bundled
    for regular_name, bold_name in _FONT_CANDIDATES:
        regular = Path(regular_name).expanduser()
        if regular.is_file():
            bold = Path(bold_name).expanduser()
            return regular, bold if bold.is_file() else regular
    raise PdfReportError(
        "Error: no Persian font found on this system. Install one "
        "(e.g. Vazirmatn or Noto Naskh Arabic) or pass its path with --font."
    )


def _fa_number(value: object) -> str:
    return str(value).translate(str.maketrans("0123456789", "۰۱۲۳۴۵۶۷۸۹"))


_LRI, _PDI = "\u2066", "\u2069"  # left-to-right isolate / pop directional isolate
# A Latin run: identifiers, dotted names, env vars, paths, header names, URLs.
_LATIN_RUN = re.compile(
    r"[A-Za-z][A-Za-z0-9_]*(?:[.\-/+][A-Za-z0-9_]+)*"
    r"(?:\s*[:=]\s*[A-Za-z0-9_*.\-/+]+)?"
)


def isolate_latin(text: str) -> str:
    """Wrap Latin runs in bidi isolates so they render LTR inside Persian.

    Without this, some fonts/shapers print e.g. ``initDataUnsafe`` reversed
    when it sits inside a right-to-left paragraph.
    """
    return _LATIN_RUN.sub(lambda m: f"{_LRI}{m.group(0)}{_PDI}", text)


def _preferred_snippet(finding: Finding) -> tuple[str, str] | None:
    """Pick the single most relevant fix snippet for the finding's file."""
    if not finding.snippets:
        return None
    path = finding.path.lower()
    if path.endswith(".py"):
        wanted = "python"
    elif any(hint in path for hint in ("worker", "wrangler")):
        wanted = "cloudflare"
    elif path.endswith((".js", ".ts", ".jsx", ".tsx", ".html", ".mjs")):
        wanted = "node"
    else:
        wanted = ""
    for label, code in finding.snippets:
        if wanted and wanted in label.lower():
            return label, code
    return finding.snippets[0]


def _score_color(value: int) -> tuple[int, int, int]:
    if value >= 90:
        return (22, 163, 74)
    if value >= 75:
        return (13, 148, 136)
    if value >= 55:
        return (217, 119, 6)
    if value >= 35:
        return (234, 88, 12)
    return (220, 38, 38)


def render_pdf(result: ScanResult, font: str | None = None) -> bytes:
    """Render the scored Persian report as PDF bytes."""
    try:
        from fpdf import FPDF
    except ImportError as error:  # pragma: no cover - exercised via message
        raise PdfReportError(
            "Error: the PDF report needs the pdf extra:\n"
            "  pip install \"bazooguard[pdf]\"\n"
            "The ready-made Releases binaries include it."
        ) from error
    regular, bold = find_font(font)
    value = score(result.findings)
    counts = result.counts()
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    project = Path(result.target.rstrip("/\\")).name or result.target

    class Report(FPDF):
        def footer(self) -> None:  # noqa: D102 - fpdf2 hook
            self.set_draw_color(226, 232, 240)
            self.line(15, self.h - 16, self.w - 15, self.h - 16)
            self.set_y(-14)
            self.set_text_shaping(True, direction="rtl")
            self.set_font("report", "", 8)
            self.set_text_color(*_MUTED)
            self.cell(
                0, 8,
                isolate_latin(
                    f"بازوگارد نسخهٔ {_fa_number(__version__)} · "
                    f"فقط با اجازهٔ صاحب ربات تست کنید · "
                    f"صفحهٔ {_fa_number(self.page_no())}"
                ),
                align="C",
            )

    pdf = Report(orientation="P", unit="mm", format="A4")
    pdf.set_auto_page_break(auto=True, margin=20)
    pdf.set_margins(15, 14, 15)
    pdf.set_title("گزارش امنیت بازوگارد")
    pdf.set_author("BazooGuard")
    pdf.add_font("report", "", str(regular))
    pdf.add_font("report", "B", str(bold))
    try:
        pdf.set_text_shaping(True)  # complex-text shaping via uharfbuzz
    except Exception as error:  # missing uharfbuzz
        raise PdfReportError(
            "Error: correct Persian text shaping needs the uharfbuzz "
            "package:\n"
            "  pip install \"bazooguard[pdf]\""
        ) from error
    pdf.add_page()
    width = pdf.w - 30  # usable width inside margins
    left = pdf.l_margin
    right = pdf.w - pdf.r_margin
    page_bottom = pdf.h - 20

    # --- low-level text helpers -------------------------------------------
    def set_style(size: float, bold_text: bool, color: tuple, direction: str) -> None:
        pdf.set_text_shaping(True, direction=direction)
        pdf.set_font("report", "B" if bold_text else "", size)
        pdf.set_text_color(*color)

    def measure(text: str, size: float, bold_text: bool, box_w: float,
                line_h: float, direction: str = "rtl") -> float:
        set_style(size, bold_text, _INK, direction)
        pdf.set_x(left)
        height = pdf.multi_cell(box_w, line_h, text, dry_run=True, output="HEIGHT")
        return float(height)

    def rtl(text: str, size: float = 10.5, bold_text: bool = False,
            color: tuple = _INK, height: float = 6.2, align: str = "R",
            x: float | None = None, box_w: float | None = None) -> None:
        set_style(size, bold_text, color, "rtl")
        pdf.set_x(left if x is None else x)
        pdf.multi_cell(width if box_w is None else box_w, height,
                       isolate_latin(text), align=align)

    def ltr_lines(text: str, size: float, box_w: float) -> list[str]:
        """Wrap LTR text (code/evidence) by real glyph width."""
        pdf.set_text_shaping(True, direction="ltr")
        pdf.set_font("report", "", size)
        lines: list[str] = []
        for raw in text.splitlines() or [""]:
            line = raw.expandtabs(4).rstrip()
            while line and pdf.get_string_width(line) > box_w:
                cut = len(line)
                while cut > 1 and pdf.get_string_width(line[:cut]) > box_w:
                    cut -= 1
                space = line.rfind(" ", 0, cut)
                if space > cut * 0.5:
                    lines.append(line[:space])
                    line = "    " + line[space + 1:]
                else:
                    lines.append(line[:cut])
                    line = line[cut:]
            lines.append(line)
        return lines

    def ltr(text: str, size: float = 9, color: tuple = _INK,
            height: float = 5.2, x: float | None = None,
            box_w: float | None = None) -> None:
        box_w = width if box_w is None else box_w
        lines = ltr_lines(text, size, box_w)
        set_style(size, False, color, "ltr")
        for line in lines:
            pdf.set_x(left if x is None else x)
            pdf.cell(box_w, height, line, align="L")
            pdf.ln(height)

    def chip(x_right: float, y: float, text: str, fill: tuple,
             text_color: tuple = (255, 255, 255), size: float = 8.5) -> float:
        """Draw a rounded chip ending at x_right; return its left edge."""
        set_style(size, True, text_color, "rtl")
        chip_w = pdf.get_string_width(isolate_latin(text)) + 7
        pdf.set_fill_color(*fill)
        pdf.rect(x_right - chip_w, y, chip_w, 6.4, style="F",
                 round_corners=True, corner_radius=1.6)
        pdf.set_xy(x_right - chip_w, y + 0.7)
        pdf.cell(chip_w, 5, isolate_latin(text), align="C")
        return x_right - chip_w

    # --- header band --------------------------------------------------------
    pdf.set_fill_color(*_INK)
    pdf.rect(0, 0, pdf.w, 34, style="F")
    pdf.set_fill_color(13, 148, 136)
    pdf.rect(0, 34, pdf.w, 1.4, style="F")
    pdf.set_y(7)
    rtl("گزارش امنیت بازوگارد", size=19, bold_text=True,
        color=(255, 255, 255), height=9)
    rtl(f"پروژه: {project}", size=11, color=(203, 213, 225), height=6)
    set_style(8.5, False, (148, 163, 184), "ltr")
    pdf.set_xy(left, 25)
    pdf.cell(width, 5, generated, align="L")
    pdf.set_y(40)

    # --- score card ---------------------------------------------------------
    score_color = _score_color(value)
    card_y = pdf.get_y()
    pdf.set_fill_color(248, 250, 252)
    pdf.set_draw_color(226, 232, 240)
    pdf.rect(left, card_y, width, 30, style="DF", round_corners=True, corner_radius=2.5)
    # big score number (right side, RTL reading start)
    set_style(28, True, score_color, "ltr")
    pdf.set_xy(right - 52, card_y + 3)
    pdf.cell(46, 13, str(value), align="R")
    pdf.set_y(card_y + 18)
    rtl(f"از {_fa_number(100)} · درجهٔ {grade(value)}", size=11, bold_text=True,
        color=_INK, height=6, x=right - 52, box_w=46)
    # verdict + meta (left of the number)
    total = len(result.findings)
    if total == 0:
        verdict = "مشکلی پیدا نشد؛ در بررسی‌های بازوگارد چیزی دیده نشد."
    elif counts["critical"]:
        verdict = "وضعیت بحرانی است؛ موارد بحرانی را همین حالا اصلاح کنید."
    elif counts["high"]:
        verdict = "چند مشکل مهم پیدا شد؛ اصلاح موارد «بالا» در اولویت است."
    elif counts["medium"]:
        verdict = "مشکل جدی دیده نشد، ولی چند مورد متوسط برای اصلاح هست."
    else:
        verdict = "وضعیت کلی خوب است؛ فقط چند نکتهٔ کم‌اهمیت مانده است."
    pdf.set_y(card_y + 5)
    rtl(verdict, size=11, bold_text=True, height=6.4, x=left + 5, box_w=width - 62)
    rtl(f"{_fa_number(result.files_scanned)} فایل بررسی شد · "
        f"{_fa_number(total)} یافته", size=9.5, color=_MUTED, height=5.6,
        x=left + 5, box_w=width - 62)
    # progress bar (fills from the right, RTL style)
    bar_x, bar_w, bar_y = left + 5, width - 62, card_y + 22
    pdf.set_fill_color(226, 232, 240)
    pdf.rect(bar_x, bar_y, bar_w, 3.4, style="F", round_corners=True, corner_radius=1.7)
    fill_w = bar_w * value / 100
    if fill_w > 0:
        pdf.set_fill_color(*score_color)
        pdf.rect(bar_x + bar_w - fill_w, bar_y, fill_w, 3.4, style="F",
                 round_corners=True, corner_radius=1.7)
    pdf.set_y(card_y + 34)

    # target path (LTR, muted)
    ltr(result.target + (f"  ·  {result.live_url}" if result.live_url else ""),
        size=8.5, color=_MUTED, height=5)
    pdf.ln(1.5)

    # --- severity chips row -------------------------------------------------
    chips_y = pdf.get_y()
    x_cursor = right
    for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        text = f"{severity.label_fa}: {_fa_number(counts[severity.value])}"
        x_cursor = chip(x_cursor, chips_y, text, _SEVERITY_RGB[severity],
                        size=9.5) - 3
    pdf.set_y(chips_y + 10)

    if not result.findings:
        rtl("این نتیجه تضمین امنیت کامل نیست؛ بازوگارد جایگزین تست نفوذ کامل نمی‌شود.",
            size=10.5, color=_MUTED)

    # --- finding cards ------------------------------------------------------
    inner_x = left + 5
    inner_w = width - 11  # leave room for the severity stripe on the right

    def finding_height(finding: Finding) -> float:
        h = 4 + measure(isolate_latin(finding.title_fa), 12.5, True, inner_w, 7) + 8
        where = f"{finding.path}:{finding.line}" if finding.path else "live / general check"
        h += len(ltr_lines(where, 8.5, inner_w - 4)) * 5 + 3
        if finding.evidence:
            h += len(ltr_lines(finding.evidence, 8.5, inner_w - 4)) * 5 + 3
        h += 6 + measure(isolate_latin(finding.explanation_fa), 10.5, False, inner_w, 6.2)
        h += 6 + measure(isolate_latin(finding.fix_fa), 10.5, False, inner_w, 6.2)
        snippet = _preferred_snippet(finding)
        if snippet:
            h += 6.5 + len(ltr_lines(snippet[1], 7.8, inner_w - 4)) * 4.4 + 3
            if len(finding.snippets) > 1:
                h += 5.5
        return h + 8

    for finding in result.sorted_findings():
        color = _SEVERITY_RGB[finding.severity]
        card_h = finding_height(finding)
        if pdf.get_y() + card_h > page_bottom and card_h < page_bottom - 20:
            pdf.add_page()
        card_y = pdf.get_y()
        # card background + border + severity stripe (right edge)
        pdf.set_fill_color(255, 255, 255)
        pdf.set_draw_color(226, 232, 240)
        pdf.rect(left, card_y, width, card_h, style="DF",
                 round_corners=True, corner_radius=2.5)
        pdf.set_fill_color(*color)
        pdf.rect(right - 3.2, card_y + 2, 3.2, card_h - 4, style="F",
                 round_corners=True, corner_radius=1.2)
        pdf.set_y(card_y + 4)
        rtl(finding.title_fa, size=12.5, bold_text=True, height=7,
            x=inner_x, box_w=inner_w)
        # badges: severity, confidence, rule id
        badge_y = pdf.get_y() + 0.5
        x_cursor = right - 6
        x_cursor = chip(x_cursor, badge_y, finding.severity.label_fa, color) - 2.5
        x_cursor = chip(x_cursor, badge_y,
                        f"اطمینان: {finding.confidence.label_fa}",
                        (241, 245, 249), text_color=_MUTED) - 2.5
        set_style(8.5, True, _MUTED, "ltr")
        rule_w = pdf.get_string_width(finding.rule_id) + 7
        pdf.set_fill_color(241, 245, 249)
        pdf.rect(x_cursor - rule_w, badge_y, rule_w, 6.4, style="F",
                 round_corners=True, corner_radius=1.6)
        pdf.set_xy(x_cursor - rule_w, badge_y + 0.7)
        pdf.cell(rule_w, 5, finding.rule_id, align="C")
        pdf.set_y(badge_y + 8.5)
        # location box (LTR)
        where = f"{finding.path}:{finding.line}" if finding.path else "live / general check"
        where_lines = ltr_lines(where, 8.5, inner_w - 4)
        pdf.set_fill_color(*_LIGHT)
        pdf.rect(inner_x, pdf.get_y(), inner_w, len(where_lines) * 5 + 2.4,
                 style="F", round_corners=True, corner_radius=1.5)
        pdf.set_y(pdf.get_y() + 1.2)
        ltr(where, size=8.5, color=(71, 85, 105), height=5,
            x=inner_x + 2, box_w=inner_w - 4)
        pdf.ln(2.4)
        # evidence box (LTR, redacted upstream)
        if finding.evidence:
            ev_lines = ltr_lines(finding.evidence, 8.5, inner_w - 4)
            pdf.set_fill_color(254, 242, 242)
            pdf.rect(inner_x, pdf.get_y(), inner_w, len(ev_lines) * 5 + 2.4,
                     style="F", round_corners=True, corner_radius=1.5)
            pdf.set_y(pdf.get_y() + 1.2)
            ltr(finding.evidence, size=8.5, color=(153, 27, 27), height=5,
                x=inner_x + 2, box_w=inner_w - 4)
            pdf.ln(2.4)
        # why / fix
        rtl("چرا مهم است؟", size=9.5, bold_text=True, color=_TEAL, height=6,
            x=inner_x, box_w=inner_w)
        rtl(finding.explanation_fa, x=inner_x, box_w=inner_w)
        rtl("راه اصلاح", size=9.5, bold_text=True, color=_TEAL, height=6,
            x=inner_x, box_w=inner_w)
        rtl(finding.fix_fa, x=inner_x, box_w=inner_w)
        # one relevant code snippet, dark LTR box
        snippet = _preferred_snippet(finding)
        if snippet:
            label, code = snippet
            rtl(f"نمونه‌کد اصلاح ({label})", size=9.5, bold_text=True,
                color=_TEAL, height=6.5, x=inner_x, box_w=inner_w)
            code_lines = ltr_lines(code, 7.8, inner_w - 4)
            pdf.set_fill_color(*_INK)
            pdf.rect(inner_x, pdf.get_y(), inner_w, len(code_lines) * 4.4 + 3,
                     style="F", round_corners=True, corner_radius=1.8)
            pdf.set_y(pdf.get_y() + 1.5)
            ltr(code, size=7.8, color=(226, 232, 240), height=4.4,
                x=inner_x + 2, box_w=inner_w - 4)
            pdf.ln(2.5)
            if len(finding.snippets) > 1:
                others = "، ".join(
                    name for name, _ in finding.snippets if name != label)
                rtl(f"نمونه‌کدهای {others} در گزارش HTML کامل آمده است.",
                    size=8.5, color=_MUTED, height=5.5, x=inner_x, box_w=inner_w)
        pdf.set_y(card_y + card_h + 5)

    # --- authorised-use note --------------------------------------------------
    note = ("این گزارش برای ممیزی مجاز تهیه شده است: فقط روی ربات خودتان یا با "
            "اجازهٔ صریح صاحب آن تست کنید. بازوگارد هرگز توکن ربات را نمی‌خواهد "
            "و رمزهای پیدا‌شده را فقط به‌صورت اثر انگشت نمایش می‌دهد. "
            "این گزارش جایگزین تست نفوذ کامل نیست.")
    note_h = measure(isolate_latin(note), 10, False, width - 10, 6) + 14
    if pdf.get_y() + note_h > page_bottom:
        pdf.add_page()
    note_y = pdf.get_y()
    pdf.set_fill_color(255, 251, 235)
    pdf.set_draw_color(252, 211, 77)
    pdf.rect(left, note_y, width, note_h, style="DF",
             round_corners=True, corner_radius=2.5)
    pdf.set_y(note_y + 3.5)
    rtl("یادداشت استفادهٔ مجاز", size=11, bold_text=True,
        color=(146, 64, 14), height=6.5, x=left + 5, box_w=width - 10)
    rtl(note, size=10, height=6, x=left + 5, box_w=width - 10)
    return bytes(pdf.output())
