"""Terminal presentation: banner, colours, spinner and Persian help.

Standard library only. Colour is used only on a real terminal and is
disabled by ``--no-color``, the ``NO_COLOR`` environment variable, or
``TERM=dumb``; piped output stays clean plain text.
"""

from __future__ import annotations

import os
import sys
import threading
import time

from . import __version__
from .models import Severity

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
TEAL = "\033[38;5;43m"
CYAN = "\033[36m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
ORANGE = "\033[38;5;208m"
RED = "\033[31m"
BLUE = "\033[34m"
GREY = "\033[90m"

SEVERITY_COLOR = {
    Severity.CRITICAL: RED,
    Severity.HIGH: ORANGE,
    Severity.MEDIUM: YELLOW,
    Severity.LOW: BLUE,
    Severity.INFO: GREY,
}
SEVERITY_EMOJI = {
    Severity.CRITICAL: "🔴",
    Severity.HIGH: "🟠",
    Severity.MEDIUM: "🟡",
    Severity.LOW: "🔵",
    Severity.INFO: "⚪",
}

_SHIELD = [
    "              .-=========-.              ",
    "              \\  .-\"\"\"-.  /              ",
    "               \\ |  ✓  | /               ",
    "                \\|     |/                ",
    "                 \\     /                 ",
    "                  \\___/                  ",
]
_WORDMARK = [
    r"  ____                       ____                     _ ",
    r" | __ )  __ _ _____   ___   / ___|_   _  __ _ _ __ __| |",
    r" |  _ \ / _` |_  / _ \ / _ \ | |  _| | | |/ _` | '__/ _` |",
    r" | |_) | (_| |/ / (_) | (_) || |_| | |_| | (_| | | | (_| |",
    r" |____/ \__,_/___\___/ \___/  \____|\__,_|\__,_|_|  \__,_|",
]


def _enable_windows_ansi() -> bool:
    """Turn on VT processing on Windows consoles; True if ANSI works."""
    if sys.platform != "win32":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        for handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_ulong()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        return True
    except Exception:
        return False


def supports_color(stream=None, no_color: bool = False) -> bool:
    if no_color or os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    stream = stream if stream is not None else sys.stdout
    try:
        if not stream.isatty():
            return False
    except Exception:
        return False
    return _enable_windows_ansi()


def paint(text: str, color: str, enabled: bool, bold: bool = False) -> str:
    if not enabled:
        return text
    return f"{BOLD if bold else ''}{color}{text}{RESET}"


def banner(color: bool = False) -> str:
    lines = [paint(line, TEAL, color, bold=True) for line in _SHIELD]
    lines += [paint(line, CYAN, color, bold=True) for line in _WORDMARK]
    tagline = "🛡️  بازوگارد — اسکنر امنیتی ربات و مینی‌اپ بله و تلگرام"
    lines.append(paint(tagline, TEAL, color, bold=True))
    lines.append(paint(
        f"نسخهٔ {__version__} · قبل از بقیه، رباتت رو خودت هک کن · "
        "فقط روی ربات خودتان یا با اجازهٔ صاحب آن تست کنید",
        GREY, color))
    return "\n".join(lines) + "\n"


def score_bar(value: int, color: bool = False, width: int = 24) -> str:
    filled = round(width * max(0, min(100, value)) / 100)
    bar = "█" * filled + "░" * (width - filled)
    tone = GREEN if value >= 85 else YELLOW if value >= 60 else ORANGE if value >= 35 else RED
    return paint(bar, tone, color, bold=True)


def help_text(color: bool = False) -> str:
    h = lambda text: paint(text, TEAL, color, bold=True)  # noqa: E731
    c = lambda text: paint(text, CYAN, color)  # noqa: E731
    return f"""{banner(color)}
{h("بازوگارد چیست؟")}
  پوشهٔ کد ربات یا مینی‌اپ بله/تلگرام را بررسی می‌کند، اشتباه‌های رایج
  امنیتی را پیدا می‌کند و گزارش فارسی می‌دهد؛ با امتیاز از ۱۰۰، شدت و
  اطمینان هر یافته و راه‌حل آماده. بدون شبکه، مگر خودتان بخواهید.

{h("استفادهٔ سریع")}
  {c("bazooguard")}                      اجرای تعاملی: مسیر پوشه را می‌پرسد و PDF می‌سازد
  {c("bazooguard ./my-bot")}             اسکن همان پوشه و ساخت گزارش PDF
                                     (پوشه را روی فایل اجرایی هم می‌شود کشید و انداخت)
  {c("bazooguard scan ./my-bot")}        اسکن و نمایش گزارش در ترمینال
  {c("bazooguard scan ./my-bot --output report.pdf")}
                                     اسکن و ساخت گزارش PDF فارسی

{h("دستورها")}
  {c("scan [مسیر]")}     اسکن پروژهٔ محلی ربات/مینی‌اپ (پیش‌فرض: پوشهٔ فعلی)
  {c("rules")}           فهرست همهٔ قانون‌های بررسی
  {c("version")}         نمایش نسخه (همچنین --version و -V)
  {c("help")}            همین راهنما (همچنین --help و -h)

{h("گزینه‌های scan")}
  {c("--output, -o فایل")}   نوشتن گزارش در فایل؛ قالب از پسوند فهمیده می‌شود
                         (.pdf پیش‌فرض، .html، .json، .sarif، .txt)
  {c("--format قالب")}       terminal | pdf | html | json | sarif
  {c("--fail-on شدت")}      حداقل شدت برای کد خروجی ۱: critical|high|medium|low|never
                         (پیش‌فرض: high؛ برای CI)
  {c("--exclude الگو")}     حذف مسیر از گزارش، مثل 'examples/*' (قابل تکرار)
  {c("--font مسیر")}        فونت فارسی دلخواه برای PDF (وزیرمتن داخل برنامه است)
  {c("--url آدرس")}         بررسی زندهٔ هدرها و CORS مینی‌اپ خودتان (شبکه لازم است)
  {c("--tamper-url آدرس")}  تست دستکاری initData روی endpoint خودتان یا با اجازهٔ صاحبش
  {c("--i-have-permission")} تأیید اجازه برای تست دستکاری (بدون آن اجرا نمی‌شود)
  {c("--no-color")}         بدون رنگ (متغیر NO_COLOR هم همین کار را می‌کند)

{h("مثال‌ها")}
  {c("bazooguard scan . --fail-on medium")}
  {c("bazooguard scan ./my-bot --exclude 'tests/*' --output report.html")}
  {c("bazooguard scan ./my-bot --url https://miniapp.example")}
  {c("bazooguard rules")}

{h("کدهای خروجی")}
  ۰ = در آستانهٔ --fail-on مشکلی نیست · ۱ = یافتهٔ مهم هست · ۲ = خطای استفاده یا اجرا

{h("نکتهٔ امنیتی")}
  فقط ربات خودتان یا رباتی را که صاحبش صریحاً اجازه داده تست کنید.
  بازوگارد هرگز توکن ربات را نمی‌خواهد و اسرار پیداشده را نمایش نمی‌دهد.
"""


class Spinner:
    """Tiny indeterminate spinner on stderr; silent when not a terminal."""

    _FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, message: str = "در حال اسکن", enabled: bool = False):
        self.message = message
        self.enabled = enabled
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def __enter__(self) -> "Spinner":
        if self.enabled:
            self._thread = threading.Thread(target=self._spin, daemon=True)
            self._thread.start()
        return self

    def _spin(self) -> None:
        index = 0
        while not self._stop.is_set():
            frame = self._FRAMES[index % len(self._FRAMES)]
            sys.stderr.write(f"\r{paint(frame, TEAL, True, bold=True)} {self.message}…")
            sys.stderr.flush()
            index += 1
            time.sleep(0.09)

    def update(self, message: str) -> None:
        self.message = message

    def __exit__(self, *exc) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=1)
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()
