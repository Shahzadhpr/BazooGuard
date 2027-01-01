"""Terminal presentation: banner, colours, spinner and English help.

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
    tagline = "🛡️  BazooGuard — security scanner for Bale & Telegram bots and mini apps"
    lines.append(paint(tagline, TEAL, color, bold=True))
    lines.append(paint(
        f"v{__version__} · Hack your own bot before someone else does · "
        "Only test your own bot, or one whose owner gave you permission",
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
{h("What is BazooGuard?")}
  It scans the code folder of a Bale/Telegram bot or mini app, finds the
  common security mistakes, and reports them with a score out of 100, the
  severity and confidence of every finding, and a ready-made fix.
  The PDF and HTML reports are in Persian. No network unless you ask for it.

{h("Quick start")}
  {c("bazooguard")}                      Interactive mode: asks for the folder, writes a PDF
  {c("bazooguard ./my-bot")}             Scan that folder and write a PDF report
                                     (you can also drag the folder onto the executable)
  {c("bazooguard scan ./my-bot")}        Scan and print the report in the terminal
  {c("bazooguard scan ./my-bot --output report.pdf")}
                                     Scan and write the Persian PDF report

{h("Commands")}
  {c("scan [path]")}     Scan a local bot/mini-app project (default: current folder)
  {c("rules")}           List every check BazooGuard runs
  {c("version")}         Show the version (also --version and -V)
  {c("help")}            This help (also --help and -h)

{h("Scan options")}
  {c("--output, -o FILE")}  Write the report to a file; format follows the suffix
                         (.pdf by default, .html, .json, .sarif, .txt)
  {c("--format FORMAT")}    terminal | pdf | html | json | sarif
  {c("--fail-on LEVEL")}    Minimum severity for exit code 1:
                         critical|high|medium|low|never (default: high, for CI)
  {c("--exclude GLOB")}     Drop matching paths from the report, e.g. 'examples/*'
                         (repeatable)
  {c("--font PATH")}        Custom Persian font for the PDF (Vazirmatn is bundled)
  {c("--url URL")}          Live header/CORS check of your own mini app (needs network)
  {c("--tamper-url URL")}   initData tamper test on your own endpoint, or one whose
                         owner authorised you
  {c("--i-have-permission")} Confirm permission for the tamper test (required)
  {c("--no-color")}         Disable colours (the NO_COLOR variable does the same)

{h("Examples")}
  {c("bazooguard scan . --fail-on medium")}
  {c("bazooguard scan ./my-bot --exclude 'tests/*' --output report.html")}
  {c("bazooguard scan ./my-bot --url https://miniapp.example")}
  {c("bazooguard rules")}

{h("Exit codes")}
  0 = nothing at or above --fail-on · 1 = important findings · 2 = usage/runtime error

{h("Stay authorised")}
  Only test your own bot, or one whose owner explicitly authorised you.
  BazooGuard never asks for the bot token and never prints found secrets.
"""


class Spinner:
    """Tiny indeterminate spinner on stderr; silent when not a terminal."""

    _FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

    def __init__(self, message: str = "Scanning", enabled: bool = False):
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
