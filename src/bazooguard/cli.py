"""Command-line interface. Exit codes: 0 clean, 1 findings at/above
--fail-on, 2 usage or runtime error. No network unless explicitly requested.

Friendly entry points: no arguments starts an interactive prompt on a
real terminal (help otherwise), and a single folder argument — e.g. a
folder dropped onto the executable — scans it and writes a PDF report.
"""

from __future__ import annotations

import argparse
import difflib
import fnmatch
import sys
from pathlib import Path

from . import __version__
from .discovery import discover, git_tracked_files
from .live import LiveCheckError, check_live_url, run_tamper_tests
from .models import ScanResult, Severity
from .pdf_report import PdfReportError, render_pdf
from .reports import render_html, render_json, render_sarif, render_terminal
from .rules import ALL_RULES, RuleContext, run_static_rules
from .terminal_ui import (
    SEVERITY_COLOR,
    SEVERITY_EMOJI,
    Spinner,
    banner,
    help_text,
    paint,
    supports_color,
)

_FORMATS = {"terminal": render_terminal, "html": render_html,
            "json": render_json, "sarif": render_sarif}
_SUFFIX_FORMATS = {".pdf": "pdf", ".html": "html", ".htm": "html",
                   ".json": "json", ".sarif": "sarif", ".txt": "terminal"}
_COMMANDS = {"scan", "rules", "version", "help"}


def resolve_format(requested: str | None, output: str | None) -> str:
    """Explicit --format wins; with --output infer from the suffix and
    default to PDF (the shareable report file); otherwise terminal."""
    if requested:
        return requested
    if output:
        return _SUFFIX_FORMATS.get(Path(output).suffix.lower(), "pdf")
    return "terminal"


def scan_project(root: Path, excludes: list[str] | None = None,
                 progress=None) -> ScanResult:
    discovery = discover(root)
    if progress:
        progress(f"در حال بررسی {len(discovery.files)} فایل")
    ctx = RuleContext(files=discovery.files, tracked=git_tracked_files(root))
    findings = run_static_rules(ctx)
    if excludes:
        findings = [
            f for f in findings
            if not any(fnmatch.fnmatch(f.path, pattern) for pattern in excludes)
        ]
    return ScanResult(
        target=str(root),
        findings=findings,
        files_scanned=len(discovery.files),
        bytes_scanned=discovery.total_bytes,
        skipped_files=discovery.skipped,
    )


class _Parser(argparse.ArgumentParser):
    """argparse with Persian, helpful errors instead of English usage dumps."""

    def error(self, message: str):  # noqa: D102 - argparse hook
        color = supports_color(sys.stderr)
        print(paint(f"❌ خطا: {message}", "\033[31m", color, bold=True),
              file=sys.stderr)
        print("برای دیدن راهنما و مثال‌ها اجرا کنید: bazooguard --help",
              file=sys.stderr)
        raise SystemExit(2)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="bazooguard",
        description="بازوگارد — اسکنر امنیتی ربات و مینی‌اپ بله و تلگرام",
        add_help=False,
    )
    parser.add_argument("--version", "-V", action="version",
                        version=f"BazooGuard {__version__}")
    parser.add_argument("--no-color", action="store_true",
                        help="بدون رنگ")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="اسکن پروژهٔ محلی ربات/مینی‌اپ",
                          add_help=False)
    scan.add_argument("path", nargs="?", default=".", help="مسیر پروژه (پیش‌فرض: پوشهٔ فعلی)")
    scan.add_argument("--format", choices=[*_FORMATS, "pdf"], default=None,
                      help="قالب گزارش؛ با --output از پسوند فایل فهمیده می‌شود "
                           "و پیش‌فرض فایل گزارش PDF است")
    scan.add_argument("--output", "-o", help="نوشتن گزارش در فایل به‌جای ترمینال")
    scan.add_argument("--font", help="مسیر فونت فارسی برای گزارش PDF (اختیاری)")
    scan.add_argument(
        "--fail-on", choices=["critical", "high", "medium", "low", "never"],
        default="high", help="حداقل شدت برای کد خروجی ۱ (پیش‌فرض: high)",
    )
    scan.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                      help="حذف مسیر از گزارش، مثلاً 'examples/*' (قابل تکرار)")
    scan.add_argument("--url", help="بررسی زندهٔ هدرها/CORS این آدرس (اختیاری، شبکه لازم است)")
    scan.add_argument("--tamper-url",
                      help="تست دستکاری initData روی endpoint خودتان یا با اجازهٔ صاحب آن")
    scan.add_argument("--i-have-permission", action="store_true",
                      help="تأیید می‌کنم اجازهٔ تست این endpoint را دارم")
    scan.add_argument("--no-color", action="store_true", help="بدون رنگ")

    rules = sub.add_parser("rules", help="فهرست قانون‌های بررسی", add_help=False)
    rules.add_argument("--no-color", action="store_true", help="بدون رنگ")
    return parser


def _exit_code(result: ScanResult, fail_on: str) -> int:
    if fail_on == "never":
        return 0
    threshold = Severity(fail_on).rank
    return 1 if any(f.severity.rank >= threshold for f in result.findings) else 0


def _path_error(root: Path) -> int:
    color = supports_color(sys.stderr)
    print(paint(f"❌ خطا: مسیر پروژه پیدا نشد: {root}", "\033[31m", color, bold=True),
          file=sys.stderr)
    parent = root.parent if str(root.parent) else Path(".")
    if parent.is_dir():
        names = [p.name for p in parent.iterdir() if p.is_dir()]
        close = difflib.get_close_matches(root.name, names, n=3, cutoff=0.5)
        for name in close:
            print(f"   منظورتان این بود؟ {parent / name}", file=sys.stderr)
    print("مثال درست: bazooguard scan ./my-bot --output report.pdf", file=sys.stderr)
    return 2


def _report_dir() -> Path:
    """Beside the executable when frozen, else the current folder."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path.cwd()


def _next_step(result: ScanResult) -> str:
    counts = result.counts()
    if counts["critical"] or counts["high"]:
        return ("👉 قدم بعدی: اول یافته‌های بحرانی و بالا را با راه‌حل داخل "
                "گزارش اصلاح کنید، بعد دوباره اسکن بگیرید.")
    if result.findings:
        return "👉 قدم بعدی: یافته‌های باقی‌مانده را مرور کنید و اصلاحشان کنید."
    return "🎉 قدم بعدی: چیزی برای اصلاح نیست؛ بعد از هر تغییر مهم دوباره اسکن بگیرید."


def _run_scan(root: Path, *, output: str | None, report_format: str,
              fail_on: str, excludes: list[str], font: str | None,
              url: str | None, tamper_url: str | None,
              no_color: bool, show_banner: bool) -> int:
    color = supports_color(sys.stdout, no_color)
    if show_banner:
        sys.stdout.write(banner(color))
    spinner = Spinner("در حال اسکن پروژه",
                      enabled=sys.stderr.isatty() and not no_color)
    try:
        with spinner:
            result = scan_project(root.resolve(), excludes=excludes,
                                  progress=spinner.update)
            if url:
                spinner.update("در حال بررسی زندهٔ آدرس")
                result.live_url = url
                result.findings.extend(check_live_url(url))
            if tamper_url:
                spinner.update("در حال تست دستکاری initData")
                result.findings.extend(
                    run_tamper_tests(tamper_url, permission_confirmed=True))
    except (LiveCheckError, OSError) as error:
        print(f"❌ خطای بررسی زنده: {error}", file=sys.stderr)
        return 2

    if report_format == "pdf" and not output:
        print("❌ خطا: گزارش PDF باید در فایل نوشته شود؛ --output report.pdf را اضافه کنید.",
              file=sys.stderr)
        return 2
    try:
        if report_format == "pdf":
            Path(output).write_bytes(render_pdf(result, font=font))
        elif output:
            Path(output).write_text(_FORMATS[report_format](result), encoding="utf-8")
        elif report_format == "terminal":
            sys.stdout.write(render_terminal(result, color=color))
        else:
            sys.stdout.write(_FORMATS[report_format](result))
    except PdfReportError as error:
        print(str(error), file=sys.stderr)
        return 2
    except OSError as error:
        print(f"❌ خطا: گزارش نوشته نشد: {error}", file=sys.stderr)
        return 2
    if output:
        # A file report still deserves the coloured summary in the terminal.
        sys.stdout.write(render_terminal(result, color=color))
        print(paint(f"📄 گزارش ساخته شد: {Path(output).resolve()}",
                    "\033[32m", color, bold=True))
        print(_next_step(result))
    return _exit_code(result, fail_on)


def _scan_to_pdf(root: Path, no_color: bool = False) -> int:
    """Drag-and-drop / interactive path: scan and drop a PDF beside the app."""
    if not root.is_dir():
        return _path_error(root)
    output = _report_dir() / "bazooguard-report.pdf"
    return _run_scan(root, output=str(output), report_format="pdf",
                     fail_on="high", excludes=[], font=None, url=None,
                     tamper_url=None, no_color=no_color, show_banner=True)


def _interactive(no_color: bool = False) -> int:
    color = supports_color(sys.stdout, no_color)
    sys.stdout.write(banner(color))
    print("مسیر پوشهٔ کد ربات یا مینی‌اپ را وارد کنید "
          "(برای پوشهٔ فعلی فقط Enter بزنید):")
    while True:
        try:
            raw = input("📁 مسیر پوشه: ").strip().strip('"').strip("'")
        except (EOFError, KeyboardInterrupt):
            print("\nخداحافظ! 👋")
            return 2
        root = Path(raw) if raw else Path(".")
        if root.is_dir():
            return _scan_to_pdf(root, no_color=no_color)
        _path_error(root)
        print("دوباره تلاش کنید، یا با Ctrl+C خارج شوید.")


def _print_rules(no_color: bool = False) -> int:
    color = supports_color(sys.stdout, no_color)
    sys.stdout.write(banner(color))
    print(paint("📋 قانون‌های بررسی بازوگارد", "\033[38;5;43m", color, bold=True))
    print("─" * 72)
    for rule in ALL_RULES:
        badge = paint(f"{SEVERITY_EMOJI[rule.severity]} {rule.severity.label_fa}",
                      SEVERITY_COLOR[rule.severity], color, bold=True)
        print(f"{paint(rule.rule_id, '\033[36m', color, bold=True)}  "
              f"{badge:<22}  {rule.title_fa}")
    print("─" * 72)
    print(f"مجموع: {len(ALL_RULES)} قانون ایستا؛ بررسی‌های زنده (BG101 تا BG105) "
          "با --url و --tamper-url فعال می‌شوند.")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    no_color = "--no-color" in argv

    if not argv:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return _interactive()
        sys.stdout.write(help_text(supports_color(sys.stdout)))
        return 0
    if argv[0] in ("help", "-h", "--help"):
        sys.stdout.write(help_text(supports_color(sys.stdout, no_color)))
        return 0
    if argv[0] in ("version", "-V", "--version"):
        print(f"BazooGuard {__version__}")
        return 0
    if argv[0] not in _COMMANDS and not argv[0].startswith("-"):
        # Drag-and-drop: a lone folder (optionally with --no-color).
        rest = [a for a in argv[1:] if a != "--no-color"]
        if not rest:
            return _scan_to_pdf(Path(argv[0]), no_color=no_color)

    args = build_parser().parse_args(argv)
    if args.command == "rules":
        return _print_rules(no_color=args.no_color)

    root = Path(args.path)
    if not root.is_dir():
        return _path_error(root)
    if args.tamper_url and not args.i_have_permission:
        print("❌ خطا: تست دستکاری فقط با اجازهٔ صاحب ربات مجاز است؛ "
              "--i-have-permission را اضافه کنید.", file=sys.stderr)
        return 2
    report_format = resolve_format(args.format, args.output)
    # Banner for human-facing runs; machine formats to stdout stay clean.
    show_banner = bool(args.output) or report_format == "terminal"
    return _run_scan(
        root, output=args.output, report_format=report_format,
        fail_on=args.fail_on, excludes=args.exclude, font=args.font,
        url=args.url, tamper_url=args.tamper_url,
        no_color=args.no_color, show_banner=show_banner,
    )
