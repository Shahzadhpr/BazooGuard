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
        progress(f"Scanning {len(discovery.files)} files")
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
    """argparse with friendly, helpful errors instead of usage dumps."""

    def error(self, message: str):  # noqa: D102 - argparse hook
        color = supports_color(sys.stderr)
        print(paint(f"❌ Error: {message}", "\033[31m", color, bold=True),
              file=sys.stderr)
        print("Run bazooguard --help for help and examples.",
              file=sys.stderr)
        raise SystemExit(2)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="bazooguard",
        description="BazooGuard — security scanner for Bale & Telegram bots and mini apps",
        add_help=False,
    )
    parser.add_argument("--version", "-V", action="version",
                        version=f"BazooGuard {__version__}")
    parser.add_argument("--no-color", action="store_true",
                        help="disable colours")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan a local bot/mini-app project",
                          add_help=False)
    scan.add_argument("path", nargs="?", default=".", help="project path (default: current folder)")
    scan.add_argument("--format", choices=[*_FORMATS, "pdf"], default=None,
                      help="report format; with --output it follows the file "
                           "suffix and defaults to PDF")
    scan.add_argument("--output", "-o", help="write the report to a file instead of the terminal")
    scan.add_argument("--font", help="path to a Persian font for the PDF report (optional)")
    scan.add_argument(
        "--fail-on", choices=["critical", "high", "medium", "low", "never"],
        default="high", help="minimum severity for exit code 1 (default: high)",
    )
    scan.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                      help="drop matching paths from the report, e.g. 'examples/*' (repeatable)")
    scan.add_argument("--url", help="live header/CORS check of this URL (optional, needs network)")
    scan.add_argument("--tamper-url",
                      help="initData tamper test on your own endpoint, or one whose owner authorised you")
    scan.add_argument("--i-have-permission", action="store_true",
                      help="confirm I have permission to test this endpoint")
    scan.add_argument("--no-color", action="store_true", help="disable colours")

    rules = sub.add_parser("rules", help="list every check", add_help=False)
    rules.add_argument("--no-color", action="store_true", help="disable colours")
    return parser


def _exit_code(result: ScanResult, fail_on: str) -> int:
    if fail_on == "never":
        return 0
    threshold = Severity(fail_on).rank
    return 1 if any(f.severity.rank >= threshold for f in result.findings) else 0


def _path_error(root: Path) -> int:
    color = supports_color(sys.stderr)
    print(paint(f"❌ Error: project path not found: {root}", "\033[31m", color, bold=True),
          file=sys.stderr)
    parent = root.parent if str(root.parent) else Path(".")
    if parent.is_dir():
        names = [p.name for p in parent.iterdir() if p.is_dir()]
        close = difflib.get_close_matches(root.name, names, n=3, cutoff=0.5)
        for name in close:
            print(f"   Did you mean: {parent / name}", file=sys.stderr)
    print("Example: bazooguard scan ./my-bot --output report.pdf", file=sys.stderr)
    return 2


def _report_dir() -> Path:
    """Beside the executable when frozen, else the current folder."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path.cwd()


def _next_step(result: ScanResult) -> str:
    counts = result.counts()
    if counts["critical"] or counts["high"]:
        return ("👉 Next step: fix the critical and high findings first "
                "using the fixes in the report, then scan again.")
    if result.findings:
        return "👉 Next step: review the remaining findings and fix them."
    return "🎉 Next step: nothing to fix; scan again after every important change."


def _run_scan(root: Path, *, output: str | None, report_format: str,
              fail_on: str, excludes: list[str], font: str | None,
              url: str | None, tamper_url: str | None,
              no_color: bool, show_banner: bool) -> int:
    color = supports_color(sys.stdout, no_color)
    if show_banner:
        sys.stdout.write(banner(color))
    spinner = Spinner("Scanning the project",
                      enabled=sys.stderr.isatty() and not no_color)
    try:
        with spinner:
            result = scan_project(root.resolve(), excludes=excludes,
                                  progress=spinner.update)
            if url:
                spinner.update("Running the live URL check")
                result.live_url = url
                result.findings.extend(check_live_url(url))
            if tamper_url:
                spinner.update("Running initData tamper tests")
                result.findings.extend(
                    run_tamper_tests(tamper_url, permission_confirmed=True))
    except (LiveCheckError, OSError) as error:
        print(f"❌ Live check failed: {error}", file=sys.stderr)
        return 2

    if report_format == "pdf" and not output:
        print("❌ Error: the PDF report must be written to a file; add --output report.pdf.",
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
        print(f"❌ Error: could not write the report: {error}", file=sys.stderr)
        return 2
    if output:
        # A file report still deserves the coloured summary in the terminal.
        sys.stdout.write(render_terminal(result, color=color))
        print(paint(f"📄 Report written: {Path(output).resolve()}",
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
    print("Enter the path to your bot or mini-app code folder "
          "(press Enter for the current folder):")
    while True:
        try:
            raw = input("📁 Folder path: ").strip().strip('"').strip("'")
        except (EOFError, KeyboardInterrupt):
            print("\nBye! 👋")
            return 2
        root = Path(raw) if raw else Path(".")
        if root.is_dir():
            return _scan_to_pdf(root, no_color=no_color)
        _path_error(root)
        print("Try again, or press Ctrl+C to quit.")


def _print_rules(no_color: bool = False) -> int:
    color = supports_color(sys.stdout, no_color)
    sys.stdout.write(banner(color))
    print(paint("📋 BazooGuard checks", "\033[38;5;43m", color, bold=True))
    print("─" * 72)
    for rule in ALL_RULES:
        badge = paint(f"{SEVERITY_EMOJI[rule.severity]} {rule.severity.label_en}",
                      SEVERITY_COLOR[rule.severity], color, bold=True)
        print(f"{paint(rule.rule_id, '\033[36m', color, bold=True)}  "
              f"{badge:<22}  {rule.title_en}")
    print("─" * 72)
    print(f"Total: {len(ALL_RULES)} static checks; live checks (BG101-BG105) "
          "run with --url and --tamper-url.")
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
        print("❌ Error: tamper tests are only allowed with the bot owner's "
              "permission; add --i-have-permission.", file=sys.stderr)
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
