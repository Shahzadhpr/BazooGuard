"""Command-line interface. Exit codes: 0 clean, 1 findings at/above
--fail-on, 2 usage or runtime error. No network unless explicitly requested.
"""

from __future__ import annotations

import argparse
import fnmatch
import sys
from pathlib import Path

from . import __version__
from .discovery import discover, git_tracked_files
from .live import LiveCheckError, check_live_url, run_tamper_tests
from .models import ScanResult, Severity
from .reports import render_html, render_json, render_sarif, render_terminal
from .rules import ALL_RULES, RuleContext, run_static_rules

_FORMATS = {"terminal": render_terminal, "html": render_html,
            "json": render_json, "sarif": render_sarif}


def scan_project(root: Path, excludes: list[str] | None = None) -> ScanResult:
    discovery = discover(root)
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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bazooguard",
        description="بازوگارد — اسکنر امنیتی ربات و مینی‌اپ بله (و آماده برای تلگرام)",
    )
    parser.add_argument("--version", action="version", version=f"BazooGuard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="اسکن پروژهٔ محلی ربات/مینی‌اپ")
    scan.add_argument("path", nargs="?", default=".", help="مسیر پروژه (پیش‌فرض: پوشهٔ فعلی)")
    scan.add_argument("--format", choices=sorted(_FORMATS), default="terminal")
    scan.add_argument("--output", "-o", help="نوشتن گزارش در فایل به‌جای ترمینال")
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

    sub.add_parser("rules", help="فهرست قانون‌های بررسی")
    return parser


def _exit_code(result: ScanResult, fail_on: str) -> int:
    if fail_on == "never":
        return 0
    threshold = Severity(fail_on).rank
    return 1 if any(f.severity.rank >= threshold for f in result.findings) else 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "rules":
        for rule in ALL_RULES:
            print(f"{rule.rule_id}  [{rule.severity.label_fa}]  {rule.title_fa}")
        return 0

    root = Path(args.path)
    if not root.is_dir():
        print(f"خطا: مسیر پروژه پیدا نشد: {root}", file=sys.stderr)
        return 2
    if args.tamper_url and not args.i_have_permission:
        print("خطا: تست دستکاری فقط با اجازهٔ صاحب ربات مجاز است؛ "
              "--i-have-permission را اضافه کنید.", file=sys.stderr)
        return 2

    result = scan_project(root.resolve(), excludes=args.exclude)
    try:
        if args.url:
            result.live_url = args.url
            result.findings.extend(check_live_url(args.url))
        if args.tamper_url:
            result.findings.extend(
                run_tamper_tests(args.tamper_url, permission_confirmed=True)
            )
    except (LiveCheckError, OSError) as error:
        print(f"خطای بررسی زنده: {error}", file=sys.stderr)
        return 2

    rendered = _FORMATS[args.format](result)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"گزارش نوشته شد: {args.output}")
    else:
        sys.stdout.write(rendered)
    return _exit_code(result, args.fail_on)
