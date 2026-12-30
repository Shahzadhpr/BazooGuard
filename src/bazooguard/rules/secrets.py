"""Secret-leak rules: bot tokens, frontend secrets, .env, hardcoded secrets."""

from __future__ import annotations

import re

from ..models import Confidence, Finding, Severity
from ..redaction import BOT_TOKEN_RE
from .common import RuleContext, RuleMeta, looks_like_placeholder, make

BG001 = RuleMeta(
    "BG001", "توکن ربات داخل کد لو رفته است", "Bot token leaked in code",
    Severity.CRITICAL,
    "توکن ربات یعنی خودِ ربات؛ هرکس آن را داشته باشد می‌تواند به جای ربات پیام بفرستد و اطلاعات بگیرد.",
    "توکن را همین حالا از BotFather/بازوی بله باطل و توکن تازه بگیرید، بعد آن را فقط در متغیر محیطی سرور نگه دارید؛ حذف از کد کافی نیست چون در تاریخچهٔ گیت می‌ماند.",
)
BG002 = RuleMeta(
    "BG002", "رمز در متغیر فرانت‌اند قرار گرفته است", "Secret exposed in a frontend env variable",
    Severity.CRITICAL,
    "متغیرهای VITE_ و NEXT_PUBLIC_ داخل فایل جاوااسکریپت مرورگر قرار می‌گیرند و برای همه قابل خواندن‌اند.",
    "رمز را به سرور منتقل کنید و از فرانت فقط با یک API احراز هویت‌شده به آن دسترسی بدهید؛ مقدار لو رفته را هم عوض کنید.",
)
BG003 = RuleMeta(
    "BG003", "فایل .env در گیت ثبت شده است", ".env file committed to git",
    Severity.HIGH,
    "فایل .env معمولاً توکن و رمز دارد؛ اگر در گیت ثبت شود، هرکس به ریپو دسترسی دارد همهٔ رمزها را می‌بیند.",
    ".env را از گیت حذف کنید (git rm --cached .env)، به .gitignore اضافه کنید و همهٔ رمزهای داخلش را عوض کنید.",
)
BG004 = RuleMeta(
    "BG004", "فایل .env از گیت پنهان نشده است", ".env is not git-ignored",
    Severity.MEDIUM,
    "فایل .env در پروژه هست ولی در .gitignore نیست؛ با یک کامیت اشتباهی همهٔ رمزها منتشر می‌شوند.",
    "خط .env را به .gitignore اضافه کنید و یک .env.example بدون مقدار واقعی برای بقیه بگذارید.",
)
BG014 = RuleMeta(
    "BG014", "رمز یا پسورد به‌صورت ثابت در کد نوشته شده است", "Hardcoded secret in code",
    Severity.HIGH,
    "رمز ثابت داخل کد با هر کپی از پروژه پخش می‌شود و عوض‌کردنش یعنی تغییر کد و انتشار دوباره.",
    "رمز را به متغیر محیطی یا secret manager منتقل کنید و مقدار فعلی را عوض کنید.",
    (("Python", 'import os\nADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]'),
     ("Node.js", "const adminPassword = process.env.ADMIN_PASSWORD;"),
     ("Cloudflare Workers", "// wrangler secret put ADMIN_PASSWORD\nexport default { async fetch(req, env) { const pw = env.ADMIN_PASSWORD; } };")),
)

FRONTEND_SECRET_RE = re.compile(
    r"\b(VITE_|NEXT_PUBLIC_|REACT_APP_|NUXT_PUBLIC_)[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PRIVATE|API[_-]?KEY)\b"
    r"\s*[:=]\s*['\"]?([^\s'\"]+)"
)
HARDCODED_RE = re.compile(
    r"(?i)\b(admin[_-]?password|password|passwd|secret[_-]?key|api[_-]?secret|webhook[_-]?secret)\b"
    r"\s*[:=]\s*['\"]([^'\"]{6,})['\"]"
)


def check_bot_tokens(ctx: RuleContext) -> list[Finding]:
    findings = []
    for source in ctx.files:
        for number, line in enumerate(source.lines, start=1):
            for match in BOT_TOKEN_RE.finditer(line):
                confidence = (
                    Confidence.MEDIUM if looks_like_placeholder(match.group(0))
                    else Confidence.HIGH
                )
                findings.append(make(BG001, confidence, source, number, line.strip()))
    return findings


def check_frontend_secrets(ctx: RuleContext) -> list[Finding]:
    findings = []
    for source, number, line in ctx.search_lines(FRONTEND_SECRET_RE.pattern):
        match = FRONTEND_SECRET_RE.search(line)
        if match:
            value = match.group(3)
            if looks_like_placeholder(value) and not BOT_TOKEN_RE.search(value):
                continue
            confidence = Confidence.MEDIUM if looks_like_placeholder(value) else Confidence.HIGH
            findings.append(make(BG002, confidence, source, number, line.strip()))
    return findings


def check_env_files(ctx: RuleContext) -> list[Finding]:
    findings = []
    env_files = [f for f in ctx.files if f.rel.rsplit("/", 1)[-1].startswith(".env")
                 and not f.rel.endswith((".example", ".sample"))]
    if not env_files:
        return findings
    gitignore = "\n".join(f.text for f in ctx.files if f.rel.endswith(".gitignore"))
    ignored = bool(re.search(r"(?m)^\s*\.env(\s|\*|$)", gitignore))
    for source in env_files:
        if ctx.tracked is not None and source.rel in ctx.tracked:
            findings.append(make(BG003, Confidence.HIGH, source, 1, source.rel))
        elif not ignored:
            findings.append(make(BG004, Confidence.MEDIUM, source, 1, source.rel))
    return findings


def check_hardcoded_secrets(ctx: RuleContext) -> list[Finding]:
    findings = []
    for source, number, line in ctx.search_lines(HARDCODED_RE.pattern):
        match = HARDCODED_RE.search(line)
        if not match or looks_like_placeholder(match.group(2)):
            continue
        if BOT_TOKEN_RE.search(line):
            continue  # already reported as BG001
        findings.append(make(BG014, Confidence.MEDIUM, source, number, line.strip()))
    return findings
