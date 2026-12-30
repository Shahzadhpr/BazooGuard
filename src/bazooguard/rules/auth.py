"""Mini-app authentication, webhook and admin-protection rules."""

from __future__ import annotations

import re

from ..models import Confidence, Finding, Severity
from .common import INITDATA_SNIPPETS, RuleContext, RuleMeta, make

BG005 = RuleMeta(
    "BG005", "اعتماد به initDataUnsafe در فرانت‌اند", "Trusting initDataUnsafe on the client",
    Severity.HIGH,
    "initDataUnsafe را خود کاربر می‌تواند دستکاری کند؛ هویت کاربر فقط وقتی معتبر است که سرور امضای initData را بررسی کند.",
    "initData خام را به سرور بفرستید و روی سرور امضا و auth_date را بررسی کنید؛ از initDataUnsafe فقط برای نمایش ظاهری استفاده کنید.",
    INITDATA_SNIPPETS,
)
BG006 = RuleMeta(
    "BG006", "اعتماد به user_id ارسالی از کاربر", "Trusting a client-sent user_id",
    Severity.HIGH,
    "اگر سرور user_id را از بدنه یا کوئری درخواست بگیرد، هرکس می‌تواند شناسهٔ دیگری را بفرستد و جای او وارد شود (IDOR).",
    "شناسهٔ کاربر را فقط از initData اعتبارسنجی‌شده روی سرور استخراج کنید، نه از ورودی کاربر.",
    INITDATA_SNIPPETS,
)
BG007 = RuleMeta(
    "BG007", "نشانه‌ای از اعتبارسنجی initData روی سرور دیده نشد",
    "No server-side initData validation signal found",
    Severity.HIGH,
    "در پروژه نشانهٔ مینی‌اپ هست ولی هیچ کدی برای بررسی امضای initData پیدا نشد؛ احتمالاً هویت کاربر بررسی نمی‌شود.",
    "اعتبارسنجی initData را روی سرور پیاده کنید (نمونه‌کدها پایین آمده‌اند). اگر اعتبارسنجی در سرویس دیگری انجام می‌شود، این هشدار را نادیده بگیرید.",
    INITDATA_SNIPPETS,
)
BG008 = RuleMeta(
    "BG008", "تاریخ انقضای initData بررسی نمی‌شود", "initData auth_date expiry not checked",
    Severity.MEDIUM,
    "بدون بررسی auth_date، یک initData قدیمیِ لو رفته برای همیشه قابل استفادهٔ دوباره است.",
    "اگر auth_date بیش از مثلاً یک ساعت قدیمی است، درخواست را رد کنید.",
    INITDATA_SNIPPETS,
)
BG009 = RuleMeta(
    "BG009", "مسیر وب‌هوک بدون رمز محافظت شده است", "Webhook route without a secret",
    Severity.HIGH,
    "بله هدر رمز مخفی برای وب‌هوک نمی‌فرستد؛ اگر مسیر وب‌هوک حدس‌زدنی باشد، هرکس می‌تواند آپدیت جعلی به ربات بفرستد.",
    "یک مسیر تصادفی و طولانی برای وب‌هوک بگذارید (مثلاً /webhook/<32+ کاراکتر تصادفی>) و در هر درخواست آن را با مقدار محیطی مقایسه کنید.",
    (("Python", 'WEBHOOK_SECRET = os.environ["WEBHOOK_SECRET"]\n# route: /webhook/{secret}  ->  if secret != WEBHOOK_SECRET: return 404'),
     ("Node.js", 'app.post("/webhook/:secret", (req, res) => {\n  if (req.params.secret !== process.env.WEBHOOK_SECRET) return res.sendStatus(404);\n});'),
     ("Cloudflare Workers", 'if (url.pathname !== `/webhook/${env.WEBHOOK_SECRET}`) return new Response("not found", { status: 404 });')),
)
BG010 = RuleMeta(
    "BG010", "محافظت ادمین فقط در رابط کاربری است", "Admin protection only in the UI",
    Severity.HIGH,
    "پنهان‌کردن دکمهٔ ادمین امنیت نیست؛ اگر سرور شناسهٔ ادمین را بررسی نکند، هرکس مستقیم API ادمین را صدا می‌زند.",
    "در هر endpoint ادمین، روی سرور و بعد از اعتبارسنجی initData، شناسهٔ کاربر را با فهرست ادمین‌ها مقایسه کنید.",
    INITDATA_SNIPPETS,
)
BG017 = RuleMeta(
    "BG017", "وب‌هوک روی HTTP بدون رمزنگاری تنظیم شده است", "Webhook configured over plain HTTP",
    Severity.MEDIUM,
    "وب‌هوک HTTP یعنی آپدیت‌های ربات و توکن در مسیر قابل شنود و دستکاری‌اند.",
    "وب‌هوک را فقط روی HTTPS با گواهی معتبر تنظیم کنید.",
)

MINIAPP_SIGNAL = r"(initData|WebApp|mini[_-]?app|tapi\.bale\.ai|api\.telegram\.org)"
VALIDATION_SIGNAL = (
    r"(validate[_-]?init|verify[_-]?init|WebAppData|init[_-]?data.*(hmac|hash|sign)|"
    r"(hmac|hash|sign).*init[_-]?data|check[_-]?signature)"
)
AUTH_DATE_SIGNAL = r"auth_date"
CLIENT_USER_ID = (
    r"(body|query|params|request\.json|req\.body|data|payload|form)"
    r"[^\n]{0,40}\buser[_-]?id\b|\buser[_-]?id\b[^\n]{0,20}[:=][^\n]{0,40}"
    r"(body|query|params|request|req\.)"
)
WEBHOOK_ROUTE = r"(/webhook|webhook[_-]?url|setWebhook|set_webhook)"
WEBHOOK_SECRET_SIGNAL = r"(webhook[_-]?secret|secret[_-]?token|secret[_-]?path|x-telegram-bot-api-secret-token)"
ADMIN_UI = r"(isAdmin|is_admin|role\s*===?\s*['\"]admin|adminOnly)"
ADMIN_SERVER_SIGNAL = r"(admin[_-]?ids|ADMIN_IDS|is[_-]?admin\s*\(|require[_-]?admin|admin[_-]?guard|check[_-]?admin)"


FRONTEND_SUFFIXES = {"js", "jsx", "ts", "tsx", "mjs", "cjs", "html", "vue", "svelte"}


def check_initdata_unsafe(ctx: RuleContext) -> list[Finding]:
    return [
        make(BG005, Confidence.MEDIUM, source, number, line.strip())
        for source, number, line in ctx.search_lines(r"initDataUnsafe")
        if source.rel.rsplit(".", 1)[-1] in FRONTEND_SUFFIXES
    ]


def check_client_user_id(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(VALIDATION_SIGNAL):
        return []  # validation exists; client id may only be a hint — do not overclaim
    return [
        make(BG006, Confidence.MEDIUM, source, number, line.strip())
        for source, number, line in ctx.search_lines(CLIENT_USER_ID, re.IGNORECASE)
    ]


def check_missing_validation(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(MINIAPP_SIGNAL) and not ctx.has_signal(VALIDATION_SIGNAL):
        return [make(BG007, Confidence.LOW, evidence="mini-app signal found, no validation signal")]
    return []


def check_auth_date(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(VALIDATION_SIGNAL) and not ctx.has_signal(AUTH_DATE_SIGNAL):
        return [make(BG008, Confidence.MEDIUM,
                     evidence="initData validation found, auth_date never referenced")]
    return []


def check_webhook_secret(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(WEBHOOK_SECRET_SIGNAL):
        return []
    return [
        make(BG009, Confidence.MEDIUM, source, number, line.strip())
        for source, number, line in ctx.search_lines(WEBHOOK_ROUTE, re.IGNORECASE)
        if "secret" not in line.lower()
    ][:3]


def check_admin_ui_only(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(ADMIN_SERVER_SIGNAL):
        return []
    findings = []
    for source, number, line in ctx.search_lines(ADMIN_UI):
        if source.rel.rsplit(".", 1)[-1] in {"js", "jsx", "ts", "tsx", "html", "vue"}:
            findings.append(make(BG010, Confidence.LOW, source, number, line.strip()))
    return findings[:3]


def check_http_webhook(ctx: RuleContext) -> list[Finding]:
    return [
        make(BG017, Confidence.MEDIUM, source, number, line.strip())
        for source, number, line in ctx.search_lines(
            r"(setWebhook|set_webhook|webhook[_-]?url)[^\n]*http://(?!localhost|127\.)",
            re.IGNORECASE,
        )
        if "[^" not in line  # skip regex-pattern definitions, e.g. in scanners
    ]
