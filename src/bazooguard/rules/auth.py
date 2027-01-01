"""Mini-app authentication, webhook and admin-protection rules."""

from __future__ import annotations

import re

from ..models import Confidence, Finding, Severity
from .common import (
    INITDATA_SNIPPETS, RuleContext, RuleMeta, detect_platforms, make,
)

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
    Severity.MEDIUM,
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
# Broad on purpose: real projects name it validateInitData, tgValidateInitData,
# verify_init_data, checkSignature, or inline the WebAppData HMAC. Missing a
# real validator (false alarm) is worse than accepting a suggestive name.
VALIDATION_SIGNAL = (
    r"((validate|verify|check|auth)[_-]?(init|tg[_-]?init|webapp)|"
    r"init[_-]?data[^\n]{0,60}(hmac|hash|sign|verify|valid)|"
    r"(hmac|hash|sign|verify|valid)[^\n]{0,60}init[_-]?data|"
    r"WebAppData|check[_-]?signature|verify[_-]?signature)"
)
AUTH_DATE_SIGNAL = r"(auth_date|authDate)"
# Client-controlled identity: request body/query/params only. A bare
# ``data["user_id"]`` usually comes from validated initData, not the client.
CLIENT_USER_ID = (
    r"(req\.body|request\.json|request\.args|request\.form|body|query|params|payload|form)"
    r"[^\n]{0,40}\buser[_-]?id\b|\buser[_-]?id\b[^\n]{0,20}[:=][^\n]{0,40}"
    r"(req\.body|request\.|body|query|params|payload)|"
    r"\b(data|payload|body|params|query)\s*(\[\s*['\"]user[_-]?id['\"]\s*\]|"
    r"\.get\(\s*['\"]user[_-]?id['\"])"
)
WEBHOOK_ROUTE = r"(/webhook|webhook[_-]?url|setWebhook|set_webhook)"
WEBHOOK_SECRET_SIGNAL = (
    r"(webhook[_-]?secret|secret[_-]?token|secret[_-]?path|"
    r"x-telegram-bot-api-secret-token|webhook[^\n]{0,40}secret|secret[^\n]{0,40}webhook)"
)
ADMIN_UI = r"(isAdmin|is_admin|role\s*===?\s*['\"]admin|adminOnly)"
# UI *gating* (hiding a panel/button/route), not a mere "admin" label.
ADMIN_GATING = (
    r"(display|hidden|panel|button|menu|route|access|show|visible|render|"
    r"admin[-_ ]?(panel|page|section|area|tab|view))"
)
# Broad server-side admin protection: id lists, singular ADMIN_ID, password
# login + session, guard helpers, env-configured admin chat id, role checks.
ADMIN_SERVER_SIGNAL = (
    r"(admin[_-]?ids?\b|ADMIN_IDS?\b|admin[_-]?chat[_-]?id|is[_-]?admin\w*\s*\(|"
    r"require[_-]?admin|admin[_-]?guard|check[_-]?admin|verify[_-]?admin|"
    r"admin[^\n]{0,30}(login|session|auth)|"
    r"(check|verify|compare)[_-]?(admin[_-]?)?password|"
    r"password[^\n]{0,30}(===?|compare|check)[^\n]{0,30}admin|"
    r"role\s*!==?\s*['\"]admin|not in ADMIN|env\.ADMIN|os\.environ[^\n]*ADMIN)"
)
SERVER_CODE_SIGNAL = (
    r"((from|import|require\()\s*['\"](express|fastapi|flask|django)|express\(\)|"
    r"FastAPI\(|Flask\(|django\.|addEventListener\(['\"]fetch|async fetch\s*\(|"
    r"app\.listen|uvicorn|@app\.|router\.|createServer|workers?\.dev|wrangler)"
)
# Identity-bearing use of initDataUnsafe vs display-only fields.
UNSAFE_IDENTITY = (
    r"initDataUnsafe[^\n]{0,60}(\.user\b[^\n]{0,30}\.id\b|user[_-]?id|chat[_-]?id|"
    r"===?|fetch|body|headers|token|auth)|"
    r"(user[_-]?id|chat[_-]?id)[^\n]{0,40}initDataUnsafe"
)
UNSAFE_DISPLAY = (
    r"initDataUnsafe[^\n]{0,60}(first_name|last_name|username|photo|language|"
    r"is_premium|allows_write|\.user\s*[)&|;,]|\.user\s*$)"
)

FRONTEND_SUFFIXES = {"js", "jsx", "ts", "tsx", "mjs", "cjs", "html", "vue", "svelte"}


def _suffix(rel: str) -> str:
    return rel.rsplit(".", 1)[-1].lower() if "." in rel else ""


def check_initdata_unsafe(ctx: RuleContext) -> list[Finding]:
    # Server-side validation anywhere in shipped code neutralises this:
    # initDataUnsafe is then only a display hint, which is legitimate.
    if ctx.has_signal(VALIDATION_SIGNAL):
        return []
    best: dict[str, Finding] = {}
    for source, number, line in ctx.search_lines(
            r"initDataUnsafe", production_only=True, skip_comments=True):
        if _suffix(source.rel) not in FRONTEND_SUFFIXES:
            continue
        # Identity may be derived on one line and sent/compared a few lines
        # later (const user = ...initDataUnsafe.user; fetch({user_id: user.id})).
        # Only nearby lines count; a fetch elsewhere in a huge file does not.
        window = "\n".join(source.lines[max(0, number - 16):number + 15])
        identity_nearby = bool(
            re.search(UNSAFE_IDENTITY, window)
            or (re.search(r"initDataUnsafe[^\n]{0,40}\.user\b", line)
                and re.search(r"(fetch|body|user[_-]?id|chat[_-]?id)[^\n]{0,60}\.id\b",
                              window))
        )
        if identity_nearby:
            finding = make(BG005, Confidence.MEDIUM, source, number, line.strip())
        elif re.search(UNSAFE_DISPLAY, line):
            # Display-only use without visible validation: worth a note,
            # not a high-severity alarm.
            finding = make(BG005, Confidence.LOW, source, number, line.strip(),
                           severity=Severity.LOW)
        else:
            finding = make(BG005, Confidence.LOW, source, number, line.strip(),
                           severity=Severity.MEDIUM)
        current = best.get(source.rel)
        if current is None or finding.severity.rank > current.severity.rank:
            best[source.rel] = finding
    return list(best.values())[:3]


def check_client_user_id(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(VALIDATION_SIGNAL):
        return []  # validation exists; client id may only be a hint — do not overclaim
    return [
        make(BG006, Confidence.MEDIUM, source, number, line.strip())
        for source, number, line in ctx.search_lines(
            CLIENT_USER_ID, re.IGNORECASE, production_only=True, skip_comments=True)
    ][:3]


def check_missing_validation(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(MINIAPP_SIGNAL) and not ctx.has_signal(VALIDATION_SIGNAL):
        return [make(BG007, Confidence.LOW, evidence="mini-app signal found, no validation signal")]
    return []


def check_auth_date(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(VALIDATION_SIGNAL) and not ctx.has_signal(AUTH_DATE_SIGNAL):
        return [make(BG008, Confidence.LOW,
                     evidence="initData validation found, auth_date never referenced")]
    return []


def check_webhook_secret(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(WEBHOOK_SECRET_SIGNAL):
        return []
    findings = []
    for source, number, line in ctx.search_lines(
            WEBHOOK_ROUTE, re.IGNORECASE, production_only=True, skip_comments=True):
        lowered = line.lower()
        if "secret" in lowered:
            continue
        # Only literal, guessable routes are evidence. A URL built from env
        # or a variable may already contain an unguessable path.
        if not re.search(r"['\"`][^'\"`]*?/webhook[\w./-]*['\"`]", line, re.IGNORECASE):
            continue
        if re.search(r"webhook[/_-][A-Za-z0-9_-]{16,}", line):
            continue  # already an unguessable secret path
        platforms = detect_platforms(ctx)
        if platforms == {"telegram"}:
            findings.append(make(
                BG009, Confidence.MEDIUM, source, number, line.strip(),
                explanation_fa="تلگرام می‌تواند هدر رمز مخفی بفرستد؛ بدون secret_token هرکس می‌تواند آپدیت جعلی به مسیر وب‌هوک بفرستد.",
                fix_fa="هنگام setWebhook مقدار secret_token تصادفی بدهید و هدر X-Telegram-Bot-Api-Secret-Token را در هر درخواست بررسی کنید.",
                explanation_en="Telegram can send a secret header; without a "
                               "secret_token anyone can post fake updates to "
                               "the webhook path.",
                fix_en="Pass a random secret_token to setWebhook and check the "
                       "X-Telegram-Bot-Api-Secret-Token header on every request."))
        elif platforms == {"bale"}:
            findings.append(make(
                BG009, Confidence.MEDIUM, source, number, line.strip(),
                explanation_fa="بله هدر رمز مخفی برای وب‌هوک نمی‌فرستد؛ اگر مسیر وب‌هوک حدس‌زدنی باشد، هرکس می‌تواند آپدیت جعلی به ربات بفرستد.",
                fix_fa="یک مسیر تصادفی و طولانی برای وب‌هوک بگذارید (مثلاً /webhook/<32+ کاراکتر تصادفی>) و در هر درخواست آن را با مقدار محیطی مقایسه کنید.",
                explanation_en="Bale sends no secret webhook header, so a "
                               "guessable webhook path lets anyone post fake "
                               "updates to the bot.",
                fix_en="Use a long random webhook path (e.g. /webhook/<32+ "
                       "random chars>) and compare it against an environment "
                       "value on every request."))
        else:
            findings.append(make(BG009, Confidence.MEDIUM, source, number, line.strip()))
    return findings[:3]


def check_admin_ui_only(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(ADMIN_SERVER_SIGNAL):
        return []
    has_server = ctx.has_signal(SERVER_CODE_SIGNAL)
    findings = []
    for source, number, line in ctx.search_lines(
            ADMIN_UI, production_only=True, skip_comments=True):
        if _suffix(source.rel) not in {"js", "jsx", "ts", "tsx", "html", "vue", "svelte"}:
            continue
        # A label/badge ("is_admin ? 'ادمین'") is display, not protection.
        window = "\n".join(source.lines[max(0, number - 2):number + 1])
        if not re.search(ADMIN_GATING, window, re.IGNORECASE):
            continue
        # Frontend-only project: the server may live elsewhere, so this is
        # a low-severity note, not a high alarm.
        severity = Severity.HIGH if has_server else Severity.LOW
        findings.append(make(BG010, Confidence.LOW, source, number, line.strip(),
                             severity=severity))
    return findings[:3]


def check_http_webhook(ctx: RuleContext) -> list[Finding]:
    return [
        make(BG017, Confidence.MEDIUM, source, number, line.strip())
        for source, number, line in ctx.search_lines(
            r"(setWebhook|set_webhook|webhook[_-]?url)[^\n]*http://(?!localhost|127\.)",
            re.IGNORECASE, production_only=True, skip_comments=True,
        )
        if "[^" not in line  # skip regex-pattern definitions, e.g. in scanners
    ]
