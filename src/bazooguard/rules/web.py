"""Web hardening rules: CORS, CSP, headers, debug, rate limits, payments."""

from __future__ import annotations

import re

from ..models import Confidence, Finding, Severity
from .common import RuleContext, RuleMeta, make

BG011 = RuleMeta(
    "BG011", "CORS برای همهٔ دامنه‌ها باز است", "Wildcard CORS",
    Severity.MEDIUM,
    "Access-Control-Allow-Origin: * یعنی هر سایتی می‌تواند از مرورگر کاربر به API شما درخواست بفرستد؛ همراه با credential خطرناک‌تر می‌شود.",
    "فقط دامنهٔ مینی‌اپ خودتان را در CORS مجاز کنید.",
    (("Node.js", 'app.use(cors({ origin: "https://your-miniapp.example" }));'),
     ("Cloudflare Workers", 'headers.set("Access-Control-Allow-Origin", "https://your-miniapp.example");')),
)
BG012 = RuleMeta(
    "BG012", "نشانه‌ای از Content-Security-Policy دیده نشد", "No CSP signal found",
    Severity.MEDIUM,
    "بدون CSP، یک XSS ساده می‌تواند اسکریپت مهاجم را در مینی‌اپ اجرا کند و initData را بدزدد.",
    "هدر Content-Security-Policy سخت‌گیرانه بگذارید و فقط منابع لازم را مجاز کنید.",
    (("Cloudflare Workers", 'headers.set("Content-Security-Policy", "default-src \'self\'; script-src \'self\'; object-src \'none\'; base-uri \'self\'");'),
     ("Node.js", 'app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["\'self\'"] } } }));')),
)
BG013 = RuleMeta(
    "BG013", "هدرهای امنیتی پایه دیده نشدند", "Basic security headers not found",
    Severity.LOW,
    "هدرهایی مثل X-Content-Type-Options و Referrer-Policy جلوی چند حملهٔ ساده را می‌گیرند و بودنشان نشانهٔ سخت‌سازی سرور است.",
    "X-Content-Type-Options: nosniff و Referrer-Policy: no-referrer و قابلیت‌های اضافی مرورگر را با Permissions-Policy ببندید.",
)
BG015 = RuleMeta(
    "BG015", "حالت دیباگ روشن است", "Debug mode enabled",
    Severity.MEDIUM,
    "حالت دیباگ در محیط واقعی خطاها و گاهی کنسول تعاملی را به کاربر نشان می‌دهد.",
    "دیباگ را فقط با متغیر محیطی و پیش‌فرض خاموش فعال کنید.",
)
BG016 = RuleMeta(
    "BG016", "نشانه‌ای از محدودیت نرخ درخواست دیده نشد", "No rate-limit signal found",
    Severity.LOW,
    "endpointهای لاگین، ادمین و پرداخت بدون rate limit هدف حملهٔ حدس رمز و سوءاستفادهٔ انبوه می‌شوند.",
    "برای مسیرهای حساس rate limit و قفل موقت بعد از چند تلاش ناموفق بگذارید.",
)
BG018 = RuleMeta(
    "BG018", "موفقیت پرداخت از کاربر پذیرفته می‌شود", "Payment success trusted from the client",
    Severity.CRITICAL,
    "اگر سرور حرف کاربر دربارهٔ پرداخت موفق را باور کند، هرکس بدون پرداخت اشتراک یا محصول می‌گیرد.",
    "پرداخت را همیشه سمت سرور از درگاه استعلام و تأیید کنید (verify/inquiry) و مبلغ و سفارش را با رکورد خودتان تطبیق دهید؛ به وضعیت ارسالی از فرانت اعتماد نکنید.",
    (("Python", "# after callback: ask the gateway, do not trust the client\nresult = gateway.verify(authority, amount=order.amount)\nif result.ok and result.amount == order.amount:\n    activate(order)"),
     ("Node.js", "const result = await gateway.verify({ authority, amount: order.amount });\nif (result.ok) await activate(order);")),
)

CORS_WILDCARD = (
    r"(Access-Control-Allow-Origin['\"]?\]?\s*[:=]\s*['\"]\*['\"]|"
    r"origin\s*:\s*['\"]\*['\"]|allow_origins\s*=\s*\[\s*['\"]\*['\"]|CORS\(.*origins?\s*=\s*['\"]\*['\"])"
)
CSP_SIGNAL = r"(Content-Security-Policy|contentSecurityPolicy|content_security_policy)"
HEADERS_SIGNAL = (
    r"(X-Content-Type-Options|Referrer-Policy|helmet|secure[_-]?headers|"
    r"SecurityMiddleware|django\.middleware\.security|secureHeaders|"
    r"add_security_headers|SECURE_CONTENT_TYPE_NOSNIFF)"
)
# CSP matters most when HTML is served; a pure JSON API is lower risk.
HTML_SIGNAL = r"(text/html|index\.html|render_template|send_file|TemplateResponse|StaticFiles|\.html\b)"
# Real server code only: a Vite/React "export default" is not a server,
# and CSP/headers for a static SPA belong to the hosting config.
SERVER_SIGNAL = (
    r"((from|import|require\()\s*['\"](express|fastapi|flask|django)|express\(\)|"
    r"FastAPI\(|Flask\(|django\.|addEventListener\(['\"]fetch|async fetch\s*\(|"
    r"app\.listen|uvicorn|@app\.(route|get|post)|createServer|wrangler)"
)
SENSITIVE_ROUTE = r"(/login|/admin|/payment|/checkout|/verify|admin[_-]?login)"
RATE_LIMIT_SIGNAL = r"(rate[_-]?limit|ratelimit|slowapi|express-rate-limit|throttle|lockout|too many requests|429)"
PAYMENT_CLIENT_TRUST = (
    r"(payment[_-]?status|is[_-]?paid)[^\n]{0,30}(===?|==)\s*(true|['\"]paid['\"]|['\"]success['\"])|"
    r"(body|query|params|req\.body|request\.json)[^\n]{0,40}(payment[_-]?status|is[_-]?paid)"
)
PAYMENT_VERIFY_SIGNAL = (
    r"(verify|inquiry|callback[^\n]{0,40}gateway|gateway[^\n]{0,40}verify|"
    r"zarinpal|idpay|nextpay|check[_-]?payment|payment[_-]?verify|verify[_-]?payment)"
)


def check_wildcard_cors(ctx: RuleContext) -> list[Finding]:
    findings = []
    credentials = ctx.has_signal(
        r"(allow[_-]?credentials\s*[:=]\s*true|credentials\s*:\s*true|"
        r"Access-Control-Allow-Credentials)")
    for source, number, line in ctx.search_lines(
            CORS_WILDCARD, re.IGNORECASE, production_only=True, skip_comments=True):
        # Development-only CORS is not a production flaw.
        window = "\n".join(source.lines[max(0, number - 3):number + 2])
        if re.search(r"(NODE_ENV|development|DEBUG|localhost)", window, re.IGNORECASE) \
                and re.search(r"(if|===?|==|development)", window, re.IGNORECASE):
            continue
        if credentials:
            findings.append(make(BG011, Confidence.HIGH, source, number, line.strip(),
                                 severity=Severity.HIGH))
        else:
            # Wildcard CORS without credentials on a public API is common
            # and low-risk; report it, but do not overclaim.
            findings.append(make(BG011, Confidence.MEDIUM, source, number, line.strip(),
                                 severity=Severity.LOW))
    return findings[:3]


def check_csp(ctx: RuleContext) -> list[Finding]:
    serves_html = (ctx.has_signal(HTML_SIGNAL)
                   or ctx.has_signal(r"(initData|WebApp|mini[_-]?app)")
                   or any(
        f.rel.lower().endswith((".html", ".htm")) for f in ctx.production_files()))
    if (ctx.has_signal(SERVER_SIGNAL) and serves_html
            and not ctx.has_signal(CSP_SIGNAL)):
        return [make(BG012, Confidence.LOW, evidence="HTML-serving server found, no CSP signal")]
    return []


def check_security_headers(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(SERVER_SIGNAL) and not ctx.has_signal(HEADERS_SIGNAL):
        return [make(BG013, Confidence.LOW, evidence="server code found, no security-header signal")]
    return []


def check_debug(ctx: RuleContext) -> list[Finding]:
    pattern = r"(DEBUG\s*=\s*True|debug\s*[:=]\s*true|app\.run\([^)]*debug\s*=\s*True)"
    findings = []
    for source, number, line in ctx.search_lines(
            pattern, production_only=True, skip_comments=True):
        if "environ" in line or "process.env" in line or "getenv" in line:
            continue
        # Frontend build/logger debug flags are not server debug mode.
        if re.search(r"(?i)(vite|webpack|logger|loglevel|devtools|source_?map)", line):
            continue
        if source.rel.rsplit(".", 1)[-1].lower() in {"json", "yml", "yaml", "toml"} \
                and "debug" in line.lower() and "DEBUG" not in line:
            continue
        findings.append(make(BG015, Confidence.MEDIUM, source, number, line.strip()))
    return findings[:3]


def check_rate_limit(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(SENSITIVE_ROUTE) and not ctx.has_signal(RATE_LIMIT_SIGNAL):
        return [make(BG016, Confidence.LOW,
                     evidence="sensitive route found, no rate-limit signal")]
    return []


_FRONTEND_SUFFIXES = {"js", "jsx", "ts", "tsx", "html", "vue", "svelte"}


def check_payment_trust(ctx: RuleContext) -> list[Finding]:
    if ctx.has_signal(PAYMENT_VERIFY_SIGNAL):
        return []
    findings = []
    for source, number, line in ctx.search_lines(
            PAYMENT_CLIENT_TRUST, re.IGNORECASE,
            production_only=True, skip_comments=True):
        # Showing "paid" in the UI is display; trusting it on the server
        # is the flaw. Frontend-only matches are not reported.
        suffix = source.rel.rsplit(".", 1)[-1].lower() if "." in source.rel else ""
        if suffix in _FRONTEND_SUFFIXES and not re.search(
                r"(app\.|router\.|@.*route|export default|addEventListener)", source.text):
            continue
        findings.append(make(BG018, Confidence.MEDIUM, source, number, line.strip()))
    return findings[:3]
