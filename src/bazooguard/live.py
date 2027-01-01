"""Opt-in live checks. No network happens unless the user asks for it.

Tamper tests additionally require an explicit permission flag and are meant
only for the owner's own endpoint or one they are authorised to test.
"""

from __future__ import annotations

import ipaddress
import json
import time
import urllib.error
import urllib.parse
import urllib.request

from .models import Confidence, Finding, Severity
from .rules.common import RuleMeta, make

USER_AGENT = "BazooGuard/1.0 (+authorised security audit)"
TIMEOUT = 10
MAX_REDIRECTS = 3
TAMPER_DELAY_SECONDS = 0.35

BG101 = RuleMeta(
    "BG101", "هدرهای امنیتی در پاسخ زنده نیستند", "Live response missing security headers",
    Severity.MEDIUM,
    "پاسخ زندهٔ مینی‌اپ هدرهای امنیتی پایه را ندارد؛ مرورگر محافظت کمتری از کاربر می‌کند.",
    "Content-Security-Policy و X-Content-Type-Options و Referrer-Policy را روی همهٔ پاسخ‌ها بگذارید.",
)
BG102 = RuleMeta(
    "BG102", "CORS زنده برای همه باز است", "Live wildcard CORS",
    Severity.MEDIUM,
    "سرور زنده Access-Control-Allow-Origin: * برمی‌گرداند؛ هر سایتی می‌تواند به API درخواست بفرستد.",
    "فقط دامنهٔ مینی‌اپ خودتان را مجاز کنید.",
)
BG103 = RuleMeta(
    "BG103", "آدرس زنده روی HTTP بدون رمزنگاری است", "Live URL served over plain HTTP",
    Severity.HIGH,
    "مینی‌اپ روی HTTP یعنی initData و اطلاعات کاربر در مسیر قابل شنود است.",
    "HTTPS با گواهی معتبر فعال کنید و HTTP را به HTTPS هدایت کنید.",
)
BG104 = RuleMeta(
    "BG104", "سرور initData جعلی یا ناقص را پذیرفت", "Server accepted forged/missing initData",
    Severity.CRITICAL,
    "در تست مجاز، سرور درخواستی با initData حذف‌شده، جعلی یا منقضی را رد نکرد؛ یعنی جعل هویت کاربر ممکن است.",
    "اعتبارسنجی امضای initData و auth_date را روی سرور اجباری کنید و درخواست نامعتبر را با 401 رد کنید.",
)
BG105 = RuleMeta(
    "BG105", "نتیجهٔ تست دستکاری قطعی نشد", "Tamper test inconclusive",
    Severity.INFO,
    "پاسخ سرور نه رد قطعی (401/403) بود نه پذیرش قطعی (200)؛ دستی بررسی کنید endpoint درست انتخاب شده باشد.",
    "endpoint احراز هویت مینی‌اپ را انتخاب کنید و دوباره با اجازهٔ صاحب آن تست کنید.",
)

_BLOCKED_HOSTS = {"169.254.169.254", "metadata.google.internal", "metadata"}


class LiveCheckError(ValueError):
    pass


def validate_url(url: str) -> urllib.parse.ParseResult:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise LiveCheckError("The URL must start with http:// or https://.")
    if parsed.username or parsed.password:
        raise LiveCheckError("The URL must not contain a username or password.")
    host = parsed.hostname.lower()
    if host in _BLOCKED_HOSTS:
        raise LiveCheckError("This address is not allowed for live checks.")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and ip.is_link_local:
        raise LiveCheckError("Link-local addresses are not allowed for live checks.")
    return parsed


class _LimitedRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        self.count = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.count += 1
        if self.count > MAX_REDIRECTS:
            raise LiveCheckError("Too many redirects.")
        validate_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _request(url: str, method: str = "GET", body: bytes | None = None,
             headers: dict[str, str] | None = None) -> tuple[int, dict[str, str]]:
    validate_url(url)
    request = urllib.request.Request(url, data=body, method=method)
    request.add_header("User-Agent", USER_AGENT)
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    opener = urllib.request.build_opener(_LimitedRedirect())
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            response.read(65_536)  # bounded read; body content is never reported
            return response.status, {k.lower(): v for k, v in response.headers.items()}
    except urllib.error.HTTPError as error:
        return error.code, {k.lower(): v for k, v in (error.headers or {}).items()}


def check_live_url(url: str) -> list[Finding]:
    parsed = validate_url(url)
    findings: list[Finding] = []
    if parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        findings.append(make(BG103, Confidence.HIGH, evidence=url))
    status, headers = _request(url)
    missing = [name for name in
               ("content-security-policy", "x-content-type-options", "referrer-policy")
               if name not in headers]
    if missing:
        findings.append(make(
            BG101, Confidence.HIGH,
            evidence=f"HTTP {status}; missing: {', '.join(missing)}",
        ))
    if headers.get("access-control-allow-origin", "").strip() == "*":
        # Wildcard CORS is only dangerous with credentials; alone it is a
        # low-severity hardening note, not a medium alarm.
        with_credentials = headers.get(
            "access-control-allow-credentials", "").strip().lower() == "true"
        findings.append(make(
            BG102, Confidence.HIGH, evidence="Access-Control-Allow-Origin: *",
            severity=Severity.MEDIUM if with_credentials else Severity.LOW))
    return findings


def _tamper_payloads() -> list[tuple[str, dict]]:
    now = int(time.time())
    forged = urllib.parse.urlencode({
        "query_id": "bazooguard-test", "user": '{"id": 999999999}',
        "auth_date": now, "hash": "0" * 64,
    })
    expired = urllib.parse.urlencode({
        "query_id": "bazooguard-test", "user": '{"id": 999999999}',
        "auth_date": now - 7 * 24 * 3600, "hash": "0" * 64,
    })
    return [
        ("missing initData", {}),
        ("forged initData", {"initData": forged}),
        ("expired initData", {"initData": expired}),
    ]


def run_tamper_tests(url: str, *, permission_confirmed: bool) -> list[Finding]:
    """Send at most three clearly-labelled requests to an authorised endpoint."""
    if not permission_confirmed:
        raise LiveCheckError(
            "Tamper tests are only allowed with the bot owner's permission; "
            "add --i-have-permission to confirm you have it."
        )
    validate_url(url)
    findings: list[Finding] = []
    for label, payload in _tamper_payloads():
        body = json.dumps(payload).encode("utf-8")
        status, _ = _request(
            url, method="POST", body=body,
            headers={"Content-Type": "application/json", "X-BazooGuard-Test": label},
        )
        if status == 200:
            # 200 alone is not proof: a public endpoint or an error body
            # with HTTP 200 looks the same from outside.
            findings.append(make(BG104, Confidence.MEDIUM,
                                 evidence=f"{label} -> HTTP 200"))
        elif status not in {400, 401, 403}:
            findings.append(make(BG105, Confidence.LOW,
                                 evidence=f"{label} -> HTTP {status}"))
        time.sleep(TAMPER_DELAY_SECONDS)
    return findings
