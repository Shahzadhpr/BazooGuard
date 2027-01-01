"""Rule registry and shared helpers.

Heuristic rules state their confidence honestly: a pattern match is evidence,
not proof. Absence-of-signal rules are always low/medium confidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..discovery import SourceFile
from ..models import Confidence, Finding, Severity
from ..redaction import redact

INITDATA_PY = '''\
import hashlib, hmac, time
from urllib.parse import parse_qsl

def validate_init_data(init_data: str, bot_token: str, max_age: int = 3600) -> dict:
    pairs = dict(parse_qsl(init_data, keep_blank_values=True))
    received = pairs.pop("hash", "")
    check = "\\n".join(f"{k}={v}" for k, v in sorted(pairs.items()))
    secret = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
    expected = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, received):
        raise ValueError("invalid initData hash")
    if time.time() - int(pairs.get("auth_date", 0)) > max_age:
        raise ValueError("initData expired")
    return pairs  # user id comes from here, never from the client body'''

INITDATA_JS = '''\
import { createHmac, timingSafeEqual } from "node:crypto";

export function validateInitData(initData, botToken, maxAge = 3600) {
  const params = new URLSearchParams(initData);
  const hash = params.get("hash") ?? "";
  params.delete("hash");
  const check = [...params.entries()].sort().map(([k, v]) => `${k}=${v}`).join("\\n");
  const secret = createHmac("sha256", "WebAppData").update(botToken).digest();
  const expected = createHmac("sha256", secret).update(check).digest("hex");
  if (!timingSafeEqual(Buffer.from(expected), Buffer.from(hash))) throw new Error("invalid hash");
  if (Date.now() / 1000 - Number(params.get("auth_date")) > maxAge) throw new Error("expired");
  return Object.fromEntries(params);
}'''

INITDATA_WORKER = '''\
// Cloudflare Workers (Web Crypto)
async function hmac(key, data) {
  const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(data)));
}
export async function validateInitData(initData, botToken, maxAge = 3600) {
  const params = new URLSearchParams(initData);
  const hash = params.get("hash") ?? "";
  params.delete("hash");
  const check = [...params.entries()].sort().map(([k, v]) => `${k}=${v}`).join("\\n");
  const secret = await hmac(new TextEncoder().encode("WebAppData"), botToken);
  const digest = await hmac(secret, check);
  const expected = [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
  if (expected !== hash) throw new Error("invalid hash");
  if (Date.now() / 1000 - Number(params.get("auth_date")) > maxAge) throw new Error("expired");
  return Object.fromEntries(params);
}'''

INITDATA_SNIPPETS = (
    ("Python", INITDATA_PY),
    ("Node.js", INITDATA_JS),
    ("Cloudflare Workers", INITDATA_WORKER),
)


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title_fa: str
    title_en: str
    severity: Severity
    explanation_fa: str
    fix_fa: str
    snippets: tuple[tuple[str, str], ...] = ()



# English explanation/fix per rule, used by the terminal report.
# The Persian text stays on RuleMeta for the PDF/HTML reports.
EN_TEXT: dict[str, tuple[str, str]] = {
    "BG001": (
        "A bot token is the bot itself: anyone holding it can send messages "
        "as the bot and read its data.",
        "Revoke the token in BotFather / Bale right away and issue a new one, "
        "then keep it only in a server environment variable. Deleting it from "
        "the code is not enough; it stays in git history.",
    ),
    "BG002": (
        "VITE_ and NEXT_PUBLIC_ variables are baked into the browser "
        "JavaScript bundle, where anyone can read them.",
        "Move the secret to the server and expose it only through an "
        "authenticated API; rotate the leaked value too.",
    ),
    "BG003": (
        "A .env file usually holds tokens and passwords; once committed, "
        "everyone with repo access can read them all.",
        "Remove it from git (git rm --cached .env), add it to .gitignore, "
        "and rotate every secret inside it.",
    ),
    "BG004": (
        "The .env file exists but is not in .gitignore, so one careless "
        "commit publishes every secret in it.",
        "Add a .env line to .gitignore and ship a .env.example with no "
        "real values for everyone else.",
    ),
    "BG014": (
        "A hardcoded secret spreads with every copy of the project, and "
        "rotating it means changing code and redeploying.",
        "Move it to an environment variable or secret manager and rotate "
        "the current value.",
    ),
    "BG005": (
        "initDataUnsafe can be tampered with by the user; identity is only "
        "trustworthy when the server verifies the initData signature.",
        "Send the raw initData to the server and verify its signature and "
        "auth_date there; use initDataUnsafe for display only.",
    ),
    "BG006": (
        "If the server takes user_id from the request body or query, anyone "
        "can send someone else's id and act as them (IDOR).",
        "Take the user id only from server-validated initData, never from "
        "client input.",
    ),
    "BG007": (
        "Mini-app signals exist but no code verifying the initData signature "
        "was found; user identity is probably not checked.",
        "Implement initData validation on the server (snippets are in the "
        "PDF/HTML report). Ignore this if validation runs in another service.",
    ),
    "BG008": (
        "Without an auth_date check, a leaked old initData stays usable "
        "forever.",
        "Reject the request when auth_date is older than, say, one hour.",
    ),
    "BG009": (
        "Bale sends no secret webhook header, so a guessable webhook path "
        "lets anyone post fake updates to the bot.",
        "Use a long random webhook path (e.g. /webhook/<32+ random chars>) "
        "and compare it against an environment value on every request.",
    ),
    "BG010": (
        "Hiding the admin button is not security; if the server does not "
        "check the admin id, anyone can call the admin API directly.",
        "On every admin endpoint, after validating initData on the server, "
        "compare the user id against your admin list.",
    ),
    "BG017": (
        "An HTTP webhook means bot updates and the token can be sniffed or "
        "tampered with in transit.",
        "Serve the webhook only over HTTPS with a valid certificate.",
    ),
    "BG011": (
        "Access-Control-Allow-Origin: * lets any website call your API from "
        "a visitor's browser; with credentials it gets dangerous.",
        "Allow only your own mini-app origin in CORS.",
    ),
    "BG012": (
        "Without a CSP, one simple XSS can run attacker script inside the "
        "mini app and steal initData.",
        "Set a strict Content-Security-Policy header and allow only the "
        "sources you need.",
    ),
    "BG013": (
        "Headers like X-Content-Type-Options and Referrer-Policy block a "
        "few simple attacks and signal a hardened server.",
        "Set X-Content-Type-Options: nosniff and Referrer-Policy: "
        "no-referrer, and close extra browser features with Permissions-Policy.",
    ),
    "BG015": (
        "Debug mode in production shows errors, and sometimes an interactive "
        "console, to visitors.",
        "Enable debug only through an environment variable, off by default.",
    ),
    "BG016": (
        "Login, admin and payment endpoints without a rate limit invite "
        "password guessing and bulk abuse.",
        "Add rate limiting and a temporary lockout after a few failed "
        "attempts on sensitive routes.",
    ),
    "BG018": (
        "If the server believes the client's word that payment succeeded, "
        "anyone gets the subscription or product for free.",
        "Always verify the payment server-side with the gateway "
        "(verify/inquiry) and match amount and order against your own "
        "record; never trust a status sent from the frontend.",
    ),
    "BG101": (
        "The live mini-app response has no basic security headers, so the "
        "browser protects the user less.",
        "Set Content-Security-Policy, X-Content-Type-Options and "
        "Referrer-Policy on every response.",
    ),
    "BG102": (
        "The live server returns Access-Control-Allow-Origin: *, so any "
        "website can call the API.",
        "Allow only your own mini-app origin.",
    ),
    "BG103": (
        "A mini app over HTTP means initData and user data can be sniffed "
        "in transit.",
        "Enable HTTPS with a valid certificate and redirect HTTP to HTTPS.",
    ),
    "BG104": (
        "In the authorised test the server did not reject missing, forged "
        "or expired initData, so user identity can be faked.",
        "Enforce initData signature and auth_date validation on the server "
        "and reject invalid requests with 401.",
    ),
    "BG105": (
        "The response was neither a clear rejection (401/403) nor a clear "
        "acceptance (200); check by hand that the right endpoint was chosen.",
        "Pick the mini app's auth endpoint and re-test with the owner's "
        "permission.",
    ),
    "BG019": (
        "Bot user text or callback data is pasted straight into a SQL query; "
        "the user can reshape the query and read or delete other people's data.",
        "Use a parameterized query: put ? or %s where the value goes and pass "
        "the value separately to execute.",
    ),
    "BG020": (
        "A user's name, message or text is put into the page with innerHTML; "
        "they can run script in the mini app and steal other users' initData.",
        "Use textContent for user text; if HTML is required, escape it or run "
        "it through DOMPurify first.",
    ),
    "BG021": (
        "Bot user input lands inside a shell command; any bot user can run "
        "arbitrary commands on the server.",
        "Run the command without a shell, with a fixed argument list, and pass "
        "user input only as a separate argument.",
    ),
    "BG022": (
        "A user-supplied file name or path is opened unchecked; ../ reaches "
        "files outside the bot's folder.",
        "Take only the base name (basename/secure_filename), resolve the path, "
        "and check it stays inside the allowed folder.",
    ),
    "BG023": (
        "The bot fetches a URL the user sent; it can be made to call the "
        "internal network or cloud metadata endpoints.",
        "Allow only listed hosts (allowlist) and reject private/internal "
        "addresses.",
    ),
    "BG024": (
        "Text sent by the user is executed with eval/exec; any bot user runs "
        "arbitrary code on the server.",
        "Never execute user input; for calculators use a safe parser such as "
        "ast.literal_eval or an expression library.",
    ),
    "BG025": (
        "A fast hash for passwords, insecure randomness for tokens/codes, or "
        "comparing tokens with == invites guessing and timing attacks.",
        "Use bcrypt/argon2 for passwords, secrets or crypto.randomBytes for "
        "tokens, and hmac.compare_digest or timingSafeEqual for comparison.",
    ),
    "BG026": (
        "A JWT with alg none, no verification, or a weak secret lets anyone "
        "forge a token with an admin id.",
        "Always verify the signature, pin the algorithm, and read a strong "
        "secret from an environment variable.",
    ),
    "BG027": (
        "A user-uploaded file is saved without extension/type checks; an "
        "executable or script can be uploaded.",
        "Check the extension and real type against an allowlist, give it a "
        "random new name, and store it outside the web folder.",
    ),
    "BG028": (
        "The redirect target comes from the user; the bot's official link can "
        "send people to a phishing site.",
        "Accept only internal paths or allowlisted hosts and reject full "
        "external URLs.",
    ),
    "BG029": (
        "pickle or yaml.load on received data lets the sender run code while "
        "the data is being unpacked.",
        "Use JSON for user data, yaml only with SafeLoader, and never accept "
        "pickle from the network.",
    ),
    "BG030": (
        "The token or a secret is printed to the logs; anyone who reads the "
        "logs owns the bot.",
        "Never log token/secret values; at most log whether they are set, "
        "without the value.",
    ),
    "BG031": (
        "User id, admin flag or ownership is read from callback_data; a user "
        "can send a forged button carrying someone else's id.",
        "Take identity only from from_user and check record ownership on the "
        "server against that user; callback_data only carries the choice.",
    ),
    "BG032": (
        "The start parameter is accepted as a user id, referrer or role "
        "without checks; anyone can craft such a link.",
        "Treat the start parameter as a referral code only and validate it "
        "server-side; identity comes from from_user.",
    ),
    "BG033": (
        "pre_checkout is approved without checking amount and invoice_payload, "
        "or a successful payment is accepted without matching the amount; a "
        "user can pay less or for a different order.",
        "In pre_checkout match amount, currency and payload against your own "
        "order before answering ok, and repeat the check on successful_payment.",
    ),
    "BG034": (
        "A file_id from the user is sent or downloaded directly; a user can "
        "fetch someone else's file by its id.",
        "Check file ownership on the server and take file_id only from your "
        "own record, never from user input.",
    ),
    "BG035": (
        "Ban, kick, restrict or promote runs in a group with no check that "
        "the sender is an admin; any group member can run the command.",
        "Before a moderation command, fetch the sender with get_chat_member "
        "and accept only administrators and the creator.",
    ),
    "BG036": (
        "A webhook doing sensitive work does not check update_id for "
        "duplicates; replaying one update can repeat a payment or activation.",
        "Remember processed update_ids and reject duplicates; make sensitive "
        "actions idempotent.",
    ),
    "BG037": (
        "The bot token, or an API URL containing it, is sent to the user or "
        "shown in an error; the recipient owns the bot.",
        "Never send the token or a token-bearing URL to users, and never show "
        "it in errors.",
    ),
    "BG038": (
        "The exception text or stack trace is sent to the user, leaking "
        "server internals, paths and queries.",
        "Log the full error on the server only and give the user a short, "
        "generic message.",
    ),
    "BG039": (
        "A login, verification-code, payment or admin command has no rate "
        "limit and invites guessing and bulk abuse.",
        "Add per-user attempt limits and a temporary lockout after a few "
        "failed attempts.",
    ),
    "BG040": (
        "A user password is stored without a secure hash; one database leak "
        "exposes every password.",
        "Hash passwords only with bcrypt or argon2, and do not store "
        "sensitive data you do not need.",
    ),
}

_NON_PROD_DIRS = {
    "tests", "test", "__tests__", "fixtures", "fixture", "examples", "example",
    "samples", "sample", "docs", "doc", "e2e", "spec", "mocks", "__mocks__",
}
_NON_PROD_NAME = re.compile(
    r"(?i)^(test_|conftest\.|.*(_test|\.test|\.spec)\.[a-z]+$|README.*\.md$)"
)


def is_non_production(rel: str) -> bool:
    """True for tests, examples, fixtures and documentation.

    Findings there are usually teaching material, not shipped code, and a
    validation snippet in a README must not count as server-side protection.
    """
    parts = rel.split("/")
    if any(part.lower() in _NON_PROD_DIRS for part in parts[:-1]):
        return True
    name = parts[-1]
    return bool(_NON_PROD_NAME.match(name)) or name.lower().endswith(".md")


_COMMENT_START = ("//", "#", "/*", "*", "<!--", "--", ";", "%")


def is_comment_line(line: str) -> bool:
    """True when the whole line is a comment (pattern in prose, not code)."""
    stripped = line.strip()
    return stripped.startswith(_COMMENT_START)


@dataclass
class RuleContext:
    files: list[SourceFile]
    tracked: set[str] | None  # git-tracked paths, None if unknown
    # Per-scan caches: rules share file lists, joined text, compiled
    # patterns and signal answers instead of rescanning per rule.
    _cache: dict = field(default_factory=dict, repr=False)

    def production_files(self) -> list[SourceFile]:
        if "production" not in self._cache:
            self._cache["production"] = [
                f for f in self.files if not is_non_production(f.rel)]
        return self._cache["production"]

    def joined(self) -> str:
        if "joined" not in self._cache:
            self._cache["joined"] = "\n".join(f.text for f in self.files)
        return self._cache["joined"]

    def _joined_production(self) -> str:
        if "joined_production" not in self._cache:
            self._cache["joined_production"] = "\n".join(
                f.text for f in self.production_files())
        return self._cache["joined_production"]

    def has_signal(self, pattern: str, production_only: bool = True) -> bool:
        """Signal search over shipped code only by default: a snippet in
        tests/docs neither protects production nor proves a flaw there."""
        key = ("signal", pattern, production_only)
        if key not in self._cache:
            text = self._joined_production() if production_only else self.joined()
            self._cache[key] = bool(re.search(pattern, text, re.IGNORECASE))
        return self._cache[key]

    def search_lines(self, pattern: str, flags: int = 0,
                     production_only: bool = False, skip_comments: bool = False):
        """Yield (file, line_number, line_text) for every matching line."""
        key = ("regex", pattern, flags)
        regex = self._cache.get(key)
        if regex is None:
            regex = self._cache[key] = re.compile(pattern, flags)
        files = self.production_files() if production_only else self.files
        for source in files:
            for number, line in enumerate(source.lines, start=1):
                if skip_comments and is_comment_line(line):
                    continue
                if regex.search(line):
                    yield source, number, line


def make(meta: RuleMeta, confidence: Confidence, source: SourceFile | None = None,
         line: int = 0, evidence: str = "",
         severity: Severity | None = None, explanation_fa: str | None = None,
         fix_fa: str | None = None, explanation_en: str | None = None,
         fix_en: str | None = None) -> Finding:
    default_en = EN_TEXT.get(meta.rule_id, ("", ""))
    return Finding(
        rule_id=meta.rule_id,
        title_fa=meta.title_fa,
        title_en=meta.title_en,
        severity=severity if severity is not None else meta.severity,
        confidence=confidence,
        explanation_fa=explanation_fa or meta.explanation_fa,
        fix_fa=fix_fa or meta.fix_fa,
        explanation_en=explanation_en or default_en[0],
        fix_en=fix_en or default_en[1],
        path=source.rel if source else "",
        line=line,
        evidence=redact(evidence) if evidence else "",
        snippets=meta.snippets,
    )


PLACEHOLDER_RE = re.compile(
    r"(?i)(example|sample|placeholder|your[_-]?|xxx+|changeme|fake|test|dummy|"
    r"\$\{|process\.env|os\.environ|getenv|env\[|import\.meta\.env)"
)


def looks_like_placeholder(value: str) -> bool:
    return bool(PLACEHOLDER_RE.search(value))


def looks_like_fake_token(token: str) -> bool:
    """Obviously invented bot tokens used in docs/tests: repeated or
    sequential digits, or a secret part made of one repeated character."""
    bot_id, _, secret = token.partition(":")
    if len(set(bot_id)) <= 2:
        return True
    if bot_id in "01234567890123456789" or bot_id in "98765432109876543210":
        return True
    if len(set(secret)) <= 3:
        return True
    return bool(re.search(r"(?i)(example|fake|sample|placeholder|your|xxxx|test)", secret))


BALE_SIGNAL = r"(Bale\.WebApp|tapi\.bale\.ai|bale\.ai)"
TELEGRAM_SIGNAL = r"(Telegram\.WebApp|api\.telegram\.org|telegram\.org)"


def detect_platforms(ctx: RuleContext) -> set[str]:
    """Which bot platforms shipped code targets: {"bale"}, {"telegram"},
    both, or empty when unknown. Platform-specific rules/messages must
    not be applied across platforms."""
    platforms = set()
    if ctx.has_signal(BALE_SIGNAL):
        platforms.add("bale")
    if ctx.has_signal(TELEGRAM_SIGNAL):
        platforms.add("telegram")
    return platforms
