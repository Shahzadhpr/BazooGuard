"""Bot-input rules: user-controlled bot data reaching dangerous sinks.

Scope is bots and mini apps only. The taint sources are what a bot user
controls: message text/caption, callback data, inline query, uploaded
file names, and mini-app request body/query/params. A rule fires only
when such data (or a clearly formatted string) reaches a sink, and a
recognised safe pattern in the same file silences it. That keeps false
alarms low: unknown variables are reported at lower confidence, never
as confirmed.
"""

from __future__ import annotations

import re

from ..discovery import SourceFile
from ..models import Confidence, Finding, Severity
from .common import RuleContext, RuleMeta, is_comment_line, make

BG019 = RuleMeta(
    "BG019", "تزریق SQL از ورودی کاربر بات", "SQL injection from bot user input",
    Severity.HIGH,
    "متن پیام یا callback کاربر مستقیم داخل کوئری SQL چسبانده شده؛ کاربر می‌تواند کوئری را عوض کند و دادهٔ بقیه را بخواند یا پاک کند.",
    "کوئری را پارامتری بنویسید: جای مقدار علامت ? یا %s بگذارید و مقدار را جدا به execute بدهید.",
    (("Python", 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))'),
     ("Node.js", 'db.query("SELECT * FROM users WHERE id = ?", [userId]);')),
)
BG020 = RuleMeta(
    "BG020", "XSS در مینی‌اپ از دادهٔ کاربر", "XSS in the mini app from user data",
    Severity.HIGH,
    "نام، پیام یا متن کاربر با innerHTML داخل صفحه گذاشته شده؛ کاربر می‌تواند اسکریپت اجرا کند و initData بقیه را بدزدد.",
    "برای متن کاربر textContent استفاده کنید؛ اگر HTML لازم است اول با escape یا DOMPurify پاکسازی کنید.",
    (("JavaScript", "el.textContent = userName; // never innerHTML with user data"),
     ("JavaScript", "el.innerHTML = DOMPurify.sanitize(html);")),
)
BG021 = RuleMeta(
    "BG021", "تزریق دستور از ورودی کاربر بات", "Command injection from bot user input",
    Severity.CRITICAL,
    "ورودی کاربر داخل دستور شل قرار گرفته؛ هر کاربر بات می‌تواند روی سرور دستور دلخواه اجرا کند.",
    "دستور را بدون شل و با لیست آرگومان ثابت اجرا کنید و ورودی کاربر را فقط به‌عنوان یک آرگومان جدا بدهید.",
    (("Python", 'subprocess.run(["ffmpeg", "-i", input_path, output_path], check=True)'),
     ("Node.js", 'execFile("ffmpeg", ["-i", inputPath, outputPath]);')),
)
BG022 = RuleMeta(
    "BG022", "پیمایش مسیر با نام فایل کاربر", "Path traversal via user file name",
    Severity.HIGH,
    "نام فایل یا مسیر ارسالی کاربر بدون بررسی باز می‌شود؛ با ../ می‌شود فایل‌های بیرون پوشهٔ بات را خواند.",
    "فقط نام پایه را بگیرید (basename/secure_filename) و بعد از resolve بررسی کنید مسیر نهایی داخل پوشهٔ مجاز است.",
    (("Python", "name = os.path.basename(file_name)\npath = (UPLOAD_DIR / name).resolve()\nif UPLOAD_DIR not in path.parents: raise ValueError('bad path')"),
     ("Node.js", 'const name = path.basename(fileName);\nconst full = path.resolve(UPLOAD_DIR, name);\nif (!full.startsWith(UPLOAD_DIR)) throw new Error("bad path");')),
)
BG023 = RuleMeta(
    "BG023", "SSRF: درخواست به آدرس ارسالی کاربر", "SSRF: fetching a user-supplied URL",
    Severity.HIGH,
    "بات به آدرسی که کاربر فرستاده درخواست می‌زند؛ می‌شود سرور را وادار کرد به شبکهٔ داخلی یا متادیتای ابری وصل شود.",
    "فقط دامنه‌های مجاز را با allowlist قبول کنید و آدرس‌های خصوصی و داخلی را رد کنید.",
    (("Python", "host = urlparse(url).hostname\nif host not in ALLOWED_HOSTS: raise ValueError('host not allowed')\nrequests.get(url, timeout=5)"),
     ("Node.js", 'const host = new URL(url).hostname;\nif (!ALLOWED_HOSTS.has(host)) throw new Error("host not allowed");\nawait fetch(url);')),
)
BG024 = RuleMeta(
    "BG024", "اجرای کد از ورودی کاربر بات (eval/exec)", "Code execution from bot user input (eval/exec)",
    Severity.CRITICAL,
    "متن ارسالی کاربر با eval یا exec اجرا می‌شود؛ یعنی هر کاربر بات روی سرور کد دلخواه اجرا می‌کند.",
    "هرگز ورودی کاربر را اجرا نکنید؛ برای ماشین‌حساب و مانند آن از پارسر امن (ast.literal_eval یا کتابخانهٔ عبارت) استفاده کنید.",
    (("Python", "value = ast.literal_eval(text)  # data only, never code"),),
)
BG025 = RuleMeta(
    "BG025", "رمزنگاری ضعیف در بات", "Weak cryptography in the bot",
    Severity.MEDIUM,
    "هش سریع برای پسورد، تصادفی ناامن برای توکن/کد، یا مقایسهٔ توکن با == قابل حدس و حملهٔ زمانی است.",
    "برای پسورد bcrypt/argon2، برای توکن secrets یا crypto.randomBytes و برای مقایسه hmac.compare_digest یا timingSafeEqual استفاده کنید.",
    (("Python", "ok = hmac.compare_digest(received, expected)\ncode = secrets.randbelow(900000) + 100000"),
     ("Node.js", "const code = crypto.randomInt(100000, 1000000);\nconst ok = timingSafeEqual(Buffer.from(a), Buffer.from(b));")),
)
BG026 = RuleMeta(
    "BG026", "JWT ناامن برای ورود مینی‌اپ", "Insecure JWT for mini-app login",
    Severity.HIGH,
    "JWT با الگوریتم none، بدون verify یا با رمز ضعیف یعنی هرکس می‌تواند توکن جعلی با شناسهٔ ادمین بسازد.",
    "امضا را همیشه verify کنید، الگوریتم را ثابت و مشخص بگذارید و رمز قوی را از متغیر محیطی بخوانید.",
    (("Python", 'payload = jwt.decode(token, os.environ["JWT_SECRET"], algorithms=["HS256"])'),
     ("Node.js", 'const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });')),
)
BG027 = RuleMeta(
    "BG027", "آپلود فایل کاربر بدون بررسی نوع", "User file upload without type checks",
    Severity.MEDIUM,
    "فایل ارسالی کاربر بدون بررسی پسوند و نوع ذخیره می‌شود؛ می‌شود فایل اجرایی یا اسکریپت آپلود کرد.",
    "پسوند و نوع واقعی فایل را با allowlist بررسی کنید، نام تازهٔ تصادفی بدهید و بیرون از پوشهٔ وب ذخیره کنید.",
    (("Python", "ext = os.path.splitext(name)[1].lower()\nif ext not in {'.jpg', '.png', '.pdf'}: raise ValueError('bad type')"),
     ("Node.js", "const ok = ['image/jpeg', 'image/png'].includes(file.mimetype);\nif (!ok) throw new Error('bad type');")),
)
BG028 = RuleMeta(
    "BG028", "ریدایرکت باز با پارامتر کاربر", "Open redirect via user parameter",
    Severity.MEDIUM,
    "آدرس مقصد ریدایرکت از کاربر گرفته می‌شود؛ لینک رسمی بات می‌تواند کاربر را به سایت فیشینگ بفرستد.",
    "فقط مسیرهای داخلی یا دامنه‌های مجاز را قبول کنید و آدرس کامل خارجی را رد کنید.",
    (("Python", "target = request.args.get('next', '/')\nif urlparse(target).netloc: target = '/'\nreturn redirect(target)"),),
)
BG029 = RuleMeta(
    "BG029", "بازکردن دادهٔ ناامن (pickle/yaml)", "Unsafe deserialization (pickle/yaml)",
    Severity.HIGH,
    "pickle یا yaml.load روی دادهٔ دریافتی یعنی فرستنده می‌تواند هنگام بازشدن داده کد اجرا کند.",
    "برای دادهٔ کاربر JSON استفاده کنید؛ yaml را فقط با SafeLoader بخوانید و pickle را هرگز از شبکه نگیرید.",
    (("Python", "data = json.loads(raw)\nconfig = yaml.safe_load(text)"),),
)
BG030 = RuleMeta(
    "BG030", "لاگ‌کردن توکن یا رمز بات", "Bot token or secret written to logs",
    Severity.HIGH,
    "توکن یا رمز در لاگ چاپ شده؛ هرکس به لاگ دسترسی پیدا کند صاحب بات می‌شود.",
    "هرگز مقدار توکن و رمز را لاگ نکنید؛ اگر لازم است فقط بگویید تنظیم شده یا نشده، بدون مقدار.",
    (("Python", 'logger.info("bot token configured: %s", bool(BOT_TOKEN))'),),
)

# --- taint-lite: variables assigned from what a bot user controls --------
_SOURCE = re.compile(
    r"(\b(message|msg|callback_query|inline_query|chosen_inline_result|"
    r"pre_checkout_query|shipping_query|update)\b[^\n]{0,40}\."
    r"(text|caption|data|query|file_name|file_id|document|photo|voice|audio|video)\b"
    r"|\brequest\.(args|form|json|values|files|data|get_json|headers)\b"
    r"|\breq\.(body|query|params|headers|files)\b"
    r"|initDataUnsafe|searchParams\.get\(|location\.(search|hash))",
    re.IGNORECASE,
)
_ASSIGN = re.compile(
    r"^\s*(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s*(?::[^=;\n]+)?=\s*(.+)$")
_DESTRUCTURE = re.compile(r"^\s*(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(.+)$")


def tainted_vars(source: SourceFile) -> set[str]:
    """Names whose value comes from bot-user input (one file, few passes)."""
    tainted: set[str] = set()
    for _ in range(3):
        grew = False
        for line in source.lines:
            if is_comment_line(line):
                continue
            match = _DESTRUCTURE.match(line)
            if match and (_SOURCE.search(match.group(2))
                          or _uses(match.group(2), tainted)):
                for name in re.findall(r"[A-Za-z_$][\w$]*", match.group(1)):
                    if name not in tainted:
                        tainted.add(name)
                        grew = True
                continue
            match = _ASSIGN.match(line)
            if not match:
                continue
            name, rhs = match.group(1), match.group(2)
            if name in tainted:
                continue
            if _SOURCE.search(rhs) or _uses(rhs, tainted):
                tainted.add(name)
                grew = True
        if not grew:
            break
    return tainted


_USES_CACHE: dict[frozenset, re.Pattern] = {}


def _uses(text: str, names: set[str]) -> bool:
    if not names:
        return False
    key = frozenset(names)
    regex = _USES_CACHE.get(key)
    if regex is None:
        if len(_USES_CACHE) > 512:
            _USES_CACHE.clear()
        regex = _USES_CACHE[key] = re.compile(
            r"\b(?:" + "|".join(re.escape(n) for n in sorted(names)) + r")\b")
    return bool(regex.search(text))


def _first(ctx: RuleContext, meta: RuleMeta, check,
           triggers: tuple[str, ...] = ()) -> list[Finding]:
    """One finding per file per rule: the first confirmed match.

    *triggers* are cheap substrings: a file containing none of them
    cannot match, so its lines are never scanned for this rule.
    """
    findings = []
    for source in ctx.production_files():
        if triggers and not any(t in source.text for t in triggers):
            continue
        # Taint is computed once per file and shared by every rule.
        key = ("tainted", source.rel)
        tainted = ctx._cache.get(key)
        if tainted is None:
            tainted = ctx._cache[key] = tainted_vars(source)
        hit = check(source, tainted)
        if hit is not None:
            number, line, confidence = hit
            findings.append(make(meta, confidence, source, number, line.strip()))
    return findings


_REGEX_DEF = re.compile(r"(re\.compile\s*\(|^\s*r['\"])")


_CODE_LINES_CACHE: dict[int, tuple[SourceFile, tuple]] = {}


def _code_lines(source: SourceFile):
    # Computed once per file and shared by every rule in the scan.
    cached = _CODE_LINES_CACHE.get(id(source))
    if cached is not None and cached[0] is source:
        return cached[1]
    lines = tuple(
        (number, line) for number, line in enumerate(source.lines, start=1)
        if not is_comment_line(line) and not _REGEX_DEF.search(line))
    if len(_CODE_LINES_CACHE) > 4096:
        _CODE_LINES_CACHE.clear()
    _CODE_LINES_CACHE[id(source)] = (source, lines)
    return lines


# --- BG019 SQL injection ---------------------------------------------------
_SQL_WORD = r"(SELECT|INSERT|UPDATE|DELETE|DROP|UNION|WHERE|FROM|VALUES|SET)"
_SQL_SINK = re.compile(r"\.(execute|executemany|executescript|query|raw)\s*\(")
_FORMATTED = re.compile(
    r"(f['\"].*\{\w|['\"][^'\"]*['\"]\s*%|\.format\s*\(|['\"][^'\"]*['\"]\s*\+"
    r"|`[^`]*\$\{|\+\s*[A-Za-z_$][\w$]*\s*\+)")


def _sql_hit(source, tainted):
    sql_vars = set()
    for number, line in _code_lines(source):
        assign = _ASSIGN.match(line)
        if assign and re.search(_SQL_WORD, line, re.IGNORECASE) and _FORMATTED.search(line):
            sql_vars.add(assign.group(1))
        if not _SQL_SINK.search(line):
            continue
        if _uses(line, sql_vars):
            return number, line, Confidence.MEDIUM
        if re.search(_SQL_WORD, line, re.IGNORECASE) and _FORMATTED.search(line):
            conf = Confidence.HIGH if (_SOURCE.search(line) or _uses(line, tainted)) \
                else Confidence.MEDIUM
            return number, line, conf
    return None


def check_sql_injection(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG019, _sql_hit, ("execute", "query", "raw"))


# --- BG020 XSS --------------------------------------------------------------
_XSS_SINK = re.compile(
    r"(\.innerHTML\s*\+?=|\.outerHTML\s*\+?=|insertAdjacentHTML\s*\(|"
    r"document\.write\s*\(|dangerouslySetInnerHTML)")
_XSS_SAFE = re.compile(r"(escape|sanitize|DOMPurify|textContent)", re.IGNORECASE)
_USERISH = re.compile(
    r"\b\w*(user|message|msg|name|text|caption|comment|title|query|input)\w*\b",
    re.IGNORECASE)


def _xss_hit(source, tainted):
    for number, line in _code_lines(source):
        if not _XSS_SINK.search(line) or _XSS_SAFE.search(line):
            continue
        rhs = line.split("=", 1)[-1] if "innerHTML" in line or "outerHTML" in line else line
        # Literal-only HTML is fine; a variable or ${} interpolation is not.
        if not re.search(r"(\$\{|\b[A-Za-z_$][\w$]*\s*[,+)]|__html\s*:\s*[A-Za-z_$])", rhs):
            continue
        if re.search(r"=\s*['\"][^'\"]*['\"]\s*;?\s*$", line):
            continue
        # A number/price/date formatter's output is not user HTML.
        if re.search(r"=\s*(fmt|format|Number|parseInt|parseFloat|Math\.round)\w*\s*\(",
                     line, re.IGNORECASE):
            continue
        # Only user-shaped data is evidence: innerHTML built from static
        # app data or a builder function is normal mini-app code. A
        # userish name counts only inside ${...} or as the direct value.
        interp = " ".join(re.findall(r"\$\{([^}]*)\}", rhs))
        direct = re.match(r"\s*([A-Za-z_$][\w$.]*)\s*;?\s*$", rhs)
        userish = _USERISH.search(interp) or (direct and _USERISH.search(direct.group(1)))
        if not _uses(rhs, tainted) and not userish:
            continue
        conf = Confidence.HIGH if _uses(line, tainted) else Confidence.MEDIUM
        return number, line, conf
    return None


def check_xss(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG020, _xss_hit, ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "dangerouslySetInnerHTML"))


# --- BG021 command injection -------------------------------------------------
_CMD_SINK = re.compile(
    r"(os\.system\s*\(|os\.popen\s*\(|subprocess\.\w+\s*\(|Popen\s*\(|"
    r"\bexec(Sync)?\s*\(|child_process)")


def _strip_strings(text: str) -> str:
    """Remove string literal contents but keep f-string interpolations,
    which are code: f"token {BOT_TOKEN}" must stay visible."""
    return re.sub(r"(['\"])(?:(?!\1).)*\1",
                  lambda m: " ".join(re.findall(r"\{([^}]*)\}", m.group(0))), text)


def _cmd_hit(source, tainted):
    lines = list(_code_lines(source))
    for index, (number, line) in enumerate(lines):
        if not _CMD_SINK.search(_strip_strings(line)):
            continue
        window = line + " " + (lines[index + 1][1] if index + 1 < len(lines) else "")
        shell = "shell=True" in window or re.search(r"os\.(system|popen)\s*\(", line) \
            or re.search(r"\bexec(Sync)?\s*\(", line)
        if not shell:
            continue  # list-argument subprocess without shell is the safe way
        dynamic = _FORMATTED.search(line) or _uses(line, tainted) \
            or re.search(r"\(\s*[A-Za-z_$][\w$]*\s*[,+)]", line)
        if not dynamic:
            continue  # fixed literal command
        conf = Confidence.HIGH if (_uses(line, tainted) or _SOURCE.search(line)) \
            else Confidence.MEDIUM
        return number, line, conf
    return None


def check_command_injection(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG021, _cmd_hit, ("os.system", "os.popen", "subprocess", "Popen", "exec", "child_process"))


# --- BG022 path traversal ------------------------------------------------------
_PATH_SINK = re.compile(
    r"((?<![\w.])open\s*\(|send_file\s*\(|send_document\s*\(|sendFile\s*\(|"
    r"FileResponse\s*\(|os\.path\.join\s*\(|path\.join\s*\()")
_PATH_SAFE = re.compile(
    r"(basename|secure_filename|is_relative_to|commonpath|realpath|resolve\(\))")


def _path_hit(source, tainted):
    if _PATH_SAFE.search(source.text):
        return None
    for number, line in _code_lines(source):
        if not _PATH_SINK.search(line):
            continue
        if _uses(line, tainted) or re.search(
                r"(file_name|filename|document\.|message\.|callback|request\.|req\.)", line):
            return number, line, Confidence.MEDIUM
    return None


def check_path_traversal(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG022, _path_hit, ("open(", "send_file", "send_document", "sendFile", "FileResponse", "path.join"))


# --- BG023 SSRF ------------------------------------------------------------------
_FETCH_SINK = re.compile(
    r"(requests\.(get|post|put|head)\s*\(|httpx\.(get|post)\s*\(|"
    r"urlopen\s*\(|\bfetch\s*\(|axios\.(get|post)\s*\()")
_SSRF_SAFE = re.compile(
    r"(ALLOWED_HOSTS|allowlist|allow_list|hostname\s+(in|not in)|"
    r"is_private|ipaddress|allowedHosts)", re.IGNORECASE)


def _ssrf_hit(source, tainted):
    if _SSRF_SAFE.search(source.text):
        return None
    for number, line in _code_lines(source):
        match = _FETCH_SINK.search(line)
        if not match:
            continue
        arg = line[match.end():]
        if re.match(r"\s*['\"`]https?://", arg):
            continue  # fixed host; user data in path/query is not SSRF
        if _uses(arg, tainted) or _SOURCE.search(arg):
            return number, line, Confidence.HIGH
        if re.match(r"\s*(url|link|href|target_url|user_url)\b", arg, re.IGNORECASE) \
                and _SOURCE.search(source.text):
            return number, line, Confidence.MEDIUM
    return None


def check_ssrf(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG023, _ssrf_hit, ("requests.", "httpx.", "urlopen", "fetch(", "axios."))


# --- BG024 eval/exec ---------------------------------------------------------------
_EVAL_SINK = re.compile(r"(?<![\w.])(eval|exec)\s*\(|new Function\s*\(|runInNewContext\s*\(")


def _eval_hit(source, tainted):
    for number, line in _code_lines(source):
        match = _EVAL_SINK.search(line)
        if not match:
            continue
        arg = line[match.end():]
        if re.match(r"\s*['\"]", arg):
            continue  # literal code string, not user input
        if _uses(arg, tainted) or _SOURCE.search(arg):
            return number, line, Confidence.HIGH
        if re.match(r"\s*\w*(code|expr|input|message|text|query)\w*\b", arg, re.IGNORECASE):
            return number, line, Confidence.MEDIUM
    return None


def check_eval_exec(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG024, _eval_hit, ("eval(", "exec(", "Function(", "runInNewContext"))


# --- BG025 weak crypto ---------------------------------------------------------------
_WEAK_HASH = re.compile(r"(hashlib\.(md5|sha1)\s*\(|createHash\(\s*['\"](md5|sha1)['\"])")
_PASSWORDISH = re.compile(r"(password|passwd|pwd|pass_hash|hashed)", re.IGNORECASE)
_RANDOM_SECRET = re.compile(
    r"\b\w*(token|otp|code|secret|password|session|pin)\w*\s*=\s*[^\n]*Math\.random",
    re.IGNORECASE)
_TOKEN_CMP = re.compile(
    r"\b\w*(token|secret|signature|password|api_?key)\w*\s*==\s*[A-Za-z_$][\w$.]*"
    r"|\b[A-Za-z_$][\w$.]*\s*==\s*\w*(token|secret|signature|password|api_?key)\w*\b",
    re.IGNORECASE)


def _crypto_hit(source, tainted):
    lines = list(_code_lines(source))
    for index, (number, line) in enumerate(lines):
        window = "\n".join(text for _, text in lines[max(0, index - 2):index + 3])
        if _WEAK_HASH.search(line) and _PASSWORDISH.search(window):
            return number, line, Confidence.MEDIUM
        if _RANDOM_SECRET.search(line):
            return number, line, Confidence.MEDIUM
        if _TOKEN_CMP.search(line) and not re.search(
                r"(==\s*(None|True|False|''|\"\")|len\(|bool\()", line):
            return number, line, Confidence.MEDIUM
    return None


def check_weak_crypto(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG025, _crypto_hit, ("md5", "sha1", "Math.random", "token", "secret", "password", "signature", "api_key", "apiKey"))


# --- BG026 insecure JWT -----------------------------------------------------------------
_JWT_NONE = re.compile(
    r"(algorithms?\s*[:=]\s*\[?\s*['\"]none['\"]|alg\w*\s*[:=]\s*['\"]none['\"])",
    re.IGNORECASE)
_JWT_NOVERIFY = re.compile(
    r"(verify\s*=\s*False|verify_signature['\"]?\s*[:=]\s*False|"
    r"jwt\.decode\([^)]*verify\s*=\s*False)")
_JWT_WEAK = re.compile(
    r"jwt\.(encode|decode|sign|verify)\s*\([^)]*['\"](secret|key|password|123456|"
    r"changeme)['\"]", re.IGNORECASE)


def _jwt_hit(source, tainted):
    for number, line in _code_lines(source):
        if _JWT_NONE.search(line) or _JWT_NOVERIFY.search(line) or _JWT_WEAK.search(line):
            return number, line, Confidence.HIGH
    return None


def check_jwt(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG026, _jwt_hit, ("jwt", "JWT"))


# --- BG027 upload without type checks ------------------------------------------------------
_UPLOAD_SINK = re.compile(
    r"(request\.files|req\.files|move_uploaded_file|download_to_drive|"
    r"\.download\s*\(\s*custom_path|multer\s*\(|upload_file|save_uploaded)")
_UPLOAD_SAFE = re.compile(
    r"(allowed_extensions|ALLOWED_EXT|mimetype|content_type|fileFilter|"
    r"endswith\(\s*\(?\s*['\"]\.|splitext|magic\.|filetype|extension\s+(in|not in))",
    re.IGNORECASE)


def _upload_hit(source, tainted):
    if _UPLOAD_SAFE.search(source.text):
        return None
    for number, line in _code_lines(source):
        if _UPLOAD_SINK.search(line):
            # Absence of a check is a hint, not proof: low confidence.
            return number, line, Confidence.LOW
    return None


def check_upload(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG027, _upload_hit, ("request.files", "req.files", "move_uploaded_file", "download_to_drive", "multer", "upload_file", "save_uploaded"))


# --- BG028 open redirect ---------------------------------------------------------------------
_REDIRECT_SINK = re.compile(
    r"(\bredirect\s*\(|res\.redirect\s*\(|location\.href\s*=|location\.replace\s*\()")
_REDIRECT_SAFE = re.compile(
    r"(urlparse|new URL|ALLOWED_HOSTS|allowlist|startswith\(\s*['\"]/)", re.IGNORECASE)


def _redirect_hit(source, tainted):
    if _REDIRECT_SAFE.search(source.text):
        return None
    for number, line in _code_lines(source):
        match = _REDIRECT_SINK.search(line)
        if not match:
            continue
        arg = line[match.end():]
        if re.match(r"\s*['\"]/", arg):
            continue  # fixed internal path
        if _uses(arg, tainted) or _SOURCE.search(arg) or re.search(
                r"(next|url|redirect|return_to|callback)", arg, re.IGNORECASE):
            return number, line, Confidence.MEDIUM
    return None


def check_open_redirect(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG028, _redirect_hit, ("redirect", "location.href", "location.replace"))


# --- BG029 unsafe deserialization ---------------------------------------------------------------
_DESER_SINK = re.compile(
    r"(pickle\.(loads|load)\s*\(|marshal\.loads\s*\(|dill\.loads\s*\(|"
    r"shelve\.open\s*\(|unserialize\s*\(|yaml\.load\s*\()")


def _deser_hit(source, tainted):
    lines = list(_code_lines(source))
    for index, (number, line) in enumerate(lines):
        match = _DESER_SINK.search(line)
        if not match:
            continue
        window = line + " " + (lines[index + 1][1] if index + 1 < len(lines) else "")
        if "yaml.load" in line and ("SafeLoader" in window or "safe_load" in window):
            continue
        arg = line[match.end():]
        if re.match(r"\s*b?['\"]", arg):
            continue  # literal bytes in code, not received data
        conf = Confidence.HIGH if (_uses(arg, tainted) or _SOURCE.search(arg)) \
            else Confidence.MEDIUM
        return number, line, conf
    return None


def check_deserialization(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG029, _deser_hit, ("pickle", "marshal", "dill", "shelve", "unserialize", "yaml.load"))


# --- BG030 logging secrets -------------------------------------------------------------------------
_LOG_SINK = re.compile(
    r"(\bprint\s*\(|console\.(log|info|warn|error|debug)\s*\(|"
    r"logger\.(info|debug|warning|error|exception)\s*\(|logging\.(info|debug|warning|error)\s*\()")
_SECRET_NAME = re.compile(
    r"\b\w*(BOT_TOKEN|bot_token|token|password|passwd|secret|api_?key|private_?key)\w*\b",
    re.IGNORECASE)


def _log_hit(source, tainted):
    for number, line in _code_lines(source):
        match = _LOG_SINK.search(line)
        if not match:
            continue
        arg = line[match.end():]
        if re.search(r"(len\(|bool\(|mask|redact|fingerprint|hashlib|sha256)", arg,
                     re.IGNORECASE):
            continue
        # Only a secret *variable* in the call, not the word in a message.
        code = _strip_strings(arg)
        if _SECRET_NAME.search(code):
            return number, line, Confidence.HIGH
    return None


def check_log_secrets(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG030, _log_hit, ("print(", "console.", "logger.", "logging."))


# --- bot-specific trust rules (BG031+) -----------------------------------
BG031 = RuleMeta(
    "BG031", "اعتماد به callback_data برای هویت یا مالکیت", "Trusting callback_data for identity or ownership",
    Severity.HIGH,
    "شناسهٔ کاربر، ادمین‌بودن یا مالکیت از callback_data خوانده می‌شود؛ کاربر می‌تواند دکمهٔ جعلی با شناسهٔ دیگری بفرستد.",
    "هویت را فقط از from_user بگیرید و مالکیت رکورد را سمت سرور با شناسهٔ همان کاربر بررسی کنید؛ callback_data فقط انتخاب را نشان دهد.",
    (("Python", "action, item_id = query.data.split(':')\nitem = db.get(item_id)\nif item.owner_id != query.from_user.id: return  # ownership check"),),
)
BG032 = RuleMeta(
    "BG032", "اعتماد به پارامتر deep link و start", "Trusting deep-link / start parameters",
    Severity.MEDIUM,
    "پارامتر start مثل شناسهٔ کاربر، معرف یا نقش بدون بررسی پذیرفته می‌شود؛ هرکس می‌تواند لینک جعلی بسازد.",
    "پارامتر start را فقط یک کد ارجاع بدانید و اعتبار و مالکیتش را سمت سرور بررسی کنید؛ هویت از from_user است.",
    (("Python", "code = context.args[0] if context.args else None\nreferrer = db.find_referral(code)  # validate server-side"),),
)
BG033 = RuleMeta(
    "BG033", "تأیید پرداخت بات بدون بررسی مبلغ و payload", "Bot payment confirmed without amount/payload check",
    Severity.CRITICAL,
    "pre_checkout بدون بررسی مبلغ و invoice_payload تأیید می‌شود یا پرداخت موفق بدون تطبیق مبلغ پذیرفته می‌شود؛ کاربر می‌تواند ارزان‌تر یا برای سفارش دیگری پرداخت کند.",
    "در pre_checkout مبلغ، ارز و payload را با سفارش خودتان تطبیق دهید و فقط بعد ok بدهید؛ در successful_payment هم همان بررسی را تکرار کنید.",
    (("Python", "order = db.get(query.invoice_payload)\nok = order and query.total_amount == order.amount and query.currency == 'IRR'\nawait query.answer(ok=bool(ok))"),),
)
BG034 = RuleMeta(
    "BG034", "اعتماد به file_id ارسالی کاربر", "Trusting a user-supplied file_id",
    Severity.MEDIUM,
    "file_id از کاربر گرفته و مستقیم ارسال یا دانلود می‌شود؛ کاربر می‌تواند فایل دیگران را با شناسه‌اش بگیرد.",
    "مالکیت فایل را سمت سرور بررسی کنید و file_id را فقط از رکورد خودتان بردارید، نه از ورودی کاربر.",
    (("Python", "record = db.get_file(file_key)\nif record.owner_id != user_id: raise PermissionError\nawait bot.send_document(chat_id, record.file_id)"),),
)
BG035 = RuleMeta(
    "BG035", "دستور مدیریتی گروه بدون بررسی ادمین", "Group admin command without admin check",
    Severity.HIGH,
    "بن، کیک، محدودکردن یا ارتقای کاربر در گروه انجام می‌شود ولی بررسی ادمین‌بودن فرستنده دیده نمی‌شود؛ هر عضو گروه می‌تواند دستور را اجرا کند.",
    "قبل از دستور مدیریتی با get_chat_member وضعیت فرستنده را بگیرید و فقط ادمین و سازندهٔ گروه را قبول کنید.",
    (("Python", "member = await bot.get_chat_member(chat_id, user_id)\nif member.status not in ('administrator', 'creator'): return"),),
)
BG036 = RuleMeta(
    "BG036", "نبود بررسی تازگی و تکرار وب‌هوک", "No webhook replay / freshness check",
    Severity.LOW,
    "وب‌هوکی که کار حساس انجام می‌دهد update_id را برای جلوگیری از تکرار بررسی نمی‌کند؛ ارسال دوبارهٔ یک update می‌تواند پرداخت یا فعال‌سازی را تکرار کند.",
    "update_idهای پردازش‌شده را نگه دارید و تکراری را رد کنید؛ برای کارهای حساس idempotency بگذارید.",
    (("Python", "if update.update_id in seen_updates: return\nseen_updates.add(update.update_id)"),),
)
BG037 = RuleMeta(
    "BG037", "نشت توکن در پیام یا خطای ارسالی به کاربر", "Token leaked in a message or error sent to the user",
    Severity.CRITICAL,
    "توکن بات یا آدرس API حاوی توکن برای کاربر ارسال یا در پیام خطا نشان داده می‌شود؛ گیرنده صاحب بات می‌شود.",
    "هرگز توکن و آدرس حاوی توکن را به کاربر نفرستید و در خطاها هم نشان ندهید.",
    (("Python", "await message.reply_text('خطایی رخ داد، دوباره تلاش کنید.')  # no internals"),),
)
BG038 = RuleMeta(
    "BG038", "نمایش خطای داخلی به کاربر بات", "Internal error shown to the bot user",
    Severity.MEDIUM,
    "متن استثنا یا استک‌تریس برای کاربر فرستاده می‌شود و جزئیات داخلی سرور، مسیرها و کوئری‌ها لو می‌رود.",
    "خطای کامل را فقط در لاگ سرور بنویسید و به کاربر پیام عمومی و کوتاه بدهید.",
    (("Python", "except Exception:\n    logger.exception('handler failed')\n    await message.reply_text('خطایی رخ داد.')"),),
)
BG039 = RuleMeta(
    "BG039", "دستور حساس بات بدون محدودیت نرخ", "Sensitive bot command without rate limiting",
    Severity.LOW,
    "دستور ورود، کد تأیید، پرداخت یا ادمین بدون محدودیت نرخ است و هدف حدس و سوءاستفادهٔ انبوه می‌شود.",
    "برای هر کاربر محدودیت تلاش و قفل موقت بعد از چند تلاش ناموفق بگذارید.",
    (("Python", "if too_many_attempts(user_id): return  # per-user throttle"),),
)
BG040 = RuleMeta(
    "BG040", "ذخیرهٔ پسورد یا دادهٔ حساس به‌صورت خام", "Storing passwords or sensitive data in plain text",
    Severity.HIGH,
    "پسورد کاربر بدون هش امن ذخیره می‌شود؛ با نشت دیتابیس همهٔ پسوردها لو می‌روند.",
    "پسورد را فقط با bcrypt یا argon2 هش کنید و دادهٔ حساسی را که لازم ندارید اصلاً ذخیره نکنید.",
    (("Python", "password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())"),),
)

_CALLBACK_TRUST = re.compile(
    r"(callback_query\.data|query\.data|callback\.data|data\.split)"
    r"[^\n]{0,60}(user_id|admin|role|is_admin|owner)"
    r"|\b(user_id|admin_id|owner_id|role)\s*=\s*[^\n]*(callback|query\.data|data\.split)",
    re.IGNORECASE)
_OWNERSHIP_SIGNAL = re.compile(
    r"(from_user\.id|owner_id\s*[=!]=|user_id\s*[=!]=|check_owner|is_owner)",
    re.IGNORECASE)


def _callback_hit(source, tainted):
    if _OWNERSHIP_SIGNAL.search(source.text):
        return None
    for number, line in _code_lines(source):
        if _CALLBACK_TRUST.search(line):
            return number, line, Confidence.MEDIUM
    return None


def check_callback_trust(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG031, _callback_hit, ("callback", "query.data"))


_DEEPLINK_TRUST = re.compile(
    r"\b(user_id|admin|role|referrer_id|inviter_id)\s*=\s*[^\n]*"
    r"(start_param|startapp|context\.args|message\.text\.split|deep[_-]?link|start=)"
    r"|(start_param|startapp)[^\n]{0,40}(user_id|admin|role)",
    re.IGNORECASE)


def _deeplink_hit(source, tainted):
    for number, line in _code_lines(source):
        if _DEEPLINK_TRUST.search(line):
            return number, line, Confidence.MEDIUM
    return None


def check_deeplink_trust(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG032, _deeplink_hit, ("start_param", "startapp", "context.args", "deep", "start="))


_PRECHECKOUT_OK = re.compile(
    r"(answer_pre_checkout_query|pre_checkout[^\n]{0,40}\.answer|query\.answer)"
    r"\s*\([^\n]*ok\s*=\s*True")
_PAYMENT_CHECK = re.compile(
    r"(total_amount|invoice_payload|currency|order\.amount|expected_amount)",
    re.IGNORECASE)


def _payment_hit(source, tainted):
    if _PAYMENT_CHECK.search(source.text):
        return None
    for number, line in _code_lines(source):
        if _PRECHECKOUT_OK.search(line):
            return number, line, Confidence.MEDIUM
    return None


def check_bot_payment(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG033, _payment_hit, ("pre_checkout", "preCheckout"))


_FILE_ID_SINK = re.compile(
    r"(send_document|send_photo|send_video|send_audio|get_file|download_file)\s*\(")


def _file_id_hit(source, tainted):
    if _OWNERSHIP_SIGNAL.search(source.text):
        return None
    for number, line in _code_lines(source):
        if _FILE_ID_SINK.search(line) and (
                _uses(line, tainted) and "file" in line.lower()):
            return number, line, Confidence.MEDIUM
        if _FILE_ID_SINK.search(line) and re.search(
                r"(req\.|request\.|body\.|params\.|query\.)[^\n]*file", line, re.IGNORECASE):
            return number, line, Confidence.MEDIUM
    return None


def check_file_id_trust(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG034, _file_id_hit, ("send_document", "send_photo", "send_video", "send_audio", "get_file", "download_file"))


_GROUP_ADMIN_ACTION = re.compile(
    r"(ban_chat_member|kick_chat_member|unban_chat_member|restrict_chat_member|"
    r"promote_chat_member|set_chat_permissions|banChatMember|kickChatMember|"
    r"restrictChatMember|promoteChatMember)")
_GROUP_ADMIN_CHECK = re.compile(
    r"(get_chat_member|getChatMember|ChatMemberStatus|administrators|"
    r"is_admin|check_admin|admin_only)", re.IGNORECASE)


def _group_admin_hit(source, tainted):
    if _GROUP_ADMIN_CHECK.search(source.text):
        return None
    for number, line in _code_lines(source):
        if _GROUP_ADMIN_ACTION.search(line):
            return number, line, Confidence.LOW
    return None


def check_group_admin(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG035, _group_admin_hit, ("ban_chat_member", "kick", "restrict", "promote", "set_chat_permissions", "ChatMember"))


_WEBHOOK_ROUTE = re.compile(
    r"(@\w+\.route\(\s*['\"][^'\"]*webhook|app\.(post|use)\(\s*['\"][^'\"]*webhook|"
    r"router\.post\(\s*['\"][^'\"]*webhook|webhook_handler\s*\()")
_SENSITIVE_ACTION = re.compile(
    r"(payment|activate|balance|subscription|admin|charge|wallet)", re.IGNORECASE)
_REPLAY_SIGNAL = re.compile(
    r"(update_id|seen_updates|processed|idempot|dedup)", re.IGNORECASE)


def _replay_hit(source, tainted):
    if _REPLAY_SIGNAL.search(source.text):
        return None
    lines = list(_code_lines(source))
    for index, (number, line) in enumerate(lines):
        if not _WEBHOOK_ROUTE.search(line):
            continue
        # Sensitive action must be inside/near the handler, not elsewhere
        # in the file (a separate payment route is not webhook replay).
        body = []
        for _, text in lines[index + 1:index + 25]:
            if body and re.match(r"(@|def |class |BG\d|\))", text):
                break
            body.append(text)
        window = "\n".join(body)
        if _SENSITIVE_ACTION.search(window):
            return number, line, Confidence.LOW
    return None


def check_webhook_replay(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG036, _replay_hit, ("webhook", "Webhook"))


_SEND_TO_USER = re.compile(
    r"(reply_text|reply|send_message|sendMessage|answer_callback_query|"
    r"edit_message_text|ctx\.reply|bot\.send)", re.IGNORECASE)


def _token_leak_hit(source, tainted):
    for number, line in _code_lines(source):
        if not _SEND_TO_USER.search(_strip_strings(line)):
            continue
        code = _strip_strings(line)
        if re.search(r"\b\w*(BOT_TOKEN|bot_token|token|secret|api_?key)\w*\b",
                     code, re.IGNORECASE):
            return number, line, Confidence.HIGH
    return None


def check_token_leak_to_user(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG037, _token_leak_hit, ("reply", "send_message", "sendMessage", "answer_callback"))


_ERROR_TO_USER = re.compile(
    r"(reply_text|reply|send_message|sendMessage|ctx\.reply)[^\n]*"
    r"(str\(\s*e\b|str\(\s*exc|traceback|format_exc|repr\(\s*e\b|\{e\}|\{exc\}|"
    r"error\.message|err\.message|e\.message)", re.IGNORECASE)


def _error_hit(source, tainted):
    for number, line in _code_lines(source):
        if _ERROR_TO_USER.search(line):
            return number, line, Confidence.MEDIUM
    return None


def check_error_disclosure(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG038, _error_hit, ("reply", "send_message", "sendMessage"))


_SENSITIVE_COMMAND = re.compile(
    r"(CommandHandler\(\s*['\"](login|otp|verify|password|pay|payment|admin|"
    r"withdraw|charge)['\"]|command\(\s*['\"](login|otp|verify|password|pay|"
    r"payment|admin|withdraw|charge)['\"]|/(login|otp|verify|password|pay|"
    r"payment|admin|withdraw|charge)\b[^\n]{0,30}(handler|command))",
    re.IGNORECASE)
_THROTTLE_SIGNAL = re.compile(
    r"(rate[_-]?limit|ratelimit|throttle|too_many|lockout|cooldown|attempts)",
    re.IGNORECASE)


def _sensitive_command_hit(source, tainted):
    if _THROTTLE_SIGNAL.search(source.text):
        return None
    for number, line in _code_lines(source):
        if _SENSITIVE_COMMAND.search(line):
            return number, line, Confidence.LOW
    return None


def check_sensitive_command_rate(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG039, _sensitive_command_hit, ("CommandHandler", "command(", "/login", "/otp", "/admin", "/pay"))


_STORE_PASSWORD = re.compile(
    r"(insert|update|save|create|set)\w*\s*\([^\n]*\bpassword\b"
    r"|\bpassword\s*[:=]\s*(password|passwd|pwd|message\.text|text)\b",
    re.IGNORECASE)
_HASH_SIGNAL = re.compile(
    r"(bcrypt|argon2|pbkdf2|scrypt|hashpw|make_password|password_hash)",
    re.IGNORECASE)


def _store_password_hit(source, tainted):
    if _HASH_SIGNAL.search(source.text):
        return None
    for number, line in _code_lines(source):
        if _STORE_PASSWORD.search(line) and "hash" not in line.lower():
            return number, line, Confidence.MEDIUM
    return None


def check_plain_password_storage(ctx: RuleContext) -> list[Finding]:
    return _first(ctx, BG040, _store_password_hit, ("password", "passwd"))
