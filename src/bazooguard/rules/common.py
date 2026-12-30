"""Rule registry and shared helpers.

Heuristic rules state their confidence honestly: a pattern match is evidence,
not proof. Absence-of-signal rules are always low/medium confidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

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


@dataclass
class RuleContext:
    files: list[SourceFile]
    tracked: set[str] | None  # git-tracked paths, None if unknown

    def joined(self) -> str:
        return "\n".join(f.text for f in self.files)

    def has_signal(self, pattern: str) -> bool:
        regex = re.compile(pattern, re.IGNORECASE)
        return any(regex.search(f.text) for f in self.files)

    def search_lines(self, pattern: str, flags: int = 0):
        """Yield (file, line_number, line_text) for every matching line."""
        regex = re.compile(pattern, flags)
        for source in self.files:
            for number, line in enumerate(source.lines, start=1):
                if regex.search(line):
                    yield source, number, line


def make(meta: RuleMeta, confidence: Confidence, source: SourceFile | None = None,
         line: int = 0, evidence: str = "") -> Finding:
    return Finding(
        rule_id=meta.rule_id,
        title_fa=meta.title_fa,
        title_en=meta.title_en,
        severity=meta.severity,
        confidence=confidence,
        explanation_fa=meta.explanation_fa,
        fix_fa=meta.fix_fa,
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
