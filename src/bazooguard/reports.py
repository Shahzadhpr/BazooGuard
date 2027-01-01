"""Report renderers: terminal, Persian RTL HTML, JSON and SARIF.

Every dynamic string is escaped in HTML; evidence is redacted upstream.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from . import __version__
from .models import Finding, ScanResult, Severity
from .scoring import grade, score

_SEVERITY_COLOR = {
    Severity.CRITICAL: "#dc2626",
    Severity.HIGH: "#ea580c",
    Severity.MEDIUM: "#d97706",
    Severity.LOW: "#2563eb",
    Severity.INFO: "#64748b",
}


def _meta(result: ScanResult) -> dict:
    value = score(result.findings)
    return {
        "tool": "BazooGuard",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": result.target,
        "live_url": result.live_url or None,
        "files_scanned": result.files_scanned,
        "bytes_scanned": result.bytes_scanned,
        "skipped_files": result.skipped_files,
        "score": value,
        "grade": grade(value),
        "counts": result.counts(),
    }


def render_json(result: ScanResult) -> str:
    payload = _meta(result)
    payload["findings"] = [f.to_dict() for f in result.sorted_findings()]
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def render_sarif(result: ScanResult) -> str:
    rules: dict[str, dict] = {}
    sarif_results = []
    level = {Severity.CRITICAL: "error", Severity.HIGH: "error",
             Severity.MEDIUM: "warning", Severity.LOW: "note", Severity.INFO: "none"}
    for finding in result.sorted_findings():
        rules.setdefault(finding.rule_id, {
            "id": finding.rule_id,
            "name": finding.rule_id,
            "shortDescription": {"text": finding.title_en},
            "fullDescription": {"text": finding.explanation_en},
            "help": {"text": finding.fix_en},
            "properties": {"severity": finding.severity.value, "tags": ["security", "bale"]},
        })
        location: dict = {}
        if finding.path:
            location = {"physicalLocation": {
                "artifactLocation": {"uri": finding.path},
                "region": {"startLine": max(1, finding.line)},
            }}
        sarif_results.append({
            "ruleId": finding.rule_id,
            "level": level[finding.severity],
            "message": {"text": f"{finding.title_en} — {finding.evidence}".strip(" —")},
            "locations": [location] if location else [],
            "properties": {"confidence": finding.confidence.value},
        })
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "BazooGuard", "version": __version__,
                "informationUri": "https://github.com/Shahzadhpr/BazooGuard",
                "rules": list(rules.values()),
            }},
            "results": sarif_results,
        }],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


def render_terminal(result: ScanResult, color: bool = False) -> str:
    from .terminal_ui import SEVERITY_COLOR, SEVERITY_EMOJI, paint, score_bar

    meta = _meta(result)
    counts = meta["counts"]
    lines = [
        paint("🛡️  BazooGuard", "\033[38;5;43m", color, bold=True),
        f"🎯 Target: {result.target}",
        f"📄 Files scanned: {result.files_scanned}",
        f"🏆 Security score: {meta['score']}/100 ({meta['grade']})  "
        f"{score_bar(meta['score'], color)}",
        "🔴 Critical: {critical} | 🟠 High: {high} | 🟡 Medium: {medium} | "
        "🔵 Low: {low}".format(**counts),
        "",
    ]
    if not result.findings:
        lines.append("✅ No issues found. (That means BazooGuard's checks saw "
                     "nothing — not a guarantee of complete security.)")
    for finding in result.sorted_findings():
        where = f"{finding.path}:{finding.line}" if finding.path else "live/general check"
        badge = paint(f"[{finding.severity.label_en}]",
                      SEVERITY_COLOR[finding.severity], color, bold=True)
        lines.append(
            f"{SEVERITY_EMOJI[finding.severity]} {badge} {finding.rule_id} "
            f"{finding.title_en} ({finding.confidence.label_en})"
        )
        lines.append(f"    📍 {where}")
        if finding.evidence:
            lines.append(f"    🔎 Evidence: {finding.evidence}")
        lines.append(f"    ⚠️  Why it matters: {finding.explanation_en}")
        lines.append(f"    🔧 Fix: {finding.fix_en}")
        lines.append("")
    lines.append("Only test your own bot, or one whose owner authorised you in writing.")
    return "\n".join(lines) + "\n"


def _finding_card(finding: Finding) -> str:
    esc = html.escape
    color = _SEVERITY_COLOR[finding.severity]
    where = f"{finding.path}:{finding.line}" if finding.path else "بررسی زنده/کلی"
    snippets = "".join(
        f"<details><summary>{esc(label)}</summary><pre dir=\"ltr\">{esc(code)}</pre></details>"
        for label, code in finding.snippets
    )
    evidence = (
        f"<p class=\"evidence\" dir=\"ltr\">{esc(finding.evidence)}</p>" if finding.evidence else ""
    )
    return f"""<article class="card">
  <header><span class="badge" style="background:{color}">{esc(finding.severity.label_fa)}</span>
  <h3>{esc(finding.rule_id)} · {esc(finding.title_fa)}</h3>
  <span class="conf">اطمینان: {esc(finding.confidence.label_fa)}</span></header>
  <p class="where" dir="ltr">{esc(where)}</p>{evidence}
  <p><strong>چرا مهم است؟</strong> {esc(finding.explanation_fa)}</p>
  <p><strong>راه اصلاح:</strong> {esc(finding.fix_fa)}</p>{snippets}
</article>"""


def render_html(result: ScanResult) -> str:
    esc = html.escape
    meta = _meta(result)
    counts = meta["counts"]
    cards = "\n".join(_finding_card(f) for f in result.sorted_findings()) or (
        '<article class="card ok"><h3>✅ مشکلی پیدا نشد</h3>'
        "<p>در بررسی‌های بازوگارد چیزی دیده نشد؛ این تضمین امنیت کامل نیست.</p></article>"
    )
    return f"""<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>گزارش امنیت بازوگارد</title>
<style>
:root{{--bg:#0f172a;--card:#ffffff;--ink:#0f172a;--muted:#64748b;--line:#e2e8f0}}
*{{box-sizing:border-box}}body{{margin:0;font-family:Tahoma,system-ui,sans-serif;background:#f1f5f9;color:var(--ink)}}
.hero{{background:linear-gradient(135deg,#0f172a,#134e4a);color:#fff;padding:2rem 1rem}}
.wrap{{max-width:920px;margin:0 auto;padding:0 1rem}}
.score{{display:flex;gap:1rem;align-items:center;flex-wrap:wrap}}
.ring{{width:104px;height:104px;border-radius:50%;background:conic-gradient(#2dd4bf {meta['score']}%,#334155 0);
display:grid;place-items:center;font-size:1.7rem;font-weight:700}}
.ring span{{background:#0f172a;width:82px;height:82px;border-radius:50%;display:grid;place-items:center}}
.stats{{display:flex;gap:.6rem;flex-wrap:wrap;margin-top:1rem}}
.stat{{background:rgba(255,255,255,.12);border:1px solid rgba(255,255,255,.25);border-radius:12px;padding:.5rem .9rem}}
main{{padding:1.2rem 0 2.5rem}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:1rem 1.1rem;margin:0 0 1rem;
box-shadow:0 1px 3px rgba(15,23,42,.06)}}
.card header{{display:flex;gap:.6rem;align-items:center;flex-wrap:wrap}}
.card h3{{margin:0;font-size:1.05rem}}
.badge{{color:#fff;border-radius:999px;padding:.15rem .7rem;font-size:.8rem;font-weight:700}}
.conf{{color:var(--muted);font-size:.85rem;margin-inline-start:auto}}
.where{{color:var(--muted);font-family:monospace;text-align:left}}
.evidence{{background:#fef2f2;border:1px solid #fecaca;border-radius:10px;padding:.5rem .7rem;
font-family:monospace;text-align:left;overflow-wrap:anywhere}}
details{{margin-top:.5rem}}summary{{cursor:pointer;color:#0f766e;font-weight:700}}
pre{{background:#0f172a;color:#e2e8f0;border-radius:12px;padding:1rem;overflow:auto;text-align:left;font-size:.85rem}}
footer{{color:var(--muted);text-align:center;padding:1rem;font-size:.9rem}}
@media print{{.hero{{background:#fff;color:#000}}.ring span{{background:#fff}}}}
</style>
</head>
<body>
<section class="hero"><div class="wrap">
<h1>🛡️ گزارش امنیت بازوگارد</h1>
<div class="score"><div class="ring"><span>{meta['score']}</span></div>
<div><p>امتیاز امنیت از ۱۰۰ · درجهٔ {esc(str(meta['grade']))}</p>
<p dir="ltr" style="text-align:left">{esc(result.target)}</p>
<p>{result.files_scanned} فایل بررسی شد · {esc(str(meta['generated_at']))}</p></div></div>
<div class="stats">
<span class="stat">بحرانی: {counts['critical']}</span><span class="stat">بالا: {counts['high']}</span>
<span class="stat">متوسط: {counts['medium']}</span><span class="stat">کم: {counts['low']}</span>
</div></div></section>
<main class="wrap">{cards}</main>
<footer>بازوگارد {esc(__version__)} · فقط روی ربات خودتان یا با اجازهٔ صاحب آن تست کنید.
این گزارش جایگزین تست نفوذ کامل نیست.</footer>
</body>
</html>
"""
