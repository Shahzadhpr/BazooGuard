# 🛡️ BazooGuard

**A Persian-first security auditor for Bale bots and mini apps** — with a
Telegram-ready architecture. Hack your own bot before someone else does.

BazooGuard scans a local bot/mini-app project, finds the common security
mistakes, and produces a **scored report (0–100)** with severity, confidence,
redacted evidence, plain-language explanations and **copy-paste fixes** for
Python, Node.js and Cloudflare Workers.

> ⚠️ Only test your own bot, or one whose owner explicitly authorised you.
> BazooGuard is built for authorised audits and owner reports.

[README فارسی](README.fa.md)

## What it checks

- Leaked Bale/Telegram bot tokens (fingerprint only — never the value)
- Secrets in frontend env vars (`VITE_`, `NEXT_PUBLIC_`, …)
- Committed or un-ignored `.env` files
- Trusting `initDataUnsafe` or a client-sent `user_id` (IDOR)
- Missing server-side `initData` validation or `auth_date` expiry
- Webhook routes without a secret path (Bale sends no secret header)
- Admin protection that only hides UI buttons
- Wildcard CORS, missing CSP / security headers
- Client-trusted payment success, hardcoded secrets, debug mode,
  missing rate-limit signals, plain-HTTP webhooks
- Opt-in live header/CORS checks and authorised `initData` tamper tests

Absence-of-signal heuristics are reported with low confidence. BazooGuard
does not overclaim and is not a replacement for a full penetration test.

## Install & run

Download a standalone binary for Windows/macOS/Linux from Releases
(SHA-256 checksums included), or use Python 3.10+:

```bash
pip install .
bazooguard scan ./my-bot
# PDF report to send to the bot owner (default when --output has no format)
bazooguard scan ./my-bot --output report.pdf
bazooguard scan ./my-bot --format html --output report.html
bazooguard scan ./my-bot --format sarif --output report.sarif
bazooguard scan ./my-bot --url https://miniapp.example
bazooguard scan ./my-bot --tamper-url https://api.example/auth --i-have-permission
bazooguard rules
```

Exit codes: `0` clean at the `--fail-on` threshold (default `high`),
`1` findings, `2` usage/runtime error.

Zero runtime dependencies — Python standard library only. The PDF report
uses the optional extra (`pip install "bazooguard[pdf]"`, already included
in the standalone binaries) and a system Persian font; pass `--font PATH`
if yours is not found automatically. No network by default; bot tokens
are never requested or stored; secrets in reports are redacted to a
SHA-256 fingerprint.

## Auditing someone else's bot

With the owner's permission you can audit their bot and hand them the PDF
report. See the [audit guide](docs/audit-guide.md) for a permission-first
outreach template, what to ask the owner for, and how to deliver the
report. Never ask for the bot token.

## GitHub Action

```yaml
- uses: Shahzadhpr/BazooGuard@v1
  with:
    path: .
    fail-on: high
    format: sarif
    output: bazooguard.sarif
```

## Development

```bash
python -m unittest discover -s tests -v
```

MIT licensed — see [LICENSE](LICENSE).
