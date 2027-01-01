<div align="center">

# 🛡️ BazooGuard

### Hack your own bot before someone else does.

**A Persian-first security auditor for Bale bots and mini apps** — Telegram-ready architecture, plain-language reports, copy-paste fixes.

[![Version](https://img.shields.io/badge/version-v1.1.0-teal)](https://github.com/Shahzadhpr/BazooGuard/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-yellow)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/runtime%20dependencies-none-brightgreen)](#security--privacy-of-the-tool-itself)
[![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)](#install)

[🇮🇷 فارسی](README.fa.md) · [Audit guide](docs/audit-guide.md) · [Releases](https://github.com/Shahzadhpr/BazooGuard/releases)

</div>

> ⚠️ **Authorised use only.** Test your own bot, or one whose owner explicitly gave you permission. BazooGuard is built for authorised audits and owner reports — never for probing other people's bots without asking.

---

## Why BazooGuard?

Bale and Telegram mini apps share the same trap doors: a bot token pasted into frontend code, `initDataUnsafe` trusted as identity, an admin panel protected only by a hidden button, a payment marked "successful" because the client said so. Generic scanners don't know these patterns; BazooGuard is built specifically for them.

- 🔍 **Purpose-built rules** for bot/mini-app mistakes — leaked tokens, `initData` validation, webhooks, admin panels, payments.
- 📄 **A scored Persian PDF report (0–100)** you can hand to the bot owner, with severity, confidence, redacted evidence, and a plain-language explanation of every finding.
- 🩹 **Copy-paste fixes** for Python, Node.js/Express, and Cloudflare Workers.
- 🔒 **Private by design** — runs locally, no network by default, zero runtime dependencies, and it never asks for your bot token.
- 🤖 **CI-ready** — exit codes, `--fail-on`, SARIF output, and a GitHub Action.

## What it checks

| Category | Checks | Severity |
|---|---|---|
| 🔑 Secrets | Leaked bot token in code (`BG001`), secrets in frontend env vars like `VITE_` / `NEXT_PUBLIC_` (`BG002`), committed `.env` (`BG003`), un-ignored `.env` (`BG004`), hardcoded secrets (`BG014`) | Critical–Medium |
| 🪪 Identity & `initData` | Trusting `initDataUnsafe` (`BG005`), trusting a client-sent `user_id` — classic IDOR (`BG006`), no server-side `initData` validation signal (`BG007`), no `auth_date` expiry check (`BG008`) | High–Medium |
| 🪝 Webhooks | Webhook route without a secret path (`BG009`), webhook over plain HTTP (`BG017`) | High–Medium |
| 👑 Admin & payments | Admin protection only in the UI (`BG010`), client-trusted payment success (`BG018`) | High–Critical |
| 🌐 Web hardening | Wildcard CORS (`BG011`), missing CSP signal (`BG012`), missing security headers (`BG013`), debug mode on (`BG015`), no rate-limit signal (`BG016`) | Medium–Low |
| 💉 Bot user input | SQL injection from message/callback text (`BG019`), XSS in the mini app (`BG020`), command injection (`BG021`), path traversal via user file names (`BG022`), SSRF to a user-sent URL (`BG023`), eval/exec of user text (`BG024`), weak crypto (`BG025`), insecure JWT (`BG026`), unchecked file uploads (`BG027`), open redirect (`BG028`), unsafe deserialization (`BG029`), secrets in logs (`BG030`) | Critical–Medium |
| 🤖 Bot trust | Trusting `callback_data` for identity/ownership (`BG031`), trusting deep-link/start parameters (`BG032`), bot payment confirmed without amount/payload check (`BG033`), trusting a user-supplied `file_id` (`BG034`), group admin commands without an admin check (`BG035`), no webhook replay check (`BG036`), token leaked to the user (`BG037`), internal errors shown to users (`BG038`), sensitive commands without rate limiting (`BG039`), plain-text password storage (`BG040`) | Critical–Low |
| 📡 Live (opt-in) | Missing live security headers (`BG101`), live wildcard CORS (`BG102`), plain-HTTP URL (`BG103`), server accepting forged/missing `initData` (`BG104`), inconclusive tamper result (`BG105`) | Varies |

Run `bazooguard rules` to list every rule. Absence-of-signal heuristics are reported with low confidence — BazooGuard would rather say "not sure" than overclaim.

## Report outputs

| Format | How | Best for |
|---|---|---|
| 📄 **PDF (Persian, RTL)** | `--output report.pdf` — the default file report | Sending to the bot owner |
| 🌐 HTML (Persian, RTL) | `--format html --output report.html` | Browsing findings |
| 🧾 JSON | `--format json --output report.json` | Your own tooling |
| 🛠️ SARIF | `--format sarif --output report.sarif` | GitHub code scanning |
| 💻 Terminal | no `--output` | Quick local checks |

Every report carries a **0–100 score with a grade**, severity counts, and per-finding confidence, redacted evidence, explanation, and fix. Secrets are never printed — only a SHA-256 fingerprint.

## Install

### Standalone binary (no Python needed)

Download from [Releases](https://github.com/Shahzadhpr/BazooGuard/releases) — SHA-256 checksums included in `SHA256SUMS.txt`:

| Platform | File |
|---|---|
| Windows x64 | `bazooguard-windows-x64.exe` |
| macOS (Apple Silicon) | `bazooguard-macos-arm64` |
| macOS (Intel) | `bazooguard-macos-x64` |
| Linux x64 | `bazooguard-linux-x64` |
| Linux arm64 | `bazooguard-linux-arm64` |

PDF support is already included in the binaries.

### Python 3.10+

```bash
git clone https://github.com/Shahzadhpr/BazooGuard.git
cd BazooGuard
pip install .            # core scanner — zero dependencies
pip install ".[pdf]"     # add this for PDF reports
```

Or install the wheel from Releases: `pip install bazooguard-1.1.0-py3-none-any.whl`

## Usage

```bash
# Interactive mode: asks for the bot folder and writes a PDF report
bazooguard

# Drag-and-drop: drop the bot folder onto the executable, or pass it directly
bazooguard ./my-bot

# English help with examples
bazooguard --help

# Scan the current folder, report in the terminal
bazooguard scan

# Scan a project and write the Persian PDF report (default format)
bazooguard scan ./my-bot --output report.pdf

# Other formats
bazooguard scan ./my-bot --format html --output report.html
bazooguard scan ./my-bot --format json --output report.json
bazooguard scan ./my-bot --format sarif --output report.sarif

# List all rules
bazooguard rules

# No colours (the NO_COLOR env var works too)
bazooguard scan ./my-bot --no-color
```

Useful flags:

```bash
# Fail CI on medium findings and up (default threshold: high)
bazooguard scan ./my-bot --fail-on medium

# Skip paths (repeatable)
bazooguard scan ./my-bot --exclude 'examples/*' --exclude 'tests/*'

# Optional: your own Persian font for the PDF (Vazirmatn is bundled by default)
bazooguard scan ./my-bot --output report.pdf --font /path/to/Vazirmatn.ttf
```

Exit codes: `0` clean at the `--fail-on` threshold · `1` findings at or above it · `2` usage/runtime error.

False positive on one line? Suppress it inline:

```python
user = init_data_unsafe.user  # bazooguard: ignore BG005
```

Try it on the bundled examples: `examples/vulnerable-app` (scores 0/100) and `examples/secure-app` (scores 100/100).

## Live checks (opt-in, permission required)

Static scanning needs no network. Two live checks exist, both off by default:

```bash
# Read-only: security headers + CORS of your mini-app URL
bazooguard scan ./my-bot --url https://miniapp.example

# Tamper test: does the server reject forged/missing/expired initData?
# Only against your own endpoint, or with the owner's explicit permission.
bazooguard scan ./my-bot --tamper-url https://api.example/auth --i-have-permission
```

The tamper test sends at most three clearly-labelled requests and refuses to run without `--i-have-permission`.

## Auditing someone else's bot

With the owner's permission, you can audit their bot and hand them the PDF report. The [audit guide](docs/audit-guide.md) ([نسخهٔ فارسی](docs/audit-guide.fa.md)) covers a permission-first outreach template, what to ask the owner for (a URL or the code — **never the bot token**), how to handle a leaked token you spot in public, and how to deliver the report privately.

## GitHub Action

```yaml
- uses: Shahzadhpr/BazooGuard@v1.1.0
  with:
    path: .
    fail-on: high        # critical | high | medium | low | never
    format: sarif        # terminal | pdf | html | json | sarif
    output: bazooguard.sarif
```

## Security & privacy of the tool itself

- 🏠 **Local only** — your code never leaves your machine; no network unless you pass `--url` or `--tamper-url`.
- 🚫 **No token, ever** — BazooGuard never requests, needs, or stores a bot token.
- 🎭 **Redacted evidence** — secret values are replaced with a SHA-256 fingerprint in every report.
- 📦 **Zero runtime dependencies** — Python standard library only, so there is no supply chain to audit. (PDF rendering uses the optional `fpdf2` + `uharfbuzz` extra, bundled in the binaries.)
- 🧱 **Hardened file walking** — bounded sizes, symlink-escape protection, no shell execution, HTML-escaped reports with CSP.

Found a vulnerability in BazooGuard itself? See [SECURITY.md](SECURITY.md).

## Honest limitations

- BazooGuard is a focused auditor for common bot/mini-app mistakes — **not a replacement for a full penetration test**.
- Some rules are absence-of-signal heuristics ("no validation code seen"), so false positives and false negatives are possible; confidence labels and inline suppression exist for exactly that.
- It scans code you give it locally; it cannot see a closed backend you don't have access to.
- PDF reports use the bundled Vazirmatn font (SIL OFL), so they render the same on every system; `--font` overrides it if you prefer another font.

## Development

```bash
git clone https://github.com/Shahzadhpr/BazooGuard.git
cd BazooGuard
PYTHONPATH=src python3 -m bazooguard --help
python -m unittest discover -s tests -v
```

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE) © Shahzad Hassanpour

<div align="center">

🛡️ *Scan your own bot first. Fix it before someone else finds it.*

</div>
