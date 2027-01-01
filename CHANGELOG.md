# Changelog

## 1.2.0 — 2027-01-01

- 22 new bot-focused checks (BG019–BG040), each with a safe-pattern
  exemption, honest confidence and positive/negative tests: SQL/command
  injection, XSS, path traversal, SSRF, eval/exec, weak crypto, insecure
  JWT, unchecked uploads, open redirect, unsafe deserialization, secrets
  in logs, trusting callback_data / deep-link parameters / user file_id,
  bot payment confirmation without amount/payload checks, group admin
  commands without an admin check, webhook replay, token or internal
  errors leaked to users, sensitive commands without rate limiting, and
  plain-text password storage. Bot user input (message, callback, inline
  query, uploaded file names, mini-app requests) is tracked to the sink,
  so safe code stays silent: DeutschPlus Bale, Shopino and
  Admin-Dashboard still scan 100/100.
- Faster scans (about 4x on real projects): rules share cached file
  lists, joined text, compiled patterns, signal answers, per-file taint
  and code lines, and each rule pre-filters files by cheap trigger
  substrings. No behaviour or result changes, no new dependencies.

- English command line: banner, help, errors, interactive prompt, spinner, `rules` table and the terminal report are now in English (Persian renders badly in terminals). The PDF and HTML reports stay Persian. Every rule gained an English explanation and fix for the terminal report.
- Accuracy audit (no false alarms): server-side initData validation anywhere
  in shipped code now neutralises the initDataUnsafe rule, display-only
  initDataUnsafe use is a low note, admin labels are not "UI-only
  protection", server-side admin login/id checks are recognised, tests /
  examples / docs / comments no longer trigger code rules (a real-looking
  leaked token still does), obviously fake example tokens and publishable
  frontend keys (Firebase/Supabase anon) are ignored, placeholder-only
  `.env` files are ignored, wildcard CORS without credentials and
  absence-of-signal rules cost less score, and webhook findings give
  platform-correct advice for Bale (secret path) vs Telegram
  (`secret_token` header).

## 1.1.1 — 2027-01-01

- Redesigned Persian PDF report: dark header with project and date, large
  score card with progress bar, severity chips, and one clean card per
  finding (severity stripe, badges, LTR location/evidence boxes, why/fix
  sections). Latin terms inside Persian text are bidi-isolated so they
  render left-to-right (e.g. `initDataUnsafe`), and each finding shows the
  single most relevant fix snippet in a dark code box instead of repeating
  every language variant.
- The Vazirmatn font (SIL OFL) is now bundled with the package and the
  standalone binaries, so PDF reports render identically on every system
  with no system-font dependency. `--font` / `BAZOOGUARD_FONT` still
  override it.

## 1.1.0 — 2026-12-30

- PDF report: `--format pdf`, and the default when `--output` is given
  without `--format` (format is inferred from the file suffix otherwise).
  Polished Persian RTL PDF with score, severity summary, redacted evidence,
  explanations, fix snippets and page numbers. Uses the optional `pdf`
  extra (fpdf2 + uharfbuzz); the core stays zero-dependency. Standalone
  binaries include it. `--font PATH` overrides system font discovery.
- README is now English by default; Persian moved to `README.fa.md`.
- New audit guide (`docs/audit-guide.md`, `docs/audit-guide.fa.md`):
  permission-first workflow for auditing other people's bots and
  delivering the PDF report.

## 1.0.0 — 2026-12-30

- First complete release.
- Static scan of Bale/Telegram bot and mini-app projects: leaked bot tokens,
  frontend secrets, committed `.env`, `initDataUnsafe` trust, client-sent
  `user_id`, missing `initData` validation / `auth_date` expiry, unprotected
  webhook routes, UI-only admin protection, wildcard CORS, missing CSP and
  security headers, client-trusted payment success, hardcoded secrets, debug
  mode and missing rate-limit signals.
- Scored Persian report (0–100) with severity, confidence, redacted evidence
  and fix snippets for Python, Node.js and Cloudflare Workers.
- Outputs: terminal, HTML (Persian RTL), JSON, SARIF. CI-friendly exit codes
  and `--fail-on` threshold.
- Opt-in live checks (`--url`) and authorised `initData` tamper tests
  (`--tamper-url --i-have-permission`). No network by default; bot tokens are
  never requested or stored.
- Zero runtime dependencies (Python standard library only).
- GitHub Action, cross-platform CI, and a release workflow that builds
  standalone binaries for Windows, macOS (Apple Silicon + Intel) and Linux
  (x64 + arm64) with SHA-256 checksums.
