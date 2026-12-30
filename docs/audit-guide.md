# Auditing someone else's bot with BazooGuard

[راهنمای فارسی](audit-guide.fa.md)

BazooGuard is built for **authorised** audits: you check a bot with its
owner's permission and hand them the PDF report. Never run active tests
on a bot you do not own without explicit permission.

## 1. Ask first (message template)

> Hi! I build and audit Bale/Telegram bots. I made a free security
> scanner (BazooGuard) that checks common bot/mini-app mistakes — leaked
> tokens, `initData` validation, unprotected webhooks, admin panels.
> With your permission, I can run it on your bot and send you a short
> PDF report with fixes. I will never ask for your bot token. OK to
> proceed?

Wait for a clear yes before any live check. A public bug-bounty or
security policy that invites testing also counts as permission — stay
inside its scope.

## 2. What the owner can provide

Pick the lightest option that fits:

| Option | What you get | What it covers |
|---|---|---|
| Mini-app URL | `https://…` | Live header/CORS checks (`--url`) |
| Code zip or private-repo access | project folder | Full static scan (all BG001–BG018 rules) |
| They run it themselves | they send you the report | Everything, without sharing code |

**Never ask for the bot token.** BazooGuard never needs it, and a token
is full control of the bot. If you ever spot a leaked token in a public
repo, do not use it — tell the owner privately to rotate it.

## 3. Run the audit

```bash
# Full scan of the project they shared → PDF report for the owner
bazooguard scan ./their-bot --output report.pdf

# Live checks on their mini app (only with permission)
bazooguard scan ./their-bot --url https://miniapp.example --output report.pdf

# initData tamper tests — ONLY with explicit permission for that endpoint
bazooguard scan ./their-bot --tamper-url https://api.example/auth \
  --i-have-permission --output report.pdf
```

Tamper tests send at most 3 clearly labelled requests with forged or
expired `initData`. Only run them when the owner explicitly agreed to
that endpoint being tested.

## 4. Deliver the report

- Send the **PDF** privately to the owner (not in a public channel).
- Lead with the score and the top 2–3 fixes, not with blame.
- Offer to re-scan after they fix things, and to explain any finding.
- Delete their code zip / revoke your repo access when you are done,
  unless they ask you to keep helping.
