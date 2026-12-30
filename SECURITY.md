# Security Policy

## Authorised use only

BazooGuard is a defensive auditing tool. Use it only on bots, mini apps and
endpoints you own or have explicit permission to test. The live tamper tests
require `--i-have-permission` for exactly this reason.

If you find a leaked token in someone else's public repository, do not use
it. Notify the owner privately so they can revoke and rotate it.

## Reporting a vulnerability in BazooGuard

Please open a private security advisory on GitHub (Security → Advisories →
Report a vulnerability) instead of a public issue. Include the version,
reproduction steps and impact. Do not include real bot tokens or secrets in
the report — redacted fingerprints are enough.

## Design guarantees

- No network access by default; live checks are explicit opt-ins.
- Bot tokens are never requested, stored or transmitted.
- Secrets found during a scan are redacted (SHA-256 fingerprint) in every
  output format.
- Zero runtime dependencies (Python standard library only).
- No shell execution; bounded file reads; symlinks escaping the scan root
  are never followed.
