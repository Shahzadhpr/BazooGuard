"""Static rule engine: pure functions over a RuleContext."""

from __future__ import annotations

from ..models import Finding
from . import auth, secrets, web
from .common import RuleContext, RuleMeta

CHECKS = (
    secrets.check_bot_tokens,
    secrets.check_frontend_secrets,
    secrets.check_env_files,
    secrets.check_hardcoded_secrets,
    auth.check_initdata_unsafe,
    auth.check_client_user_id,
    auth.check_missing_validation,
    auth.check_auth_date,
    auth.check_webhook_secret,
    auth.check_admin_ui_only,
    auth.check_http_webhook,
    web.check_wildcard_cors,
    web.check_csp,
    web.check_security_headers,
    web.check_debug,
    web.check_rate_limit,
    web.check_payment_trust,
)

ALL_RULES: tuple[RuleMeta, ...] = (
    secrets.BG001, secrets.BG002, secrets.BG003, secrets.BG004,
    auth.BG005, auth.BG006, auth.BG007, auth.BG008, auth.BG009, auth.BG010,
    web.BG011, web.BG012, web.BG013, secrets.BG014, web.BG015, web.BG016,
    auth.BG017, web.BG018,
)


def _suppressed(ctx: RuleContext, finding: Finding) -> bool:
    """Honour `# bazooguard: ignore BG005` on the finding line or the line above."""
    if not finding.path or not finding.line:
        return False
    for source in ctx.files:
        if source.rel != finding.path:
            continue
        for index in (finding.line - 1, finding.line - 2):
            if 0 <= index < len(source.lines):
                text = source.lines[index]
                if "bazooguard: ignore" in text and (
                    finding.rule_id in text or "ignore all" in text
                ):
                    return True
        return False
    return False


def run_static_rules(ctx: RuleContext) -> list[Finding]:
    findings: list[Finding] = []
    for check in CHECKS:
        findings.extend(check(ctx))
    findings = [f for f in findings if not _suppressed(ctx, f)]
    # Deduplicate identical evidence locations.
    seen: set[tuple[str, str, int]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.rule_id, finding.path, finding.line)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return unique


__all__ = ["ALL_RULES", "CHECKS", "RuleContext", "run_static_rules"]
