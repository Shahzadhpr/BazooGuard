# Contributing

Thanks for helping make Bale/Telegram bots safer.

## Ground rules

- **Zero runtime dependencies.** Standard library only — this is a security
  feature, not a limitation.
- **Honest confidence.** Pattern matches are evidence, not proof. Heuristic
  rules must say so via `Confidence` and never overclaim.
- **Redaction first.** No secret value may reach any report, log or test
  fixture. Use obviously fake values in fixtures.
- **Authorised use.** No features for testing other people's bots without
  permission.

## Adding a rule

1. Add a `RuleMeta` (Persian title/explanation/fix + English title) in the
   matching module under `src/bazooguard/rules/`.
2. Write the check as a pure function over `RuleContext`.
3. Register it in `rules/__init__.py` (`CHECKS` and `ALL_RULES`).
4. Add vulnerable/secure fixture coverage and a unit test.
5. Update the rule table in both READMEs and `CHANGELOG.md`.

## Running tests

```bash
python -m unittest discover -s tests -v
PYTHONPATH=src python -m bazooguard scan examples/secure-app
PYTHONPATH=src python -m bazooguard scan examples/vulnerable-app --fail-on never
```
