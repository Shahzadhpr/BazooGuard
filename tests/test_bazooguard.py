"""BazooGuard test suite (stdlib unittest, no network beyond localhost)."""

from __future__ import annotations

import io
import json
import re
import sys
import tempfile
import threading
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bazooguard import cli as cli_module  # noqa: E402
from bazooguard.cli import main, resolve_format, scan_project  # noqa: E402
from bazooguard.terminal_ui import banner, supports_color  # noqa: E402
from bazooguard.live import LiveCheckError, check_live_url, run_tamper_tests, validate_url  # noqa: E402
from bazooguard.models import Confidence, Finding, Severity  # noqa: E402
from bazooguard.pdf_report import (
    PdfReportError,
    bundled_font,
    find_font,
    isolate_latin,
    render_pdf,
)
from bazooguard.redaction import redact  # noqa: E402
from bazooguard.reports import render_html, render_json, render_sarif, render_terminal  # noqa: E402
from bazooguard.scoring import grade, score  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
FAKE_TOKEN = "7319048562:AAHk9xQ2mZpL4vR8tNwYcJdFsGaHbXeUiOo"


def rule_ids(result) -> set[str]:
    return {f.rule_id for f in result.findings}


class FixtureScanTests(unittest.TestCase):
    def test_vulnerable_fixture_triggers_core_rules(self):
        result = scan_project(ROOT / "examples" / "vulnerable-app")
        expected = {"BG001", "BG002", "BG005", "BG006", "BG007", "BG009",
                    "BG010", "BG011", "BG012", "BG014", "BG015", "BG016", "BG018"}
        self.assertTrue(expected.issubset(rule_ids(result)),
                        f"missing: {expected - rule_ids(result)}")
        # .env is BG004 when untracked, BG003 once committed to git.
        self.assertTrue({"BG003", "BG004"} & rule_ids(result))
        self.assertLess(score(result.findings), 35)

    def test_secure_fixture_is_clean(self):
        result = scan_project(ROOT / "examples" / "secure-app")
        self.assertEqual(result.findings, [])
        self.assertEqual(score(result.findings), 100)

    def test_no_secret_value_in_any_report(self):
        result = scan_project(ROOT / "examples" / "vulnerable-app")
        for rendered in (render_terminal(result), render_html(result),
                         render_json(result), render_sarif(result)):
            self.assertNotIn(FAKE_TOKEN, rendered)
            self.assertNotIn("super-secret-admin-pass", rendered)


class RedactionTests(unittest.TestCase):
    def test_bot_token_redacted_with_fingerprint(self):
        out = redact(f'BOT_TOKEN = "{FAKE_TOKEN}"')
        self.assertNotIn(FAKE_TOKEN, out)
        self.assertIn("sha256:", out)

    def test_password_redacted(self):
        self.assertNotIn("hunter2secret", redact('password = "hunter2secret"'))

    def test_bearer_redacted(self):
        self.assertNotIn("abcdef1234567890", redact("Authorization: Bearer abcdef1234567890"))


class ScoringTests(unittest.TestCase):
    def _finding(self, rule, severity, confidence=Confidence.HIGH):
        return Finding(rule, "t", "t", severity, confidence, "e", "f")

    def test_empty_is_100(self):
        self.assertEqual(score([]), 100)
        self.assertEqual(grade(100), "A")

    def test_critical_deducts_more_than_low(self):
        critical = score([self._finding("BG001", Severity.CRITICAL)])
        low = score([self._finding("BG013", Severity.LOW)])
        self.assertLess(critical, low)

    def test_repeated_rule_has_diminishing_penalty(self):
        one = score([self._finding("BG001", Severity.CRITICAL)])
        three = score([self._finding("BG001", Severity.CRITICAL)] * 3)
        self.assertGreater(three, one - 2 * 35)

    def test_low_confidence_deducts_less(self):
        high = score([self._finding("BG007", Severity.HIGH, Confidence.HIGH)])
        low = score([self._finding("BG007", Severity.HIGH, Confidence.LOW)])
        self.assertLess(high, low)


class ReportTests(unittest.TestCase):
    def test_html_escapes_evidence(self):
        result = scan_project(ROOT / "examples" / "secure-app")
        result.findings.append(Finding(
            "BG999", "<script>alert(1)</script>", "x", Severity.HIGH,
            Confidence.HIGH, "<b>e</b>", "f", path="a.py", line=1,
            evidence="<img src=x onerror=alert(1)>",
        ))
        rendered = render_html(result)
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertNotIn("<img src=x", rendered)
        self.assertIn('dir="rtl"', rendered)

    def test_json_and_sarif_are_valid(self):
        result = scan_project(ROOT / "examples" / "vulnerable-app")
        payload = json.loads(render_json(result))
        self.assertEqual(payload["tool"], "BazooGuard")
        self.assertTrue(payload["findings"])
        sarif = json.loads(render_sarif(result))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["runs"][0]["results"])


class DiscoverySafetyTests(unittest.TestCase):
    def test_symlink_escaping_root_is_not_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside.py"
            outside.write_text(f'TOKEN = "{FAKE_TOKEN}"\n', encoding="utf-8")
            project = base / "project"
            project.mkdir()
            (project / "link.py").symlink_to(outside)
            result = scan_project(project)
            self.assertNotIn("BG001", rule_ids(result))

    def test_binary_and_oversized_files_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / "blob.py").write_bytes(b"\x00\x01" + FAKE_TOKEN.encode())
            result = scan_project(project)
            self.assertEqual(result.files_scanned, 0)


class SuppressionTests(unittest.TestCase):
    def test_inline_ignore_comment(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / "app.js").write_text(
                "// bazooguard: ignore BG005\n"
                "const u = WebApp.initDataUnsafe.user;\n",
                encoding="utf-8",
            )
            self.assertNotIn("BG005", rule_ids(scan_project(project)))


class CliTests(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_exit_code_1_on_vulnerable(self):
        code, _, _ = self._run(["scan", str(ROOT / "examples" / "vulnerable-app")])
        self.assertEqual(code, 1)

    def test_exit_code_0_on_secure(self):
        code, out, _ = self._run(["scan", str(ROOT / "examples" / "secure-app")])
        self.assertEqual(code, 0)
        self.assertIn("100/100", out)

    def test_fail_on_never(self):
        code, _, _ = self._run(
            ["scan", str(ROOT / "examples" / "vulnerable-app"), "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_missing_path_exit_2(self):
        code, _, _ = self._run(["scan", "/nonexistent/bazooguard-path"])
        self.assertEqual(code, 2)

    def test_tamper_without_permission_refused_before_network(self):
        code, _, err = self._run([
            "scan", str(ROOT / "examples" / "secure-app"),
            "--tamper-url", "http://127.0.0.1:9/api/auth",
        ])
        self.assertEqual(code, 2)
        self.assertIn("permission", err)

    def test_rules_command(self):
        code, out, _ = self._run(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("BG001", out)
        self.assertIn("BG018", out)


class CliExperienceTests(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_banner_has_wordmark_and_shield(self):
        text = banner()
        self.assertIn("____", text)
        self.assertIn("✓", text)
        self.assertIn("BazooGuard", text)
        self.assertNotIn("\033[", text)
        self.assertIn("\033[", banner(color=True))

    def test_help_variants_are_english_with_examples(self):
        for argv in (["--help"], ["-h"], ["help"]):
            code, out, _ = self._run(argv)
            self.assertEqual(code, 0)
            self.assertIn("What is BazooGuard?", out)
            self.assertIn("bazooguard scan ./my-bot --output report.pdf", out)
            self.assertIn("--no-color", out)
            self.assertNotIn("\033[", out)  # piped output: no colour

    def test_no_args_non_interactive_shows_help(self):
        with unittest.mock.patch.object(sys.stdin, "isatty", return_value=False):
            code, out, _ = self._run([])
        self.assertEqual(code, 0)
        self.assertIn("Quick start", out)

    def test_terminal_output_has_no_persian(self):
        # Persian renders badly in terminals: CLI text is English only,
        # while the PDF/HTML reports stay Persian.
        persian = re.compile(r"[\u0600-\u06FF]")
        for argv in (["--help"], ["rules", "--no-color"],
                     ["scan", str(ROOT / "examples" / "vulnerable-app"),
                      "--no-color"]):
            _, out, err = self._run(argv)
            self.assertIsNone(persian.search(out), argv)
            self.assertIsNone(persian.search(err), argv)
        result = scan_project(ROOT / "examples" / "vulnerable-app")
        for finding in result.findings:
            self.assertTrue(finding.explanation_en, finding.rule_id)
            self.assertTrue(finding.fix_en, finding.rule_id)

    def test_version_command(self):
        code, out, _ = self._run(["version"])
        self.assertEqual(code, 0)
        self.assertIn("BazooGuard", out)

    def test_color_disabled_by_no_color_env_and_flag(self):
        tty = io.StringIO()
        tty.isatty = lambda: True  # type: ignore[method-assign]
        self.assertTrue(supports_color(tty))
        self.assertFalse(supports_color(tty, no_color=True))
        with unittest.mock.patch.dict("os.environ", {"NO_COLOR": "1"}):
            self.assertFalse(supports_color(tty))
        self.assertFalse(supports_color(io.StringIO()))  # pipe

    def test_missing_path_suggests_close_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "my-bot").mkdir()
            code, _, err = self._run(["scan", str(Path(tmp) / "my-bto")])
        self.assertEqual(code, 2)
        self.assertIn("Did you mean", err)
        self.assertIn("my-bot", err)

    def test_drag_and_drop_folder_writes_pdf_beside_app(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "bot"
            project.mkdir()
            (project / "app.py").write_text("print('hi')\n", encoding="utf-8")
            with unittest.mock.patch.object(cli_module, "render_pdf",
                                            return_value=b"%PDF-fake"), \
                    unittest.mock.patch.object(cli_module, "_report_dir",
                                               return_value=Path(tmp)):
                code, out, _ = self._run([str(project)])
            self.assertEqual(code, 0)
            self.assertTrue((Path(tmp) / "bazooguard-report.pdf").exists())
            self.assertIn("Report written", out)
            self.assertIn("Next step", out)

    def test_interactive_prompt_scans_entered_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "bot"
            project.mkdir()
            (project / "app.py").write_text("print('hi')\n", encoding="utf-8")
            class _Tty(io.StringIO):
                def isatty(self):
                    return True

            out_stream, err_stream = _Tty(), _Tty()
            with unittest.mock.patch.object(sys, "stdin", _Tty()), \
                    unittest.mock.patch.object(sys, "stdout", out_stream), \
                    unittest.mock.patch.object(sys, "stderr", err_stream), \
                    unittest.mock.patch("builtins.input", return_value=str(project)), \
                    unittest.mock.patch.object(cli_module, "render_pdf",
                                               return_value=b"%PDF-fake"), \
                    unittest.mock.patch.object(cli_module, "_report_dir",
                                               return_value=Path(tmp)):
                code = main([])
            out = out_stream.getvalue()
            self.assertEqual(code, 0)
            self.assertTrue((Path(tmp) / "bazooguard-report.pdf").exists())
            self.assertIn("BazooGuard", out)

    def test_rules_table_and_scan_summary(self):
        code, out, _ = self._run(["rules", "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("BazooGuard checks", out)
        self.assertIn("Total:", out)
        code, out, _ = self._run(
            ["scan", str(ROOT / "examples" / "vulnerable-app"), "--no-color"])
        self.assertEqual(code, 1)
        self.assertIn("Security score:", out)
        self.assertIn("░", out)  # empty score bar at 0/100
        self.assertNotIn("\033[", out)


class _Handler(BaseHTTPRequestHandler):
    mode = "secure"

    def log_message(self, *args):  # silence
        pass

    def do_GET(self):
        self.send_response(200)
        if self.mode == "secure":
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
        else:
            self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.send_response(401 if self.mode == "secure" else 200)
        self.end_headers()
        self.wfile.write(b"{}")


class LiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def url(self):
        return f"http://127.0.0.1:{self.port}/api/auth"

    def test_validate_url_rejects_credentials_and_metadata(self):
        with self.assertRaises(LiveCheckError):
            validate_url("https://user:pass@example.com/")
        with self.assertRaises(LiveCheckError):
            validate_url("http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(LiveCheckError):
            validate_url("ftp://example.com/")

    def test_live_headers_secure(self):
        _Handler.mode = "secure"
        self.assertEqual(check_live_url(self.url()), [])

    def test_live_headers_missing_and_cors(self):
        _Handler.mode = "open"
        ids = {f.rule_id for f in check_live_url(self.url())}
        self.assertEqual(ids, {"BG101", "BG102"})

    def test_tamper_requires_permission(self):
        with self.assertRaises(LiveCheckError):
            run_tamper_tests(self.url(), permission_confirmed=False)

    def test_tamper_secure_endpoint_passes(self):
        _Handler.mode = "secure"
        self.assertEqual(run_tamper_tests(self.url(), permission_confirmed=True), [])

    def test_tamper_open_endpoint_is_critical(self):
        _Handler.mode = "open"
        findings = run_tamper_tests(self.url(), permission_confirmed=True)
        self.assertTrue(findings)
        self.assertTrue(all(f.rule_id == "BG104" for f in findings))
        self.assertTrue(all(f.severity is Severity.CRITICAL for f in findings))


class PdfReportTests(unittest.TestCase):
    def test_resolve_format_defaults(self):
        self.assertEqual(resolve_format(None, None), "terminal")
        self.assertEqual(resolve_format(None, "report.pdf"), "pdf")
        self.assertEqual(resolve_format(None, "report"), "pdf")
        self.assertEqual(resolve_format(None, "report.html"), "html")
        self.assertEqual(resolve_format(None, "report.json"), "json")
        self.assertEqual(resolve_format("json", "report.pdf"), "json")

    def test_pdf_without_output_is_usage_error(self):
        with redirect_stderr(io.StringIO()):
            code = main(["scan", str(ROOT / "examples" / "secure-app"),
                         "--format", "pdf"])
        self.assertEqual(code, 2)

    def test_missing_font_path_is_clear_error(self):
        with self.assertRaises(PdfReportError):
            find_font("/nonexistent/font.ttf")

    def test_bundled_vazirmatn_font_is_found(self):
        bundled = bundled_font()
        self.assertIsNotNone(bundled)
        regular, bold = bundled
        self.assertEqual(regular.name, "Vazirmatn-Regular.ttf")
        self.assertEqual(bold.name, "Vazirmatn-Bold.ttf")
        self.assertTrue(regular.is_file())
        self.assertTrue(bold.is_file())
        # OFL licence ships next to the fonts.
        self.assertTrue((regular.parent / "OFL.txt").is_file())

    def test_find_font_defaults_to_bundled(self):
        with unittest.mock.patch.dict("os.environ", {}, clear=True):
            regular, _bold = find_font()
        self.assertEqual(regular.name, "Vazirmatn-Regular.ttf")

    def test_render_pdf_bytes(self):
        try:
            import fpdf  # noqa: F401
            import uharfbuzz  # noqa: F401
            find_font()
        except (ImportError, PdfReportError) as error:
            self.skipTest(f"pdf extra/font unavailable: {error}")
        result = scan_project(ROOT / "examples" / "vulnerable-app")
        payload = render_pdf(result)
        self.assertTrue(payload.startswith(b"%PDF-"))
        self.assertGreater(len(payload), 5000)
        self.assertNotIn(FAKE_TOKEN.encode(), payload)

    def test_isolate_latin_wraps_latin_runs(self):
        wrapped = isolate_latin("اعتماد به initDataUnsafe و user_id خطرناک است")
        self.assertIn("\u2066initDataUnsafe\u2069", wrapped)
        self.assertIn("\u2066user_id\u2069", wrapped)
        self.assertNotIn("efasnUataDtini", wrapped)

    def test_pdf_latin_terms_not_reversed(self):
        try:
            import fpdf  # noqa: F401
            import uharfbuzz  # noqa: F401
            find_font()
        except (ImportError, PdfReportError) as error:
            self.skipTest(f"pdf extra/font unavailable: {error}")
        result = scan_project(ROOT / "examples" / "vulnerable-app")
        payload = render_pdf(result)
        # The Latin term must survive in logical order, never reversed.
        self.assertNotIn(b"efasnUataDtini", payload)

    def test_cli_writes_pdf_by_default_suffix(self):
        try:
            import fpdf  # noqa: F401
            import uharfbuzz  # noqa: F401
            find_font()
        except (ImportError, PdfReportError) as error:
            self.skipTest(f"pdf extra/font unavailable: {error}")
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.pdf"
            with redirect_stdout(io.StringIO()):
                code = main(["scan", str(ROOT / "examples" / "secure-app"),
                             "--output", str(output)])
            self.assertEqual(code, 0)
            self.assertTrue(output.read_bytes().startswith(b"%PDF-"))


class AccuracyTests(unittest.TestCase):
    """False-positive regressions: safe patterns must not raise alarms."""

    def scan_files(self, files: dict[str, str]):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return scan_project(root)

    def severities(self, result, rule_id):
        return {f.severity for f in result.findings if f.rule_id == rule_id}

    VALIDATOR_JS = (
        "async function tgValidateInitData(cfg, initData) {\n"
        "  const key = await crypto.subtle.importKey('raw', enc.encode('WebAppData'),"
        " {name:'HMAC',hash:'SHA-256'}, false, ['sign']);\n"
        "  if (!params.get('auth_date')) return null;\n}\n"
    )

    def test_bale_validated_project_no_initdata_alarm(self):
        result = self.scan_files({
            "index.html": "<script>const u = Bale.WebApp.initDataUnsafe.user;"
                          " el.textContent = u.first_name;</script>",
            "worker.js": self.VALIDATOR_JS,
        })
        self.assertNotIn("BG005", rule_ids(result))
        self.assertNotIn("BG007", rule_ids(result))

    def test_telegram_validated_project_no_initdata_alarm(self):
        result = self.scan_files({
            "index.html": "<script>const u = Telegram.WebApp.initDataUnsafe.user;"
                          " el.textContent = u.first_name;</script>",
            "worker.js": self.VALIDATOR_JS,
        })
        self.assertNotIn("BG005", rule_ids(result))
        self.assertNotIn("BG007", rule_ids(result))

    def test_display_only_initdata_unsafe_is_low(self):
        result = self.scan_files({
            "index.html": "<script>const u = Bale.WebApp.initDataUnsafe.user;"
                          " el.textContent = u.first_name;</script>",
        })
        self.assertEqual(self.severities(result, "BG005"), {Severity.LOW})

    def test_identity_initdata_unsafe_still_high(self):
        result = self.scan_files({
            "app.js": "const user = Telegram.WebApp.initDataUnsafe.user;\n"
                      "fetch('/api/profile', {method:'POST',"
                      " body: JSON.stringify({user_id: user.id})});\n",
        })
        self.assertEqual(self.severities(result, "BG005"), {Severity.HIGH})

    def test_admin_label_only_no_alarm(self):
        result = self.scan_files({
            "index.html": "<script>row.innerHTML = m.is_admin ? 'admin' : '';</script>",
            "worker.js": self.VALIDATOR_JS,
        })
        self.assertNotIn("BG010", rule_ids(result))

    def test_admin_server_login_neutralises_ui(self):
        result = self.scan_files({
            "index.html": "<script>if (isAdmin) adminPanel.style.display='block';</script>",
            "worker.js": "app.post('/api/admin/login', checkAdminPassword);\n"
                         + self.VALIDATOR_JS,
        })
        self.assertNotIn("BG010", rule_ids(result))

    def test_admin_ui_gating_without_server_check_still_flagged(self):
        result = self.scan_files({
            "index.html": "<script>if (isAdmin) adminPanel.style.display='block';</script>",
            "server.py": "from flask import Flask\napp = Flask(__name__)\n",
        })
        self.assertEqual(self.severities(result, "BG010"), {Severity.HIGH})

    def test_fake_token_and_docs_not_flagged(self):
        result = self.scan_files({
            "README.md": "Example token: 123456789:AAExampleExampleExampleExampleExample1\n",
            "tests/test_bot.py": "TOKEN = '111111111:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'\n",
        })
        self.assertNotIn("BG001", rule_ids(result))

    def test_real_token_in_docs_still_flagged(self):
        result = self.scan_files({"README.md": f"token {FAKE_TOKEN}\n"})
        self.assertIn("BG001", rule_ids(result))

    def test_publishable_frontend_key_not_flagged(self):
        result = self.scan_files({
            ".env": "VITE_FIREBASE_API_KEY=AIzaSyExamplePublicKey123456\n"
                    "VITE_SUPABASE_ANON_KEY=sb_publishable_abc123\n",
        })
        self.assertNotIn("BG002", rule_ids(result))

    def test_env_example_and_placeholder_env_not_flagged(self):
        result = self.scan_files({
            ".env.example": "BOT_TOKEN=your-token-here\n",
            ".env": "BOT_TOKEN=changeme\n",
        })
        self.assertNotIn("BG003", rule_ids(result))
        self.assertNotIn("BG004", rule_ids(result))

    def test_comment_and_test_code_not_flagged(self):
        result = self.scan_files({
            "app.py": "# DEBUG = True  (never in production)\n"
                      "# password = 'hunter2hunter2'\n",
            "tests/test_app.py": "DEBUG = True\npassword = 'test-password-123'\n",
        })
        self.assertNotIn("BG015", rule_ids(result))
        self.assertNotIn("BG014", rule_ids(result))

    def test_telegram_webhook_secret_token_ok(self):
        result = self.scan_files({
            "bot.py": "import requests\n"
                      "requests.post('https://api.telegram.org/botX/setWebhook',"
                      " json={'url': 'https://example.com/webhook',"
                      " 'secret_token': SECRET})\n",
        })
        self.assertNotIn("BG009", rule_ids(result))

    def test_telegram_webhook_without_secret_gets_telegram_message(self):
        result = self.scan_files({
            "bot.py": "import requests\n"
                      "requests.post('https://api.telegram.org/botX/setWebhook',"
                      " json={'url': 'https://example.com/webhook'})\n",
        })
        findings = [f for f in result.findings if f.rule_id == "BG009"]
        self.assertTrue(findings)
        self.assertIn("secret_token", findings[0].fix_fa)

    def test_bale_webhook_secret_path_ok(self):
        result = self.scan_files({
            "worker.js": "const url = 'https://tapi.bale.ai/botX/setWebhook';\n"
                         "app.post('/webhook/a1b2c3d4e5f6a7b8c9d0e1f2a3b4', handler);\n",
        })
        self.assertNotIn("BG009", rule_ids(result))

    def test_bale_webhook_guessable_path_gets_bale_message(self):
        result = self.scan_files({
            "worker.js": "fetch('https://tapi.bale.ai/botX/setWebhook');\n"
                         "app.post('/webhook', handler);\n",
        })
        findings = [f for f in result.findings if f.rule_id == "BG009"]
        self.assertTrue(findings)
        self.assertIn("بله", findings[0].explanation_fa)

    def test_wildcard_cors_without_credentials_is_low(self):
        result = self.scan_files({
            "server.js": "app.use(cors({origin: '*'}));\n",
        })
        self.assertEqual(self.severities(result, "BG011"), {Severity.LOW})

    def test_payment_display_in_frontend_not_flagged(self):
        result = self.scan_files({
            "index.html": "<script>if (order.is_paid == true) showThanks();</script>",
        })
        self.assertNotIn("BG018", rule_ids(result))


class BotInputRuleTests(unittest.TestCase):
    """BG019-BG040: each rule fires on the bot flaw, not on the safe form."""

    def scan_files(self, files: dict[str, str]):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        return scan_project(root)

    def assert_rule(self, rule, files):
        self.assertIn(rule, rule_ids(self.scan_files(files)), rule)

    def assert_no_rule(self, rule, files):
        self.assertNotIn(rule, rule_ids(self.scan_files(files)), rule)

    def test_sql_injection_and_parameterized(self):
        self.assert_rule("BG019", {"bot.py":
            "name = message.text\n"
            "cursor.execute(f\"SELECT * FROM users WHERE name = '{name}'\")\n"})
        self.assert_no_rule("BG019", {"bot.py":
            "name = message.text\n"
            "cursor.execute('SELECT * FROM users WHERE name = ?', (name,))\n"})

    def test_xss_and_textcontent(self):
        self.assert_rule("BG020", {"app.js":
            "const userName = Telegram.WebApp.initDataUnsafe.user.first_name;\n"
            "el.innerHTML = `<b>${userName}</b>`;\n"})
        self.assert_no_rule("BG020", {"app.js":
            "el.textContent = userName;\n"
            "list.innerHTML = items.map(renderCard).join('');\n"})

    def test_command_injection_and_arg_list(self):
        self.assert_rule("BG021", {"bot.py":
            "import os\nname = message.text\nos.system(f'convert {name} out.png')\n"})
        self.assert_no_rule("BG021", {"bot.py":
            "import subprocess\nname = message.text\n"
            "subprocess.run(['convert', name, 'out.png'])\n"})

    def test_path_traversal_and_basename(self):
        self.assert_rule("BG022", {"bot.py":
            "name = message.document.file_name\n"
            "data = open(f'files/{name}', 'rb').read()\n"})
        self.assert_no_rule("BG022", {"bot.py":
            "import os\nname = os.path.basename(message.document.file_name)\n"
            "data = open(f'files/{name}', 'rb').read()\n"})

    def test_ssrf_and_allowlist(self):
        self.assert_rule("BG023", {"bot.py":
            "url = message.text\nimport requests\nrequests.get(url)\n"})
        self.assert_no_rule("BG023", {"bot.py":
            "url = message.text\nALLOWED_HOSTS = {'example.com'}\n"
            "if urlparse(url).hostname not in ALLOWED_HOSTS: raise ValueError\n"
            "requests.get(url)\n"})
        self.assert_no_rule("BG023", {"bot.py":
            "import requests\nrequests.get('https://api.example.com/rate')\n"})

    def test_eval_and_literal_eval(self):
        self.assert_rule("BG024", {"bot.py":
            "expr = message.text\nresult = eval(expr)\n"})
        self.assert_no_rule("BG024", {"bot.py":
            "import ast\nresult = ast.literal_eval(message.text)\n"})

    def test_weak_crypto_and_strong(self):
        self.assert_rule("BG025", {"bot.py":
            "import hashlib\ndigest = hashlib.md5(password.encode()).hexdigest()\n"})
        self.assert_rule("BG025", {"app.js": "const otpCode = Math.random();\n"})
        self.assert_rule("BG025", {"bot.py": "if received_token == expected_token: pass\n"})
        self.assert_no_rule("BG025", {"bot.py":
            "import hashlib, hmac\n"
            "digest = hashlib.md5(file_bytes).hexdigest()  # cache key\n"
            "ok = hmac.compare_digest(received, expected)\n"})

    def test_jwt_none_and_verified(self):
        self.assert_rule("BG026", {"api.py":
            "payload = jwt.decode(token, options={'verify_signature': False})\n"})
        self.assert_no_rule("BG026", {"api.py":
            "import os\npayload = jwt.decode(token, os.environ['JWT_SECRET'],"
            " algorithms=['HS256'])\n"})

    def test_upload_and_type_check(self):
        self.assert_rule("BG027", {"api.py":
            "f = request.files['doc']\nf.save('uploads/' + f.filename)\n"})
        self.assert_no_rule("BG027", {"api.py":
            "f = request.files['doc']\n"
            "if f.mimetype not in ('image/jpeg', 'image/png'): abort(400)\n"
            "f.save('uploads/x.jpg')\n"})

    def test_open_redirect_and_internal(self):
        self.assert_rule("BG028", {"api.py":
            "target = request.args.get('next')\nreturn redirect(target)\n"})
        self.assert_no_rule("BG028", {"api.py": "return redirect('/home')\n"})

    def test_deserialization_and_safe(self):
        self.assert_rule("BG029", {"bot.py":
            "import pickle\ndata = pickle.loads(raw_bytes)\n"})
        self.assert_no_rule("BG029", {"bot.py":
            "import yaml, json\ndata = json.loads(raw)\ncfg = yaml.safe_load(text)\n"})

    def test_log_secret_and_safe_log(self):
        self.assert_rule("BG030", {"bot.py": "print('token is', BOT_TOKEN)\n"})
        self.assert_no_rule("BG030", {"bot.py":
            "print('bot token configured:', bool(BOT_TOKEN))\n"})

    def test_callback_trust_and_ownership(self):
        self.assert_rule("BG031", {"bot.py":
            "user_id = int(callback_query.data.split(':')[1])\ndelete_user(user_id)\n"})
        self.assert_no_rule("BG031", {"bot.py":
            "item_id = int(callback_query.data.split(':')[1])\n"
            "item = db.get(item_id)\n"
            "if item.owner_id != callback_query.from_user.id: return\n"})

    def test_deeplink_trust(self):
        self.assert_rule("BG032", {"bot.py":
            "referrer_id = context.args[0]\nadd_bonus(referrer_id)\n"})
        self.assert_no_rule("BG032", {"bot.py":
            "code = context.args[0] if context.args else None\n"
            "referrer = db.find_referral(code)\n"})

    def test_bot_payment_and_checked(self):
        self.assert_rule("BG033", {"bot.py":
            "await bot.answer_pre_checkout_query(query.id, ok=True)\n"})
        self.assert_no_rule("BG033", {"bot.py":
            "order = db.get(query.invoice_payload)\n"
            "ok = query.total_amount == order.amount\n"
            "await bot.answer_pre_checkout_query(query.id, ok=ok)\n"})

    def test_file_id_trust_and_owned(self):
        self.assert_rule("BG034", {"api.js":
            "const fileId = req.body.file_id;\n"
            "await bot.send_document(chatId, fileId);\n"})
        self.assert_no_rule("BG034", {"api.py":
            "record = db.get_file(key)\n"
            "if record.owner_id != user_id: raise PermissionError\n"
            "await bot.send_document(chat_id, record.file_id)\n"})

    def test_group_admin_and_checked(self):
        self.assert_rule("BG035", {"bot.py":
            "await bot.ban_chat_member(chat_id, target_id)\n"})
        self.assert_no_rule("BG035", {"bot.py":
            "member = await bot.get_chat_member(chat_id, user_id)\n"
            "if member.status in ('administrator', 'creator'):\n"
            "    await bot.ban_chat_member(chat_id, target_id)\n"})

    def test_webhook_replay_and_dedup(self):
        self.assert_rule("BG036", {"api.py":
            "@app.route('/webhook', methods=['POST'])\n"
            "def webhook():\n"
            "    data = request.json\n"
            "    activate_subscription(data['user'])\n"
            "    return {'ok': True}\n"})
        self.assert_no_rule("BG036", {"api.py":
            "@app.route('/webhook', methods=['POST'])\n"
            "def webhook():\n"
            "    update = request.json\n"
            "    if update['update_id'] in seen_updates: return {'ok': True}\n"
            "    seen_updates.add(update['update_id'])\n"
            "    activate_subscription(update['user'])\n"
            "    return {'ok': True}\n"})

    def test_token_leak_and_error_disclosure(self):
        self.assert_rule("BG037", {"bot.py":
            "await message.reply_text(f'debug token: {BOT_TOKEN}')\n"})
        self.assert_rule("BG038", {"bot.py":
            "except Exception as e:\n"
            "    await message.reply_text(str(e))\n"})
        self.assert_no_rule("BG038", {"bot.py":
            "except Exception:\n"
            "    logger.exception('failed')\n"
            "    await message.reply_text('Something went wrong.')\n"})

    def test_sensitive_command_rate(self):
        self.assert_rule("BG039", {"bot.py":
            "app.add_handler(CommandHandler('otp', otp_handler))\n"})
        self.assert_no_rule("BG039", {"bot.py":
            "app.add_handler(CommandHandler('otp', otp_handler))\n"
            "def otp_handler(update, ctx):\n"
            "    if too_many_attempts(update.effective_user.id): return\n"})

    def test_plain_password_storage_and_hashed(self):
        self.assert_rule("BG040", {"bot.py":
            "db.insert_user(name, password=password)\n"})
        self.assert_no_rule("BG040", {"bot.py":
            "password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt())\n"
            "db.insert_user(name, password_hash=password_hash)\n"})

    def test_new_rules_have_both_languages(self):
        result = self.scan_files({"bot.py":
            "expr = message.text\nresult = eval(expr)\n"})
        finding = [f for f in result.findings if f.rule_id == "BG024"][0]
        self.assertTrue(finding.explanation_fa and finding.fix_fa)
        self.assertTrue(finding.explanation_en and finding.fix_en)
        self.assertTrue(finding.snippets)


if __name__ == "__main__":
    unittest.main()
