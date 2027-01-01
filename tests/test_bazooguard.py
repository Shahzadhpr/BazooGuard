"""BazooGuard test suite (stdlib unittest, no network beyond localhost)."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import threading
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bazooguard.cli import main, resolve_format, scan_project  # noqa: E402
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
FAKE_TOKEN = "123456789:FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE12"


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
        self.assertIn("اجازه", err)

    def test_rules_command(self):
        code, out, _ = self._run(["rules"])
        self.assertEqual(code, 0)
        self.assertIn("BG001", out)
        self.assertIn("BG018", out)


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


if __name__ == "__main__":
    unittest.main()
