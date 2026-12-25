"""Console report-delivery settings: save, reload, mask secrets, and send a test report."""
import json, sys, tempfile, threading, unittest, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from halvard.product.console import serve_in_thread
from halvard.product.deploy import ProductConfig, compile_setup
from halvard.product.documents import write_documents
from halvard.product.install import install_product
from halvard.product.reports import apply_report_form, public_reports, send_test, share, current_report
from datetime import datetime, timezone


MONDAY = datetime(2026, 11, 9, 15, 0, tzinfo=timezone.utc)
SECRET = "smtp-secret-value-xyz"
HOOK_SECRET = "hook-secret-value-xyz"


class DeliveryUnitTests(unittest.TestCase):
    def test_save_reload_and_blank_secret_keeps_the_stored_password(self):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        cfg = compile_setup(deployment="standalone", install_dir=str(root / "app"), data_dir=str(root / "data"))
        cfg.reports = apply_report_form(cfg.reports, {
            "webhook": "https://hooks.example/halvard",
            "webhook_header": "X-Halvard-Token",
            "webhook_secret": HOOK_SECRET,
            "smtp_host": "smtp.example",
            "smtp_port": "587",
            "smtp_tls": "starttls",
            "smtp_user": "reports",
            "smtp_password": SECRET,
            "mail_from": "halvard@example.com",
            "mail_to": "ops@example.com",
        })
        path = root / "data" / "halvard.json"
        cfg.save(path)
        loaded = ProductConfig.load(path)
        self.assertEqual(loaded.reports["smtp_password"], SECRET)
        self.assertEqual(loaded.reports["webhook_secret"], HOOK_SECRET)
        again = apply_report_form(loaded.reports, {"smtp_password": "", "webhook_secret": "********", "mail_to": "soc@example.com"})
        self.assertEqual(again["smtp_password"], SECRET)
        self.assertEqual(again["webhook_secret"], HOOK_SECRET)
        self.assertEqual(again["mail_to"], "soc@example.com")
        tmp.cleanup()

    def test_public_copy_masks_secrets(self):
        shown = public_reports({"smtp_password": SECRET, "webhook_secret": HOOK_SECRET, "smtp_host": "smtp.example"})
        blob = json.dumps(shown)
        self.assertNotIn(SECRET, blob)
        self.assertNotIn(HOOK_SECRET, blob)
        self.assertEqual(shown["smtp_password"], "********")
        self.assertTrue(shown["smtp_password_set"])

    def test_bad_webhook_and_port_are_plain_language(self):
        with self.assertRaises(ValueError) as caught:
            apply_report_form({}, {"webhook": "file:///etc/passwd"})
        self.assertIn("http://", str(caught.exception))
        with self.assertRaises(ValueError) as caught:
            apply_report_form({}, {"smtp_port": "nope"})
        self.assertIn("number", str(caught.exception))

    def test_send_test_posts_the_webhook_and_auth_header(self):
        got = {}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                got["auth"] = self.headers.get("X-Halvard-Token")
                got["body"] = json.loads(self.rfile.read(n).decode("utf-8"))
                self.send_response(204)
                self.end_headers()

            def log_message(self, fmt, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        tmp = tempfile.TemporaryDirectory()
        result = send_test(Path(tmp.name), {
            "webhook": f"http://127.0.0.1:{server.server_address[1]}/hook",
            "webhook_header": "X-Halvard-Token",
            "webhook_secret": HOOK_SECRET,
        })
        server.shutdown()
        self.assertTrue(result["ok"])
        self.assertEqual(result["webhook"], "sent")
        self.assertEqual(got["auth"], HOOK_SECRET)
        self.assertTrue(got["body"].get("test"))
        self.assertNotIn(HOOK_SECRET, json.dumps(result))
        tmp.cleanup()

    def test_smtp_login_uses_starttls_and_does_not_echo_the_password(self):
        report = current_report([], "daily", MONDAY)
        tmp = tempfile.TemporaryDirectory()
        smtp = mock.MagicMock()
        with mock.patch("halvard.product.reports.smtplib.SMTP", return_value=smtp) as ctor:
            result = share(report, Path(tmp.name), {
                "mail_to": "ops@example.com", "mail_from": "halvard@example.com",
                "smtp_host": "smtp.example", "smtp_port": 587, "smtp_tls": "starttls",
                "smtp_user": "reports", "smtp_password": SECRET,
            })
        ctor.assert_called()
        smtp.starttls.assert_called()
        smtp.login.assert_called_with("reports", SECRET)
        smtp.send_message.assert_called()
        self.assertEqual(result["mail"], "sent")
        self.assertNotIn(SECRET, json.dumps(result))
        tmp.cleanup()

    def test_connection_error_is_plain_language(self):
        tmp = tempfile.TemporaryDirectory()
        result = send_test(Path(tmp.name), {"webhook": "http://127.0.0.1:1/hook"})
        self.assertFalse(result["ok"])
        self.assertIn("not sent:", result["webhook"])
        self.assertNotIn("Traceback", result["message"])
        tmp.cleanup()


class DeliveryConsoleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        docs = write_documents(self.root / "docs")
        self.cfg = compile_setup(deployment="standalone", install_dir=str(self.root / "app"), data_dir=str(self.root / "data"), listen_port=8470)
        self.cfg.listen_port = 0
        install_product(self.cfg, docs=docs)
        self.cfg = ProductConfig.load(self.root / "data" / "halvard.json")
        self.cfg.listen_port = 0
        self.server = serve_in_thread(self.cfg, self.root / "app" / "docs")
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.tmp.cleanup()

    def _open(self, method, path, body=None, content_type=None):
        data = None if body is None else (body if isinstance(body, bytes) else body.encode())
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if content_type:
            req.add_header("Content-Type", content_type)
        try:
            with urllib.request.urlopen(req, timeout=5) as res:
                return res.status, res.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_settings_page_save_reload_and_mask(self):
        code, page = self._open("GET", "/reports/settings")
        self.assertEqual(code, 200)
        self.assertIn(b"Reports / Alert Delivery", page)
        self.assertIn(b"Send Test Report", page)
        form = (
            "webhook=https%3A%2F%2Fhooks.example%2Fhalvard&webhook_header=Authorization"
            f"&webhook_secret={HOOK_SECRET}&smtp_host=smtp.example&smtp_port=587"
            f"&smtp_tls=starttls&smtp_user=reports&smtp_password={SECRET}"
            "&mail_from=halvard%40example.com&mail_to=ops%40example.com"
        )
        code, saved = self._open("POST", "/reports/settings", form, "application/x-www-form-urlencoded")
        self.assertEqual(code, 200)
        self.assertIn(b"saved", saved.lower())
        self.assertNotIn(SECRET.encode(), saved)
        self.assertNotIn(HOOK_SECRET.encode(), saved)
        disk = json.loads((self.root / "data" / "halvard.json").read_text(encoding="utf-8"))
        self.assertEqual(disk["reports"]["smtp_password"], SECRET)
        self.assertEqual(disk["reports"]["mail_to"], "ops@example.com")
        code, again = self._open("GET", "/reports/settings")
        self.assertEqual(code, 200)
        self.assertNotIn(SECRET.encode(), again)
        self.assertIn(b"smtp.example", again)
        code, api = self._open("GET", "/api/v1/reports/settings")
        self.assertEqual(code, 200)
        payload = json.loads(api)
        self.assertEqual(payload["smtp_password"], "********")
        self.assertNotIn(SECRET, api.decode())
        reloaded = ProductConfig.load(self.root / "data" / "halvard.json")
        self.assertEqual(reloaded.reports["smtp_user"], "reports")

    def test_home_and_footer_name_the_company(self):
        code, page = self._open("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn(b"Alpha Web Innovations Pvt. Ltd.", page)
        self.assertIn(b"Soak status", page)
        self.assertIn(b"Reports / Alert Delivery", page)


if __name__ == "__main__":
    unittest.main()
