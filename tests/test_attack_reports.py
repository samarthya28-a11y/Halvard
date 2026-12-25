"""Daily, weekly, and monthly attack reports count only stopped guard alerts inside the period."""
import json, sys, tempfile, threading, unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from halvard.product.reports import current_report, ingest, load_state, share, tick

MONDAY = datetime(2026, 11, 9, 15, 0, tzinfo=timezone.utc)
TUESDAY = datetime(2026, 11, 10, 1, 0, tzinfo=timezone.utc)


def _line(kind, frozen, ts, process="enc.exe", path="C:/secret/payroll.xlsx"):
    return json.dumps({"alert": kind, "process": process, "op": "write", "path": path, "frozen": frozen, "ts": ts})


class ReportTests(unittest.TestCase):
    def test_old_lines_are_not_called_today_and_a_closed_day_is_sent_once(self):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        old = _line("tripwire", True, None)
        state_dir = root / "data"
        first = tick(state_dir, old + "\n", MONDAY, {"daily": True, "weekly": False, "monthly": False})
        self.assertEqual(first, [])
        new = _line("bulk_encryption", True, MONDAY.timestamp(), process="ransom.exe")
        missed = _line("tripwire", False, MONDAY.timestamp(), process="note.exe")
        issued = tick(state_dir, old + "\n" + new + "\n" + missed + "\n", TUESDAY, {"daily": True, "weekly": False, "monthly": False, "webhook": "", "mail_to": ""})
        self.assertEqual(len(issued), 1)
        report = issued[0]
        self.assertEqual(report["stopped"], 1)
        self.assertEqual(report["not_stopped"], 1)
        self.assertEqual(report["by_kind"]["bulk_encryption"]["stopped"], 1)
        self.assertEqual(report["undated"], 1)
        saved = json.loads((state_dir / "reports" / f"daily-{report['label']}.json").read_text(encoding="utf-8"))
        self.assertNotIn("payroll.xlsx", json.dumps(saved))
        again = tick(state_dir, old + "\n" + new + "\n" + missed + "\n", TUESDAY, {"daily": True, "weekly": False, "monthly": False})
        self.assertEqual(again, [])
        tmp.cleanup()

    def test_webhook_receives_the_report_and_mail_waits_for_a_server(self):
        got = {}

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                got["body"] = json.loads(self.rfile.read(n).decode("utf-8"))
                self.send_response(204)
                self.end_headers()

            def log_message(self, fmt, *args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        tmp = tempfile.TemporaryDirectory()
        report = current_report([
            {"alert": "tripwire", "process": "a.exe", "frozen": True, "ts": MONDAY.timestamp(), "path": "C:/hidden.docx"},
        ], "daily", MONDAY)
        result = share(report, Path(tmp.name), {"webhook": f"http://127.0.0.1:{server.server_address[1]}/hook", "mail_to": "ops@example.com"})
        server.shutdown()
        self.assertEqual(result["webhook"], "sent")
        self.assertEqual(got["body"]["stopped"], 1)
        self.assertNotIn("hidden.docx", json.dumps(got["body"]))
        self.assertEqual(result["mail"], "not sent: no SMTP host configured")
        tmp.cleanup()

    def test_a_live_week_counts_only_its_own_stops(self):
        alerts = [
            {"alert": "tripwire", "process": "a.exe", "frozen": True, "ts": MONDAY.timestamp()},
            {"alert": "tripwire", "process": "b.exe", "frozen": True, "ts": datetime(2026, 11, 2, 12, tzinfo=timezone.utc).timestamp()},
        ]
        report = current_report(alerts, "weekly", MONDAY)
        self.assertEqual(report["stopped"], 1)
        state = load_state(Path("missing"))
        self.assertFalse(state["baselined"])
        ingest(_line("tripwire", True, MONDAY.timestamp()), state, MONDAY.timestamp())
        self.assertTrue(state["baselined"])


if __name__ == "__main__":
    unittest.main()
