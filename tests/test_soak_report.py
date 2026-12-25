"""The 30-day soak tracker counts log incidents, records false positives, and exports Markdown and JSON."""
import json, sys, tempfile, unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from halvard.product.soak import collect, export, record_false_positive, render_markdown, save_soak
from halvard.product.__main__ import main


class SoakTests(unittest.TestCase):
    def test_counts_incidents_false_positives_and_days_elapsed(self):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        started = datetime(2026, 11, 1, 0, 0, tzinfo=timezone.utc)
        save_soak(root, {"started_at": "2026-11-01T00:00:00Z", "false_positives": [], "notes": ""})
        log = root / "guard.log"
        log.write_text(
            '{"service":"running"}\n'
            '{"alert":"tripwire","process":"enc.exe","op":"write","path":"C:/x","frozen":true,"ts":1793491200}\n'
            '{"alert":"bulk_encryption","process":"note.exe","op":"write","path":"C:/y","frozen":false,"ts":1793491300}\n'
            '{"service":"stopped"}\n',
            encoding="utf-8",
        )
        record_false_positive(root, "lab copy of a document", "editor.exe")
        now = started + timedelta(days=4, hours=12)
        report = collect(root, log_path=log, now=now, start_if_needed=False)
        self.assertEqual(report["incidents"], 2)
        self.assertEqual(report["stopped"], 1)
        self.assertEqual(report["not_stopped"], 1)
        self.assertEqual(report["false_positives"], 1)
        self.assertEqual(report["days_elapsed"], 4.5)
        self.assertEqual(report["days_remaining"], 25.5)
        self.assertFalse(report["pilot_complete"])
        self.assertFalse(report["ready_to_ship"])
        self.assertEqual(report["service_running_marks"], 1)
        md = render_markdown(report)
        self.assertIn("Days elapsed: 4.5 of 30", md)
        self.assertIn("not ready to ship", md)
        tmp.cleanup()

    def test_export_writes_markdown_and_json_and_cli_prints_them(self):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        log = root / "guard.log"
        log.write_text('{"alert":"tripwire","process":"a.exe","frozen":true}\n', encoding="utf-8")
        written = export(root, log_path=log)
        self.assertTrue(Path(written["markdown_file"]).is_file())
        self.assertTrue(Path(written["json_file"]).is_file())
        payload = json.loads(Path(written["json_file"]).read_text(encoding="utf-8"))
        self.assertEqual(payload["incidents"], 1)
        self.assertIn("Halvard 30-day soak summary", Path(written["markdown_file"]).read_text(encoding="utf-8"))
        rc = main(["soak-report", "--data", str(root), "--log", str(log), "--format", "json"])
        self.assertEqual(rc, 0)
        tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
