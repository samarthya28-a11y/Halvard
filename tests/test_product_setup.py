"""Setup choices, the console, and the published brochure and whitepaper agree with each other."""
import json, os, sys, tempfile, unittest, urllib.error, urllib.request
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from halvard.product.deploy import LABELS, LIMITS, MODULES, SetupError, compile_setup
from halvard.product.documents import render_brochure, render_whitepaper, write_documents
from halvard.product.guardstatus import parse_alerts
from halvard.product import install as install_mod
from halvard.product.install import install_product, uninstall_product
from halvard.product.console import serve_in_thread


ROOT = Path(__file__).resolve().parents[1]
FACTS = (
    "HalvardSetup.exe", "minifilter", "unsigned", "8 distinct files", "HTTP",
    "not ready to ship", "Standalone on this computer", "Onsite console on this computer",
    "Join a cloud console",
) + tuple(name for name, _ in MODULES)


class DeployTests(unittest.TestCase):
    def test_four_placements(self):
        base = dict(install_dir="C:/Halvard", data_dir="C:/HalvardData", kind="server")
        alone = compile_setup(deployment="standalone", **base)
        self.assertEqual(alone.listen_host, "127.0.0.1")
        self.assertTrue(alone.console_url.startswith("http://127.0.0.1:"))
        site = compile_setup(deployment="onsite_server", **base)
        self.assertEqual(site.listen_host, "0.0.0.0")
        self.assertTrue(site.runs_console)
        joined = compile_setup(deployment="join_onsite", console_url="http://console.internal:8470", enrollment_token="site-token", **base)
        cloud = compile_setup(deployment="join_cloud", console_url="https://console.example/halvard", enrollment_token="cloud-token", **base)
        self.assertFalse(joined.runs_console)
        self.assertFalse(cloud.runs_console)
        self.assertEqual(cloud.enrollment_token, "cloud-token")
        self.assertEqual(set(LABELS), {"standalone", "onsite_server", "join_onsite", "join_cloud"})

    def test_join_needs_a_real_address_and_token(self):
        base = dict(install_dir="C:/Halvard", data_dir="C:/HalvardData", deployment="join_cloud")
        with self.assertRaises(SetupError):
            compile_setup(console_url="http://ok.example", enrollment_token="", **base)
        with self.assertRaises(SetupError):
            compile_setup(console_url="file:///etc/passwd", enrollment_token="t", **base)
        guarded = compile_setup(deployment="standalone", install_dir="C:/Halvard", data_dir="C:/HalvardData", install_service=True)
        self.assertEqual(guarded.guard_dirs, [r"C:\HalvardPilot"])

    def test_guard_log_lines(self):
        text = '{"alert":"tripwire","pid":9,"process":"bad.exe","path":"C:\\\\docs\\\\a.xlsx","op":"write","frozen":true,"error":null,"reason":"tripwire","t_ms":3}\nnot json\n'
        rows = parse_alerts(text)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["process"], "bad.exe")
        self.assertTrue(rows[0]["frozen"])


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        docs = write_documents(self.root / "docs")
        self.cfg = compile_setup(deployment="standalone", install_dir=str(self.root / "app"), data_dir=str(self.root / "data"), listen_port=8470)
        self.cfg.listen_port = 0
        install_product(self.cfg, docs=docs)
        self.cfg.listen_port = 0
        log = self.root / "guard.log"
        log.write_text('{"alert":"bulk","process":"enc.exe","op":"write","path":"C:\\\\x","frozen":false}\n', encoding="utf-8")
        self.server = serve_in_thread(self.cfg, self.root / "app" / "docs", guard_log=log)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.tmp.cleanup()

    def _json(self, method, path, body=None, headers=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, headers=headers or {}, method=method)
        if body is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=5) as res:
                return res.status, res.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_enroll_heartbeat_and_page(self):
        code, _ = self._json("POST", "/api/v1/enroll", {"token": "nope", "device_id": "pc-01", "name": "Other"})
        self.assertEqual(code, 401)
        code, raw = self._json("POST", "/api/v1/enroll", {"token": self.cfg.enrollment_token, "device_id": "pc-01", "name": "Other PC", "kind": "pc", "deployment": "join_onsite"})
        self.assertEqual(code, 200)
        secret = json.loads(raw)["device_secret"]
        code, raw = self._json("POST", "/api/v1/heartbeat", {"device_id": "pc-01", "device_secret": secret, "note": "guard running"})
        self.assertEqual(code, 200)
        self.assertNotIn(b"secret", raw)
        code, page = self._json("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn(b"Other PC", page)
        self.assertIn(b"enc.exe", page)
        self.assertIn(b"Brochure", page)
        code, paper = self._json("GET", "/docs/whitepaper")
        self.assertEqual(code, 200)
        self.assertIn(b"minifilter", paper)

    def test_network_console_asks_for_the_admin_token(self):
        self.server.shutdown()
        cfg = compile_setup(deployment="onsite_server", install_dir=str(self.root / "app2"), data_dir=str(self.root / "data2"), listen_port=8470, admin_token="admin-token")
        cfg.listen_port = 0
        self.server = serve_in_thread(cfg, self.root / "app" / "docs")
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        code, page = self._json("GET", "/")
        self.assertEqual(code, 401)
        self.assertIn(b"Admin token", page)
        code, health = self._json("GET", "/api/v1/health")
        self.assertEqual(code, 200)
        self.assertIn(b"onsite_server", health)


class InstallTests(unittest.TestCase):
    def test_install_and_uninstall_keep_the_documents(self):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        docs = write_documents(root / "srcdocs")
        cfg = compile_setup(deployment="standalone", kind="pc", install_dir=str(root / "app"), data_dir=str(root / "data"))
        result = install_product(cfg, docs=docs, service_exe=root / "missing.exe")
        self.assertEqual(result["service"], "not requested")
        self.assertTrue((root / "app" / "docs" / "Halvard-Brochure.html").is_file())
        self.assertTrue((root / "data" / "halvard.json").is_file())
        gone = uninstall_product(str(root / "data"))
        self.assertFalse((root / "app").exists())
        self.assertTrue((root / "data" / "halvard.json").is_file())
        self.assertIn("Halvard Guard", gone["service_left"])
        tmp.cleanup()

    def test_a_busy_setup_file_is_explained(self):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        docs = write_documents(root / "srcdocs")
        running = root / "running.exe"
        running.write_bytes(b"setup")
        cfg = compile_setup(deployment="standalone", kind="pc", install_dir=str(root / "app"), data_dir=str(root / "data"))
        with mock.patch.object(install_mod.sys, "frozen", True, create=True), \
             mock.patch.object(install_mod.sys, "executable", str(running)), \
             mock.patch.object(install_mod.shutil, "copy2", side_effect=PermissionError(32, "in use")):
            with self.assertRaises(SetupError) as caught:
                install_product(cfg, docs=docs, service_exe=root / "missing.exe")
        self.assertIn("Close Halvard Console", str(caught.exception))
        tmp.cleanup()

    def test_console_without_setup_is_explained_and_a_second_start_reuses_the_page(self):
        from halvard.product.__main__ import main
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        missing = main(["console", "--data", str(root / "no-such-data")])
        self.assertEqual(missing, 2)
        docs = write_documents(root / "srcdocs")
        cfg = compile_setup(deployment="standalone", kind="pc", install_dir=str(root / "app"), data_dir=str(root / "data"), listen_port=8470)
        install_product(cfg, docs=docs)
        cfg.listen_port = 0
        server = serve_in_thread(cfg, root / "app" / "docs")
        cfg.listen_port = server.server_address[1]
        cfg.save(root / "data" / "halvard.json")
        done = []
        worker = __import__("threading").Thread(target=lambda: done.append(main(["console", "--data", str(root / "data")])))
        worker.daemon = True
        worker.start()
        worker.join(5)
        self.assertFalse(worker.is_alive(), "a second console start must return instead of serving forever")
        self.assertEqual(done, [0])
        server.shutdown()
        tmp.cleanup()

    def test_published_pages_carry_the_same_limits(self):
        folder = write_documents(ROOT / "publish")
        for name in ("Halvard-Brochure.html", "Halvard-Security-Whitepaper.html"):
            text = (folder / name).read_text(encoding="utf-8")
            rendered = render_brochure() if "Brochure" in name else render_whitepaper()
            self.assertEqual(text, rendered)
            for fact in FACTS:
                self.assertIn(fact, text, fact)


if __name__ == "__main__":
    unittest.main()
