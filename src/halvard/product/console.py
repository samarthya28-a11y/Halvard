"""Operator console for this build. Loopback for standalone. Token login when it listens on the network.

The console shows the guard's log and enrolled endpoints. It does not freeze processes and it does not open a firewall.
"""
from __future__ import annotations

import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from halvard import __version__
from halvard.product.deploy import COMPANY, COMPANY_EMAIL, COMPANY_WEB, LABELS, LIMITS, MODULES, ProductConfig
from halvard.product.guardstatus import snapshot
from halvard.product.install import repo_root

_DEVICE_OK = __import__("re").compile(r"^[A-Za-z0-9._-]{4,64}$")
_MARK = repo_root() / "assets" / "logo" / "halvard-mark-v2.svg"
_MARK_FALLBACK = '''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" role="img" aria-labelledby="t">
  <title id="t">Halvard Sentinel Monolith</title>
  <polygon fill="#0EA5E9" points="248,28 76,128 76,232 100,256 76,280 76,384 248,484 248,448 112,368 112,280 128,256 112,232 112,144 248,64"/>
  <polygon fill="#CBD5E1" points="264,28 436,128 436,232 412,256 436,280 436,384 264,484 264,448 400,368 400,280 384,256 400,232 400,144 264,64"/>
  <rect x="172" y="156" width="48" height="200" fill="#0EA5E9"/>
  <rect x="292" y="156" width="48" height="200" fill="#E2E8F0"/>
  <polygon fill="#0EA5E9" points="220,232 340,232 220,280"/>
  <polygon fill="#E2E8F0" points="340,232 340,280 220,280"/>
</svg>'''
_BRAND_CSS = """
body { margin:0; font:16px/1.45 "Segoe UI", sans-serif; background:#f8fafc; color:#0F172A; }
header { background:#0A101D; color:#FFFFFF; padding:18px 28px; }
header .brand { display:flex; align-items:center; gap:12px; }
header .brand svg { display:block; flex:0 0 auto; width:44px; height:44px; }
header span, header .kicker { color:#0EA5E9; letter-spacing:.12em; font-size:13px; }
header h1 { margin:6px 0 0; font-size:26px; }
main { max-width:920px; margin:0 auto; padding:22px; }
.banner { background:#f0f9ff; border-left:4px solid #0EA5E9; padding:12px 14px; }
section { background:#fff; border:1px solid #d5dee3; border-radius:8px; padding:16px 18px; margin:14px 0; }
table { width:100%; border-collapse:collapse; }
td, th { text-align:left; padding:6px 8px; border-bottom:1px solid #e4ebef; font-size:14px; }
a { color:#0284C7; }
footer { color:#64748B; font-size:14px; margin-top:1.5rem; }
label { display:block; margin:10px 0 4px; }
input, select { display:block; width:100%; max-width:36rem; padding:6px 8px; margin-top:4px; }
button { margin:8px 8px 0 0; padding:8px 12px; }
@media (max-width: 640px) {
  header { padding:14px 16px; }
  header h1 { font-size:22px; }
  main { padding:16px; }
}
"""


def _mark_svg(px: int = 36) -> str:
    try:
        raw = _MARK.read_text(encoding="utf-8")
    except OSError:
        raw = _MARK_FALLBACK
    return raw.replace("<svg ", f'<svg class="logo" width="{px}" height="{px}" ', 1)


def _favicon() -> str:
    svg = _mark_svg(32).replace("#", "%23").replace('"', "'").replace("\n", "")
    return f'<link rel="icon" href="data:image/svg+xml,{svg}">' if svg else ""


def _head(title: str, extra_css: str = "") -> str:
    return (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{title}</title>{_favicon()}<style>{_BRAND_CSS}{extra_css}</style></head>"
    )


def _brand_header(title: str, kicker: str = "HALVARD · CORPORATE ASSURANCE") -> str:
    return (
        f'<header><div class="brand">{_mark_svg(40)}<div>'
        f'<span class="kicker">{kicker}</span><h1>{title}</h1>'
        f"</div></div></header>"
    )


class ConsoleState:
    def __init__(self, path: Path, cfg: ProductConfig):
        self.path, self.cfg = Path(path), cfg
        self._lock = threading.Lock()
        self.data = {"devices": {}}
        if self.path.exists():
            try:
                loaded = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and isinstance(loaded.get("devices"), dict):
                    self.data = loaded
            except (OSError, ValueError):
                pass

    def _save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def enroll(self, token: str, device_id: str, name: str, kind: str, deployment: str) -> dict:
        if not secrets.compare_digest(token or "", self.cfg.enrollment_token or ""):
            raise PermissionError("enrollment token refused")
        if not _DEVICE_OK.match(device_id or ""):
            raise ValueError("device id refused")
        with self._lock:
            current = self.data["devices"].get(device_id) or {}
            secret = current.get("secret") or secrets.token_urlsafe(24)
            self.data["devices"][device_id] = {
                "name": (name or device_id)[:64], "kind": kind if kind in ("pc", "server") else "pc",
                "deployment": deployment, "secret": secret, "last_seen": None, "note": current.get("note") or "",
            }
            self._save()
            return {"device_id": device_id, "device_secret": secret, "tenant": self.cfg.tenant}

    def heartbeat(self, device_id: str, secret: str, note: str = "") -> dict:
        with self._lock:
            row = self.data["devices"].get(device_id)
            if not row or not secrets.compare_digest(str(secret or ""), str(row.get("secret") or "")):
                raise PermissionError("device secret refused")
            row["last_seen"] = __import__("time").time()
            row["note"] = (note or "")[:240]
            self._save()
            public = {k: v for k, v in row.items() if k != "secret"}
            return public

    def public_devices(self) -> list:
        with self._lock:
            return [{**{k: v for k, v in row.items() if k != "secret"}, "device_id": did} for did, row in self.data["devices"].items()]


def _page(cfg: ProductConfig, devices: list, guard: dict, docs_ready: bool) -> bytes:
    rows = "".join(
        f"<tr><td>{_esc(d.get('name'))}</td><td>{_esc(d.get('kind'))}</td><td>{_esc(d.get('deployment'))}</td><td>{_esc(d.get('note') or '')}</td></tr>"
        for d in devices
    ) or "<tr><td colspan='4'>No other computer has enrolled yet.</td></tr>"
    alerts = "".join(
        f"<li>{_esc(a.get('process'))} · {_esc(a.get('op') or a.get('alert'))} · {'frozen' if a.get('frozen') else 'not frozen'}</li>"
        for a in guard.get("recent") or []
    ) or "<li>No alert lines in the guard log.</li>"
    modules = "".join(f"<li><strong>{_esc(n)}</strong> — {_esc(t)}</li>" for n, t in MODULES)
    limits = "".join(f"<li>{_esc(x)}</li>" for x in LIMITS)
    docs = ""
    if docs_ready:
        docs = '<p><a href="/docs/brochure">Brochure</a> · <a href="/docs/whitepaper">Security whitepaper</a></p>'
    html = f"""{_head("Halvard console")}<body>
<header><div class="brand">{_mark_svg(44)}<div>
<span>HALVARD · CORPORATE ASSURANCE</span>
<h1>Console · {_esc(LABELS.get(cfg.deployment, cfg.deployment))}</h1>
<p>Version {_esc(__version__)} · {_esc(cfg.device_name)} · {_esc(cfg.kind)}</p>
</div></div></header>
<main>
<p class="banner">Prototype build. The guard on this computer is the Windows service. This page is the console. Read the limits below before you rely on either.</p>
{docs}
<p><a href="/reports">Daily, weekly, and monthly attack reports</a> · <a href="/reports/settings">Reports / Alert Delivery</a> · <a href="/soak">Soak status</a></p>
{_soak_panel(cfg)}
<section><h2>This computer</h2>
<p>Deployment: {_esc(LABELS.get(cfg.deployment, cfg.deployment))}. Tenant: {_esc(cfg.tenant)}.</p>
<p>Guard log readable: {guard.get('log_readable')}. Alerts recorded: {guard.get('alerts')}. Tripwire entries: {guard.get('tripwires', {}).get('placed')}.</p>
<ul>{alerts}</ul></section>
<section><h2>Enrolled computers</h2>
<table><tr><th>Name</th><th>Kind</th><th>Deployment</th><th>Last note</th></tr>{rows}</table></section>
<section><h2>Modules in this product</h2><ul>{modules}</ul></section>
<section><h2>Limits of this build</h2><ul>{limits}</ul></section>
<footer><p>{_esc(COMPANY)} · <a href="{_esc(COMPANY_WEB)}">{_esc(COMPANY_WEB)}</a> · {_esc(COMPANY_EMAIL)}</p>
<p>Prototype build. Not a certification, not a signed release, and not a statement that the product is ready to ship.</p></footer>
</main></body></html>"""
    return html.encode("utf-8")


def _esc(value) -> str:
    return ("" if value is None else str(value)).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class ConsoleServer(ThreadingHTTPServer):
    def __init__(self, cfg: ProductConfig, state: ConsoleState, docs_dir: Path, guard_log: Path | None = None, tripwire_path: Path | None = None):
        self.cfg, self.state, self.docs_dir = cfg, state, Path(docs_dir)
        self.guard_log, self.tripwire_path = guard_log, tripwire_path
        super().__init__((cfg.listen_host, int(cfg.listen_port)), _Handler)


class _Handler(BaseHTTPRequestHandler):
    server: ConsoleServer

    def log_message(self, fmt, *args):
        return

    def _send(self, code: int, body: bytes, content_type: str):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj):
        self._send(code, json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8")

    def _read_json(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > 100_000:
            raise ValueError("body too large")
        raw = self.rfile.read(n) if n else b"{}"
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON object required")
        return data

    def _admin_ok(self) -> bool:
        host = self.client_address[0]
        if self.server.cfg.listen_host == "127.0.0.1" and host == "127.0.0.1":
            return True
        cookie = self.headers.get("Cookie") or ""
        token = ""
        for part in cookie.split(";"):
            if part.strip().startswith("halvard_admin="):
                token = part.split("=", 1)[1].strip()
        admin = self.server.cfg.admin_token or ""
        return bool(admin) and secrets.compare_digest(token, admin)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/v1/health":
            self._json(200, {"ok": True, "version": __version__, "deployment": self.server.cfg.deployment})
            return
        if path in ("/docs/brochure", "/docs/whitepaper"):
            name = "Halvard-Brochure.html" if path.endswith("brochure") else "Halvard-Security-Whitepaper.html"
            file = self.server.docs_dir / name
            if not file.is_file():
                self._json(404, {"error": "document not installed"})
                return
            self._send(200, file.read_bytes(), "text/html; charset=utf-8")
            return
        if not self._admin_ok():
            self._send(401, _login_page(), "text/html; charset=utf-8")
            return
        if path == "/api/v1/overview":
            guard = snapshot(self.server.guard_log, self.server.tripwire_path)
            self._json(200, {"deployment": self.server.cfg.deployment, "devices": self.server.state.public_devices(), "guard": guard})
            return
        if path == "/reports":
            self._send(200, _reports_page(self.server.cfg), "text/html; charset=utf-8")
            return
        if path == "/reports/settings":
            self._send(200, _settings_page(self.server.cfg), "text/html; charset=utf-8")
            return
        if path == "/api/v1/reports/settings":
            from halvard.product.reports import public_reports
            self._json(200, public_reports(self.server.cfg.reports))
            return
        if path == "/soak":
            self._send(200, _soak_page(self.server.cfg, self.server.guard_log), "text/html; charset=utf-8")
            return
        if path == "/soak/export.md":
            from halvard.product.soak import export
            report = export(Path(self.server.cfg.data_dir), log_path=self.server.guard_log)
            body = Path(report["markdown_file"]).read_bytes()
            self._send(200, body, "text/markdown; charset=utf-8")
            return
        if path == "/soak/export.json":
            from halvard.product.soak import export
            report = export(Path(self.server.cfg.data_dir), log_path=self.server.guard_log)
            self._json(200, {k: v for k, v in report.items() if k not in ("json_file",)})
            return
        docs_ready = (self.server.docs_dir / "Halvard-Brochure.html").is_file()
        guard = snapshot(self.server.guard_log, self.server.tripwire_path)
        self._send(200, _page(self.server.cfg, self.server.state.public_devices(), guard, docs_ready), "text/html; charset=utf-8")

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if path == "/login":
                n = int(self.headers.get("Content-Length") or 0)
                form = parse_qs(self.rfile.read(n).decode("utf-8"))
                token = (form.get("token") or [""])[0]
                if not self.server.cfg.admin_token or not secrets.compare_digest(token, self.server.cfg.admin_token):
                    self._send(401, _login_page("That token was refused."), "text/html; charset=utf-8")
                    return
                self.send_response(303)
                self.send_header("Set-Cookie", "halvard_admin=" + token + "; HttpOnly; SameSite=Strict; Path=/")
                self.send_header("Location", "/")
                self.end_headers()
                return
            if path in ("/reports/settings", "/reports/test", "/soak/false-positive",
                        "/api/v1/reports/settings", "/api/v1/reports/test") and not self._admin_ok():
                self._send(401, _login_page(), "text/html; charset=utf-8")
                return
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if path in ("/reports/settings", "/reports/test", "/soak/false-positive") and ctype != "application/json":
                n = int(self.headers.get("Content-Length") or 0)
                form = {k: (v[0] if v else "") for k, v in parse_qs(self.rfile.read(n).decode("utf-8")).items()}
                self._handle_form(path, form)
                return
            data = self._read_json()
            if path == "/api/v1/reports/settings":
                self._save_reports(data)
                from halvard.product.reports import public_reports
                self._json(200, public_reports(self.server.cfg.reports))
                return
            if path == "/api/v1/reports/test":
                from halvard.product.reports import send_test
                result = send_test(Path(self.server.cfg.data_dir) / "reports", self.server.cfg.reports)
                self._json(200 if result.get("ok") else 400, result)
                return
            if path == "/api/v1/enroll":
                result = self.server.state.enroll(str(data.get("token") or ""), str(data.get("device_id") or ""),
                                                   str(data.get("name") or ""), str(data.get("kind") or ""), str(data.get("deployment") or ""))
                self._json(200, result)
                return
            if path == "/api/v1/heartbeat":
                result = self.server.state.heartbeat(str(data.get("device_id") or ""), str(data.get("device_secret") or ""), str(data.get("note") or ""))
                self._json(200, result)
                return
        except PermissionError as e:
            self._json(401, {"error": str(e)})
            return
        except (ValueError, json.JSONDecodeError) as e:
            self._json(400, {"error": str(e)})
            return
        self._json(404, {"error": "not found"})

    def _reload_cfg(self):
        path = Path(self.server.cfg.data_dir) / "halvard.json"
        if path.is_file():
            loaded = ProductConfig.load(path)
            self.server.cfg.reports = loaded.reports

    def _save_reports(self, form: dict):
        from halvard.product.reports import apply_report_form
        self._reload_cfg()
        updated = apply_report_form(self.server.cfg.reports, form)
        self.server.cfg.reports.clear()
        self.server.cfg.reports.update(updated)
        path = Path(self.server.cfg.data_dir) / "halvard.json"
        if path.is_file():
            stored = ProductConfig.load(path)
            stored.reports = self.server.cfg.reports
            stored.save(path)
        else:
            self.server.cfg.save(path)

    def _handle_form(self, path: str, form: dict):
        from halvard.product.reports import send_test
        from halvard.product.soak import record_false_positive
        if path == "/reports/settings":
            try:
                self._save_reports(form)
            except ValueError as e:
                self._send(400, _settings_page(self.server.cfg, message=str(e)), "text/html; charset=utf-8")
                return
            self._send(200, _settings_page(self.server.cfg, message="Report delivery settings saved."), "text/html; charset=utf-8")
            return
        if path == "/reports/test":
            if form:
                try:
                    self._save_reports(form)
                except ValueError as e:
                    self._send(400, _settings_page(self.server.cfg, message=str(e)), "text/html; charset=utf-8")
                    return
            result = send_test(Path(self.server.cfg.data_dir) / "reports", self.server.cfg.reports)
            self._send(200 if result.get("ok") else 400, _settings_page(self.server.cfg, message=result.get("message") or ""), "text/html; charset=utf-8")
            return
        if path == "/soak/false-positive":
            record_false_positive(Path(self.server.cfg.data_dir), str(form.get("note") or ""), str(form.get("process") or ""))
            self._send(200, _soak_page(self.server.cfg, self.server.guard_log, message="False positive recorded."), "text/html; charset=utf-8")
            return
        self._json(404, {"error": "not found"})


def _reports_page(cfg) -> bytes:
    from datetime import datetime, timezone
    from halvard.product.reports import current_report, default_log, ingest, load_state, read_saved
    now = datetime.now(timezone.utc)
    try:
        text = (default_log()).read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    state = load_state(Path(cfg.data_dir) / "reports" / "state.json")
    alerts = ingest(text, state, now.timestamp())
    live = "".join(
        f"<h2>{name.title()} so far</h2><p>{current_report(alerts, name, now)['stopped']} stopped, {current_report(alerts, name, now)['not_stopped']} seen and not stopped. {current_report(alerts, name, now)['start']} to {current_report(alerts, name, now)['end']}</p>"
        for name in ("daily", "weekly", "monthly")
    )
    saved = read_saved(Path(cfg.data_dir) / "reports")
    rows = "".join(
        f"<li>{_esc(item.get('period'))} {_esc(item.get('label'))}: {_esc(item.get('stopped'))} stopped, {_esc(item.get('not_stopped'))} not stopped</li>"
        for item in saved
    ) or "<li>No finished period has been saved yet. The first daily report is written after the UTC day changes.</li>"
    mail = (cfg.reports or {}).get("mail_to") or ""
    hook = (cfg.reports or {}).get("webhook") or ""
    share = "Mail and webhook run when configured."
    if not mail and not hook:
        share = "No mail address and no webhook are configured, so finished reports stay on this computer."
    html = f"""{_head("Halvard attack reports")}<body>{_brand_header("Attack reports")}<main>
<p><a href="/">Console</a> · <a href="/reports/settings">Reports / Alert Delivery</a></p>
<p>{_esc(share)}</p>
{live}
<h2>Saved reports</h2><ul>{rows}</ul>
<footer><p>{_esc(COMPANY)}</p></footer>
</main></body></html>"""
    return html.encode("utf-8")


def _settings_page(cfg, message: str = "") -> bytes:
    from halvard.product.reports import public_reports
    shown = public_reports(cfg.reports)
    note = f"<p class='banner'>{_esc(message)}</p>" if message else ""
    password_hint = "A password is saved. Leave the box blank to keep it." if shown.get("smtp_password_set") else "No password is saved."
    secret_hint = "A webhook secret is saved. Leave the box blank to keep it." if shown.get("webhook_secret_set") else "No webhook secret is saved."
    tls = shown.get("smtp_tls") or "starttls"
    def opt(value, label):
        selected = " selected" if tls == value else ""
        return f"<option value='{value}'{selected}>{label}</option>"
    html = f"""{_head("Reports / Alert Delivery")}<body>
{_brand_header("Reports / Alert Delivery")}<main>
<p><a href="/">Console</a> · <a href="/reports">Attack reports</a></p>
<p>Save webhook and mail settings here. You do not need to edit halvard.json. Passwords stay masked on this page and are not written to the console log.</p>
{note}
<form method="post" action="/reports/settings">
<section><h2>Webhook</h2>
<label>Webhook URL<input name="webhook" value="{_esc(shown.get('webhook'))}" placeholder="https://hooks.example/halvard"></label>
<label>Auth header name<input name="webhook_header" value="{_esc(shown.get('webhook_header') or 'Authorization')}"></label>
<label>Auth secret<input name="webhook_secret" type="password" value="" autocomplete="new-password" placeholder="{_esc('saved' if shown.get('webhook_secret_set') else '')}"></label>
<p>{_esc(secret_hint)}</p>
</section>
<section><h2>Mail (SMTP)</h2>
<label>SMTP host<input name="smtp_host" value="{_esc(shown.get('smtp_host'))}"></label>
<label>SMTP port<input name="smtp_port" value="{_esc(shown.get('smtp_port'))}"></label>
<label>Security<select name="smtp_tls">{opt('starttls','STARTTLS')}{opt('tls','TLS')}{opt('none','None')}</select></label>
<label>Username<input name="smtp_user" value="{_esc(shown.get('smtp_user'))}"></label>
<label>Password<input name="smtp_password" type="password" value="" autocomplete="new-password" placeholder="{_esc('saved' if shown.get('smtp_password_set') else '')}"></label>
<p>{_esc(password_hint)}</p>
<label>From address<input name="mail_from" value="{_esc(shown.get('mail_from'))}"></label>
<label>To address<input name="mail_to" value="{_esc(shown.get('mail_to'))}"></label>
</section>
<p><button type="submit">Save settings</button></p>
</form>
<form method="post" action="/reports/test">
<p><button type="submit">Send Test Report</button></p>
</form>
<footer><p>{_esc(COMPANY)} · {_esc(COMPANY_EMAIL)}</p></footer>
</main></body></html>"""
    return html.encode("utf-8")


def _soak_panel(cfg) -> str:
    from halvard.product.soak import collect
    try:
        report = collect(Path(cfg.data_dir), start_if_needed=True)
    except OSError:
        return "<section><h2>Soak status</h2><p>The soak folder could not be read.</p></section>"
    svc = (report.get("service") or {}).get("state")
    return (
        "<section><h2>Soak status</h2>"
        f"<p>Day {report['days_elapsed']} of {report['pilot_days']}. "
        f"Incidents: {report['incidents']}. False positives: {report['false_positives']}. "
        f"Service: {_esc(svc)}.</p>"
        "<p><a href='/soak'>Open soak status</a> · <a href='/soak/export.md'>Export Markdown</a> · "
        "<a href='/soak/export.json'>Export JSON</a></p></section>"
    )


def _soak_page(cfg, guard_log, message: str = "") -> bytes:
    from halvard.product.soak import collect
    report = collect(Path(cfg.data_dir), log_path=guard_log, start_if_needed=True)
    note = f"<p class='banner'>{_esc(message)}</p>" if message else ""
    svc = report.get("service") or {}
    html = f"""{_head("Halvard soak status")}<body>{_brand_header("30-day soak status")}<main>
<p><a href="/">Console</a></p>
{note}
<section>
<p>Started: {_esc(report.get('started_at'))}</p>
<p>Days elapsed: {_esc(report.get('days_elapsed'))} of {_esc(report.get('pilot_days'))}. Days remaining: {_esc(report.get('days_remaining'))}.</p>
<p>Incidents: {_esc(report.get('incidents'))}. Stopped: {_esc(report.get('stopped'))}. Seen and not stopped: {_esc(report.get('not_stopped'))}.</p>
<p>False positives: {_esc(report.get('false_positives'))}.</p>
<p>Service: {_esc(svc.get('state'))}. Uptime seconds: {_esc(svc.get('uptime_seconds'))}.</p>
<p>Guard log readable: {_esc(report.get('guard_log_readable'))}.</p>
<p><a href="/soak/export.md">Export Markdown</a> · <a href="/soak/export.json">Export JSON</a></p>
</section>
<section><h2>Record a false positive</h2>
<form method="post" action="/soak/false-positive">
<label>Program<br><input name="process"></label><br>
<label>Note<br><input name="note" size="60"></label>
<p><button type="submit">Record false positive</button></p>
</form></section>
<p>This panel tracks the lab soak. It does not mean Halvard is ready to ship.</p>
<footer><p>{_esc(COMPANY)}</p></footer>
</main></body></html>"""
    return html.encode("utf-8")


def _login_page(message: str = "") -> bytes:
    note = f"<p>{_esc(message)}</p>" if message else ""
    return f"""{_head("Halvard console", " body { background:#0A101D; color:#FFFFFF; } main { padding-top:48px; } .brand { display:flex; align-items:center; gap:12px; } .brand svg { flex:0 0 auto; width:56px; height:56px; }")}
<body><main><div class="brand">{_mark_svg(56)}<div>
<span class="kicker">HALVARD · CORPORATE ASSURANCE</span>
<h1>Halvard console</h1></div></div>{note}
<form method="post" action="/login"><label>Admin token<br><input name="token" type="password" autofocus></label>
<p><button type="submit">Open console</button></p></form></main></body></html>""".encode("utf-8")


def serve_in_thread(cfg: ProductConfig, docs_dir: Path, guard_log: Path | None = None, tripwire_path: Path | None = None) -> ConsoleServer:
    state = ConsoleState(Path(cfg.data_dir) / "console-state.json", cfg)
    server = ConsoleServer(cfg, state, docs_dir, guard_log, tripwire_path)
    threading.Thread(target=server.serve_forever, name="halvard-console", daemon=True).start()
    return server
