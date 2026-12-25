"""Daily, weekly, and monthly counts of attacks the guard stopped.

A stopped attack is a guard alert with frozen true. Lines already in the log when reporting
starts have no clock, so they are not dropped into "today". Lines the guard stamps with ts,
and lines that appear after the baseline, are counted in the UTC day, ISO week, or month
they belong to. A finished period is saved on disk and shown on the console. Mail and a
webhook run only when those addresses are set.
"""
from __future__ import annotations

import hashlib
import json
import smtplib
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path

from halvard.product.guardstatus import parse_alerts, program_data

PERIODS = ("daily", "weekly", "monthly")
KINDS = {"tripwire": "Tripwire touched", "bulk_encryption": "Bulk encryption"}


def _utc(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, timezone.utc)


def window(period: str, now: datetime) -> tuple[datetime, datetime]:
    now = now.astimezone(timezone.utc)
    if period == "daily":
        start = now.replace(hour=0, minute=0, second=0, microsecond=0)
        return start, start + timedelta(days=1)
    if period == "weekly":
        start = (now - timedelta(days=now.weekday())).replace(hour=0, minute=0, second=0, microsecond=0)
        return start, start + timedelta(days=7)
    if period == "monthly":
        start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        end = start.replace(year=start.year + 1, month=1) if start.month == 12 else start.replace(month=start.month + 1)
        return start, end
    raise ValueError(period)


def period_id(period: str, now: datetime) -> str:
    start, _ = window(period, now)
    if period == "weekly":
        year, week, _ = start.isocalendar()
        return f"{year}-W{week:02d}"
    if period == "monthly":
        return start.strftime("%Y-%m")
    return start.strftime("%Y-%m-%d")


def previous_window(period: str, now: datetime) -> tuple[datetime, datetime]:
    start, _ = window(period, now)
    return window(period, start - timedelta(seconds=1))


def _line_id(line: str) -> str:
    return hashlib.sha256(line.encode("utf-8", "replace")).hexdigest()


def _blank_state() -> dict:
    return {"baselined": False, "seen": [], "times": {}, "issued": {}}


def load_state(path: Path) -> dict:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return _blank_state()
    if not isinstance(raw, dict):
        return _blank_state()
    raw.setdefault("baselined", False)
    raw.setdefault("seen", [])
    raw.setdefault("times", {})
    raw.setdefault("issued", {})
    return raw


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state), encoding="utf-8")


def ingest(log_text: str, state: dict, now: float) -> list[dict]:
    """Return alerts with a clock. The first read only remembers lines already there."""
    alerts = []
    seen = set(state["seen"])
    fresh = not state["baselined"]
    for line in (log_text or "").splitlines():
        if '"alert"' not in line:
            continue
        parsed = parse_alerts(line)
        if not parsed:
            continue
        item = parsed[0]
        key = _line_id(line)
        if key in state["times"]:
            item["ts"] = float(state["times"][key])
        elif item["ts"] is not None:
            state["times"][key] = item["ts"]
        elif key in seen or fresh:
            item["ts"] = None
        else:
            item["ts"] = now
            item["clock"] = "first seen by the reporter"
            state["times"][key] = now
        if key not in seen:
            state["seen"].append(key)
            seen.add(key)
        alerts.append(item)
    state["baselined"] = True
    return alerts


def summarize(alerts: list[dict], period: str, start: datetime, end: datetime) -> dict:
    by_kind: dict[str, dict] = {}
    by_process: dict[str, int] = {}
    stopped = seen = undated = 0
    for item in alerts:
        if item.get("ts") is None:
            undated += 1
            continue
        when = _utc(float(item["ts"]))
        if not (start <= when < end):
            continue
        kind = item.get("alert") or "unknown"
        row = by_kind.setdefault(kind, {"stopped": 0, "seen": 0, "label": KINDS.get(kind, kind)})
        row["seen"] += 1
        seen += 1
        if item.get("frozen"):
            row["stopped"] += 1
            stopped += 1
            by_process[item.get("process") or "a program"] = by_process.get(item.get("process") or "a program", 0) + 1
    processes = [{"process": name, "stopped": count} for name, count in sorted(by_process.items(), key=lambda kv: (-kv[1], kv[0]))[:10]]
    return {
        "period": period,
        "label": period_id(period, start),
        "start": start.strftime("%Y-%m-%d %H:%M UTC"),
        "end": end.strftime("%Y-%m-%d %H:%M UTC"),
        "stopped": stopped,
        "seen": seen,
        "not_stopped": seen - stopped,
        "undated": undated,
        "by_kind": by_kind,
        "by_process": processes,
    }


def render_html(report: dict) -> str:
    kinds = "".join(
        f"<tr><td>{_esc(row['label'])}</td><td>{row['stopped']}</td><td>{row['seen'] - row['stopped']}</td></tr>"
        for row in report["by_kind"].values()
    ) or "<tr><td colspan='3'>No attacks in this period.</td></tr>"
    procs = "".join(f"<li>{_esc(p['process'])}: {p['stopped']} stopped</li>" for p in report["by_process"]) or "<li>None</li>"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Halvard { _esc(report['period']) } report</title>
<style>body{{font:16px/1.45 Segoe UI,sans-serif;color:#14202b;margin:32px}} table{{border-collapse:collapse}} td,th{{border-bottom:1px solid #d5dee3;padding:6px 10px;text-align:left}}</style></head>
<body><p>HALVARD</p><h1>{_esc(report['period']).title()} report of attacks</h1>
<p>{_esc(report['start'])} to {_esc(report['end'])}</p>
<p><strong>{report['stopped']}</strong> stopped. <strong>{report['not_stopped']}</strong> seen and not stopped.</p>
<table><tr><th>Kind</th><th>Stopped</th><th>Not stopped</th></tr>{kinds}</table>
<h2>Programs stopped</h2><ul>{procs}</ul>
<p>{report['undated']} older log lines have no clock and are left out of these totals.</p>
</body></html>"""


def _esc(value) -> str:
    return ("" if value is None else str(value)).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _post(url: str, payload: dict) -> str:
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as res:
        res.read()
    return "sent"


def _mail(settings: dict, report: dict) -> str:
    host = (settings.get("smtp_host") or "").strip()
    to = (settings.get("mail_to") or "").strip()
    if not to:
        return "not configured"
    if not host:
        return "not sent: no SMTP host configured"
    msg = EmailMessage()
    msg["From"] = (settings.get("mail_from") or "halvard@localhost").strip()
    msg["To"] = to
    msg["Subject"] = f"Halvard {report['period']} report: {report['stopped']} attacks stopped"
    lines = [f"{report['start']} to {report['end']}", f"Stopped: {report['stopped']}", f"Seen and not stopped: {report['not_stopped']}", ""]
    for row in report["by_kind"].values():
        lines.append(f"{row['label']}: {row['stopped']} stopped, {row['seen'] - row['stopped']} not stopped")
    msg.set_content("\n".join(lines))
    with smtplib.SMTP(host, int(settings.get("smtp_port") or 587), timeout=20) as smtp:
        smtp.send_message(msg)
    return "sent"


def share(report: dict, folder: Path, settings: dict | None = None) -> dict:
    """Save the report. POST it and mail it only when those settings are filled in. Paths of files are not included."""
    settings = settings or {}
    folder.mkdir(parents=True, exist_ok=True)
    public = {k: v for k, v in report.items()}
    name = f"{report['period']}-{report['label']}"
    (folder / f"{name}.json").write_text(json.dumps(public, indent=2), encoding="utf-8")
    html_path = folder / f"{name}.html"
    html_path.write_text(render_html(public), encoding="utf-8")
    result = {"file": str(html_path), "webhook": "not configured", "mail": "not configured"}
    hook = (settings.get("webhook") or "").strip()
    if hook:
        try:
            result["webhook"] = _post(hook, public)
        except Exception as e:
            result["webhook"] = "not sent: " + str(e)
    try:
        result["mail"] = _mail(settings, public)
    except Exception as e:
        result["mail"] = "not sent: " + str(e)
    (folder / f"{name}.share.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def current_report(alerts: list[dict], period: str, now: datetime) -> dict:
    start, end = window(period, now)
    return summarize(alerts, period, start, end)


def tick(data_dir: Path, log_text: str, now: datetime, settings: dict | None = None) -> list[dict]:
    """If a UTC day, week, or month has closed, write and share that period once."""
    settings = settings if settings is not None else {"daily": True, "weekly": True, "monthly": True}
    data_dir = Path(data_dir)
    state_path = data_dir / "reports" / "state.json"
    state = load_state(state_path)
    alerts = ingest(log_text, state, now.timestamp())
    issued = []
    for period in PERIODS:
        if not settings.get(period, True):
            continue
        current = period_id(period, now)
        if state["issued"].get(period) is None:
            state["issued"][period] = current
            continue
        if state["issued"].get(period) == current:
            continue
        start, end = previous_window(period, now)
        report = summarize(alerts, period, start, end)
        report["shared"] = share(report, data_dir / "reports", settings)
        issued.append(report)
        state["issued"][period] = current
    save_state(state_path, state)
    return issued


def read_saved(folder: Path) -> list[dict]:
    out = []
    if not folder.is_dir():
        return out
    for path in sorted(folder.glob("*.json")):
        if path.name in ("state.json",) or path.name.endswith(".share.json"):
            continue
        try:
            item = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(item, dict) and item.get("period"):
            out.append(item)
    return out


def default_log() -> Path:
    return program_data() / "guard.log"
