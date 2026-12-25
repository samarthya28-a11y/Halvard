"""Track the 30-day lab soak from the guard log, service state, and operator notes.

This does not start the service and it does not decide that the product is ready to ship.
It counts what the lab PCs already recorded so the owner can export one evidence file.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from halvard import __version__
from halvard.product.guardstatus import parse_alerts, program_data, snapshot

PILOT_DAYS = 30


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def soak_path(data_dir: Path) -> Path:
    return Path(data_dir) / "soak.json"


def load_soak(data_dir: Path) -> dict:
    path = soak_path(data_dir)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    raw.setdefault("started_at", None)
    raw.setdefault("false_positives", [])
    raw.setdefault("notes", "")
    if not isinstance(raw["false_positives"], list):
        raw["false_positives"] = []
    return raw


def save_soak(data_dir: Path, state: dict) -> None:
    path = soak_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2), encoding="utf-8")


def ensure_started(data_dir: Path, now: datetime | None = None) -> dict:
    state = load_soak(data_dir)
    if not state.get("started_at"):
        state["started_at"] = (now or _utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")
        save_soak(data_dir, state)
    return state


def record_false_positive(data_dir: Path, note: str, process: str = "") -> dict:
    state = ensure_started(data_dir)
    item = {
        "ts": _utc_now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "process": (process or "")[:80],
        "note": (note or "operator marked a false positive")[:240],
    }
    state["false_positives"].append(item)
    save_soak(data_dir, state)
    return state


def _parse_started(value) -> datetime | None:
    if not value:
        return None
    text = str(value).replace("Z", "+00:00")
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(timezone.utc)


def service_status() -> dict:
    """Ask Windows whether HalvardGuard is running. Other systems report that the query is Windows-only."""
    if sys.platform != "win32":
        return {"queried": False, "state": "not queried: the guard service is a Windows program", "uptime_seconds": None}
    try:
        done = subprocess.run(
            ["sc", "query", "HalvardGuard"],
            capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"queried": True, "state": f"could not query the service: {e}", "uptime_seconds": None}
    text = (done.stdout or "") + (done.stderr or "")
    state = "not installed"
    for line in text.splitlines():
        if "STATE" in line.upper():
            parts = line.split()
            state = parts[-1] if parts else line.strip()
            break
    if done.returncode != 0 and "1060" in text:
        state = "not installed"
    uptime = _windows_uptime_seconds() if state.upper() == "RUNNING" else None
    return {"queried": True, "state": state, "uptime_seconds": uptime}


def _windows_uptime_seconds() -> int | None:
    try:
        done = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-CimInstance Win32_Service -Filter \"Name='HalvardGuard'\").ProcessId"],
            capture_output=True, text=True, timeout=20,
        )
        pid = int((done.stdout or "").strip() or "0")
        if pid <= 0:
            return None
        started = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             f"(Get-Process -Id {pid}).StartTime.ToUniversalTime().ToString('o')"],
            capture_output=True, text=True, timeout=20,
        )
        stamp = (started.stdout or "").strip()
        if not stamp:
            return None
        when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0, int((_utc_now() - when.astimezone(timezone.utc)).total_seconds()))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None


def _log_text(log_path: Path) -> tuple[str, bool]:
    try:
        return log_path.read_text(encoding="utf-8", errors="replace"), True
    except OSError:
        return "", False


def collect(data_dir: Path, log_path: Path | None = None, now: datetime | None = None, start_if_needed: bool = True) -> dict:
    data_dir = Path(data_dir)
    now = now or _utc_now()
    state = ensure_started(data_dir, now) if start_if_needed else load_soak(data_dir)
    started = _parse_started(state.get("started_at"))
    elapsed = 0.0 if not started else max(0.0, (now - started).total_seconds() / 86400.0)
    log_path = Path(log_path) if log_path else (program_data() / "guard.log")
    text, readable = _log_text(log_path)
    alerts = parse_alerts(text)
    frozen = sum(1 for a in alerts if a.get("frozen"))
    service_lines = [line for line in text.splitlines() if '"service"' in line]
    running_marks = sum(1 for line in service_lines if '"running"' in line)
    stopped_marks = sum(1 for line in service_lines if '"stopped"' in line)
    guard = snapshot(log_path)
    svc = service_status()
    remaining = max(0.0, PILOT_DAYS - elapsed)
    return {
        "product": "Halvard",
        "version": __version__,
        "generated_at": now.strftime("%Y-%m-%d %H:%M UTC"),
        "pilot_days": PILOT_DAYS,
        "started_at": state.get("started_at"),
        "days_elapsed": round(elapsed, 2),
        "days_remaining": round(remaining, 2),
        "pilot_complete": elapsed >= PILOT_DAYS,
        "guard_log": str(log_path),
        "guard_log_readable": readable,
        "incidents": len(alerts),
        "stopped": frozen,
        "not_stopped": len(alerts) - frozen,
        "false_positives": len(state.get("false_positives") or []),
        "false_positive_notes": list(state.get("false_positives") or []),
        "service": svc,
        "service_running_marks": running_marks,
        "service_stopped_marks": stopped_marks,
        "tripwires_placed": (guard.get("tripwires") or {}).get("placed"),
        "notes": state.get("notes") or "",
        "ready_to_ship": False,
        "limits": [
            "This soak summary is lab evidence, not a certification.",
            "Halvard is not ready to ship until code signing and the 30-day soak complete.",
            "Stage A sees writes after they happen and has no Windows rollback.",
        ],
    }


def render_markdown(report: dict) -> str:
    svc = report.get("service") or {}
    uptime = svc.get("uptime_seconds")
    uptime_text = "unknown" if uptime is None else f"{int(uptime)} seconds"
    notes = report.get("false_positive_notes") or []
    fp_lines = "\n".join(
        f"- {item.get('ts')}: {item.get('process') or 'a program'} — {item.get('note')}"
        for item in notes
    ) or "- None recorded."
    limits = "\n".join(f"- {line}" for line in report.get("limits") or [])
    complete = "yes" if report.get("pilot_complete") else "no"
    return f"""# Halvard 30-day soak summary

- Product: Halvard {report.get("version")}
- Generated: {report.get("generated_at")}
- Soak started: {report.get("started_at") or "not started"}
- Days elapsed: {report.get("days_elapsed")} of {report.get("pilot_days")}
- Days remaining: {report.get("days_remaining")}
- Pilot window complete: {complete}
- Guard log: `{report.get("guard_log")}` (readable: {report.get("guard_log_readable")})
- Incidents recorded: {report.get("incidents")}
- Stopped: {report.get("stopped")}
- Seen and not stopped: {report.get("not_stopped")}
- False positives recorded: {report.get("false_positives")}
- Service state: {svc.get("state")}
- Service uptime: {uptime_text}
- Service running marks in the log: {report.get("service_running_marks")}
- Service stopped marks in the log: {report.get("service_stopped_marks")}
- Tripwires placed: {report.get("tripwires_placed")}

## False positive notes
{fp_lines}

## Limits
{limits}

This file is evidence for the lab soak. It is not a statement that Halvard is ready to ship.
"""


def export(data_dir: Path, log_path: Path | None = None, now: datetime | None = None) -> dict:
    data_dir = Path(data_dir)
    report = collect(data_dir, log_path=log_path, now=now, start_if_needed=True)
    folder = data_dir / "soak"
    folder.mkdir(parents=True, exist_ok=True)
    json_path = folder / "soak-summary.json"
    md_path = folder / "soak-summary.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    report["json_file"] = str(json_path)
    report["markdown_file"] = str(md_path)
    return report


def default_log() -> Path:
    override = os.environ.get("HALVARD_GUARD_LOG")
    if override:
        return Path(override)
    return program_data() / "guard.log"
