"""Read the Windows guard's own log and tripwire list. This does not talk to ETW."""
from __future__ import annotations

import json
import os
from pathlib import Path


def program_data() -> Path:
    return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Halvard"


def parse_alerts(text: str) -> list[dict]:
    found = []
    for line in (text or "").splitlines():
        if '"alert"' not in line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict):
            continue
        ts = item.get("ts")
        found.append({
            "alert": str(item.get("alert") or ""),
            "process": str(item.get("process") or "a program"),
            "op": str(item.get("op") or item.get("action") or ""),
            "path": str(item.get("path") or item.get("file") or ""),
            "frozen": bool(item.get("frozen")),
            "ts": float(ts) if isinstance(ts, (int, float)) else None,
        })
    return found


def tripwire_counts(path: Path | None = None) -> dict:
    path = path or (program_data() / "tripwires.json")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"placed": 0, "readable": False}
    items = raw.get("tripwires") if isinstance(raw, dict) else None
    if not isinstance(items, list):
        return {"placed": 0, "readable": True}
    return {"placed": len(items), "readable": True}


def snapshot(log_path: Path | None = None, tripwire_path: Path | None = None) -> dict:
    log_path = log_path or (program_data() / "guard.log")
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
        readable = True
    except OSError:
        text, readable = "", False
    alerts = parse_alerts(text)
    return {
        "log_readable": readable,
        "alerts": len(alerts),
        "recent": alerts[-5:],
        "tripwires": tripwire_counts(tripwire_path),
    }
