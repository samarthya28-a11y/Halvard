"""Halvard setup and console. No arguments opens the setup wizard. `setup --silent` installs without a window."""
from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from pathlib import Path

from halvard.product.deploy import SetupError, compile_setup
from halvard.product.documents import write_documents
from halvard.product.install import documents_dir, install_product, uninstall_product


def _setup_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="halvard")
    sub = p.add_subparsers(dest="command")
    s = sub.add_parser("setup")
    s.add_argument("--silent", action="store_true")
    s.add_argument("--deployment", default="standalone")
    s.add_argument("--kind", default="pc")
    s.add_argument("--tenant", default="local")
    s.add_argument("--install-dir", default="")
    s.add_argument("--data-dir", default="")
    s.add_argument("--console-url", default="")
    s.add_argument("--enroll-token", default="")
    s.add_argument("--port", type=int, default=8470)
    s.add_argument("--protect", action="append", default=[])
    s.add_argument("--service", action="store_true")
    s.add_argument("--shortcuts", action="store_true")
    c = sub.add_parser("console")
    c.add_argument("--data", required=True)
    c.add_argument("--open", action="store_true")
    sub.add_parser("documents")
    u = sub.add_parser("uninstall")
    u.add_argument("--data", required=True)
    u.add_argument("--purge-data", action="store_true")
    r = sub.add_parser("report")
    r.add_argument("--data", required=True)
    r.add_argument("--period", default="daily", choices=("daily", "weekly", "monthly"))
    srep = sub.add_parser("soak-report")
    srep.add_argument("--data", required=True)
    srep.add_argument("--log", default="")
    srep.add_argument("--format", default="both", choices=("json", "markdown", "both"))
    return p


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        from halvard.product.wizard import run_wizard
        return run_wizard()
    args = _setup_parser().parse_args(argv)
    try:
        if args.command == "documents":
            print(write_documents())
            return 0
        if args.command in ("setup", "uninstall") and sys.platform == "win32":
            from halvard.product.install import ensure_admin
            if not ensure_admin():
                return 0
        if args.command == "uninstall":
            print(json.dumps(uninstall_product(args.data, purge_data=args.purge_data), indent=2))
            return 0
        if args.command == "console":
            return _console(args.data, open_browser=args.open)
        if args.command == "report":
            return _report(args.data, args.period)
        if args.command == "soak-report":
            return _soak_report(args.data, args.log, args.format)
        if args.command == "setup":
            return _silent(args) if args.silent else _wizard_or_silent(args)
    except SetupError as e:
        print(str(e), file=sys.stderr)
        return 2
    print("Use: setup, console, uninstall, documents, report, soak-report", file=sys.stderr)
    return 2


def _wizard_or_silent(args) -> int:
    from halvard.product.wizard import run_wizard
    return run_wizard()


def _silent(args) -> int:
    import os
    local = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    cfg = compile_setup(
        deployment=args.deployment, kind=args.kind, tenant=args.tenant,
        install_dir=args.install_dir or os.path.join(local, "Programs", "Halvard"),
        data_dir=args.data_dir or os.path.join(local, "Halvard"),
        console_url=args.console_url,
        listen_port=args.port, guard_dirs=args.protect, install_service=args.service,
        enrollment_token=args.enroll_token,
    )
    result = install_product(cfg, docs=documents_dir(), shortcuts=args.shortcuts)
    print(json.dumps(result, indent=2))
    return 0


def _console_listening(host: str, port: int) -> bool:
    import socket
    if port <= 0:
        return False
    try:
        with socket.create_connection((host if host not in ("", "0.0.0.0") else "127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


def _console(data: str, open_browser: bool = False) -> int:
    from halvard.product.console import ConsoleServer, ConsoleState
    from halvard.product.deploy import ProductConfig
    cfg_path = Path(data) / "halvard.json"
    if not cfg_path.is_file():
        raise SetupError("No Halvard install was found in that data folder. Run HalvardSetup.exe and finish setup first.")
    cfg = ProductConfig.load(cfg_path)
    if not cfg.runs_console:
        if open_browser and cfg.console_url:
            try:
                webbrowser.open(cfg.console_url)
            except OSError:
                pass
            return 0
        print("This install joins a console at " + cfg.console_url + " and does not open one.", file=sys.stderr)
        return 2
    url = cfg.local_url if cfg.local_url.endswith("/") else cfg.local_url + "/"
    if _console_listening(cfg.listen_host or "127.0.0.1", int(cfg.listen_port)):
        # Windows lets a second bind succeed on the same port, then serve_forever never returns.
        if open_browser:
            try:
                webbrowser.open(url)
            except OSError:
                pass
        print(url, flush=True)
        return 0
    state = ConsoleState(Path(cfg.data_dir) / "console-state.json", cfg)
    try:
        server = ConsoleServer(cfg, state, Path(cfg.install_dir) / "docs")
    except OSError:
        # The console is already listening. Opening it again should still show the page.
        if open_browser:
            try:
                webbrowser.open(url)
            except OSError:
                pass
        print(url, flush=True)
        return 0
    _start_reports(cfg)
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(url, flush=True)
    if open_browser:
        try:
            webbrowser.open(url)
        except OSError:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
    return 0


def _start_reports(cfg) -> None:
    import threading
    import time
    from datetime import datetime, timezone
    from halvard.product.reports import default_log, tick

    def loop():
        while True:
            try:
                text = default_log().read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
            try:
                live = cfg
                cfg_path = Path(cfg.data_dir) / "halvard.json"
                if cfg_path.is_file():
                    from halvard.product.deploy import ProductConfig
                    live = ProductConfig.load(cfg_path)
                tick(Path(cfg.data_dir), text, datetime.now(timezone.utc), live.reports)
            except Exception:
                pass
            time.sleep(60)
    threading.Thread(target=loop, name="halvard-reports", daemon=True).start()


def _report(data: str, period: str) -> int:
    from datetime import datetime, timezone
    from halvard.product.deploy import ProductConfig
    from halvard.product.reports import current_report, default_log, ingest, load_state, save_state, share
    cfg = ProductConfig.load(Path(data) / "halvard.json")
    now = datetime.now(timezone.utc)
    try:
        text = default_log().read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    state_path = Path(cfg.data_dir) / "reports" / "state.json"
    state = load_state(state_path)
    alerts = ingest(text, state, now.timestamp())
    save_state(state_path, state)
    report = current_report(alerts, period, now)
    result = share(report, Path(cfg.data_dir) / "reports", cfg.reports)
    print(json.dumps({"report": report, "shared": result}, indent=2))
    return 0


def _soak_report(data: str, log: str = "", fmt: str = "both") -> int:
    from halvard.product.soak import default_log, export, render_markdown
    log_path = Path(log) if log else default_log()
    report = export(Path(data), log_path=log_path)
    if fmt == "json":
        print(json.dumps({k: v for k, v in report.items() if k not in ("markdown_file",)}, indent=2))
    elif fmt == "markdown":
        print(render_markdown(report))
        print("Wrote " + report["markdown_file"])
    else:
        print(render_markdown(report))
        print("Wrote " + report["markdown_file"])
        print("Wrote " + report["json_file"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
