"""Copy this build onto a computer: console, published documents, and, when asked and permitted, the guard service."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from halvard.product.deploy import DEFAULT_TRIPWIRE_DIR, ProductConfig, SetupError


def repo_root() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS"))
    return Path(__file__).resolve().parents[3]


def bundled_service() -> Path | None:
    root = repo_root()
    for candidate in (
        root / "guard" / "halvard-svc.exe",
        root / "native" / "halvard-svc" / "target" / "x86_64-pc-windows-msvc" / "release" / "halvard-svc.exe",
        root / "native" / "halvard-svc" / "target" / "release" / "halvard-svc.exe",
    ):
        if candidate.is_file():
            return candidate
    return None


def tray_exe_path() -> Path:
    return Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Halvard" / "halvard-tray.exe"


def stop_tray() -> None:
    """Stop a running tray so setup can replace halvard-tray.exe. Does not stop HalvardGuard."""
    if sys.platform != "win32":
        return
    try:
        subprocess.run(["taskkill", "/F", "/IM", "halvard-tray.exe"], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        pass


def launch_tray() -> str:
    """Start the tray in this desktop session. A second copy exits because of the named mutex."""
    if sys.platform != "win32":
        return "skipped: the tray monitor is a Windows program"
    exe = tray_exe_path()
    if not exe.is_file():
        return "skipped: halvard-tray.exe is not installed"
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        subprocess.Popen([str(exe)], close_fds=True, creationflags=flags)
    except OSError as e:
        return f"not started: {e}"
    return str(exe)


def bundled_msi() -> Path | None:
    root = repo_root()
    payload = root / "payload"
    if payload.is_dir():
        found = sorted(payload.glob("*.msi"))
        if found:
            return found[0]
    dist = root / "dist"
    if dist.is_dir():
        found = sorted(dist.glob("Halvard-*.msi")) or sorted(dist.glob("halvard-*-x64.msi"))
        if found:
            return found[-1]
    return None


def ensure_admin() -> bool:
    """True when setup can continue in this process. On Windows a non-admin launch asks for elevation and then exits."""
    if sys.platform != "win32" or _is_admin():
        return True
    try:
        import ctypes
        params = " ".join(f'"{a}"' if " " in a else a for a in sys.argv[1:])
        rc = int(ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params or None, None, 1))
    except (AttributeError, OSError, ValueError):
        return True
    if rc > 32:
        return False
    return True


def documents_dir() -> Path:
    root = repo_root()
    publish = root / "publish"
    if (publish / "Halvard-Brochure.html").is_file():
        return publish
    return root / "docs"


def install_product(cfg: ProductConfig, *, docs: Path | None = None, service_exe: Path | None = None, shortcuts: bool = False) -> dict:
    install = Path(cfg.install_dir)
    data = Path(cfg.data_dir)
    install.mkdir(parents=True, exist_ok=True)
    data.mkdir(parents=True, exist_ok=True)
    docs = Path(docs) if docs else documents_dir()
    copied = []
    target_docs = install / "docs"
    target_docs.mkdir(parents=True, exist_ok=True)
    for name in ("Halvard-Brochure.html", "Halvard-Security-Whitepaper.html"):
        src = docs / name
        if not src.is_file():
            raise SetupError(f"Missing published document: {name}")
        shutil.copyfile(src, target_docs / name)
        copied.append(name)
    (install / "installed.marker").write_text(cfg.version + "\n", encoding="utf-8")
    if getattr(sys, "frozen", False):
        me = Path(sys.executable)
        target = install / "HalvardSetup.exe"
        if me.resolve() != target.resolve():
            try:
                shutil.copy2(me, target)
            except OSError as e:
                raise SetupError(
                    "Halvard Console is still open, so the setup file could not be replaced. Close Halvard Console and run setup again."
                ) from e
    cfg.save(data / "halvard.json")
    result = {"ok": True, "install_dir": str(install), "data_dir": str(data), "documents": copied,
              "local_url": cfg.local_url, "deployment": cfg.deployment, "service": "not requested"}
    if cfg.install_service:
        stop_tray()
        result["service"] = _install_service(cfg, service_exe or bundled_service(), bundled_msi())
        result["tray"] = launch_tray()
    if shortcuts and sys.platform == "win32":
        result["shortcut"] = _shortcut(cfg)
    (data / "install-result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=90)


def _install_service(cfg: ProductConfig, exe: Path | None, msi: Path | None = None) -> str:
    """Place tripwire files in the named folders, then register Halvard Guard. Needs Administrator."""
    if sys.platform != "win32":
        return "skipped: the guard service is a Windows program"
    if not _is_admin():
        return "not installed: an Administrator setup is required to install Halvard Guard. The console is installed."
    folders = list(cfg.guard_dirs) or [DEFAULT_TRIPWIRE_DIR]
    for folder in folders:
        Path(folder).mkdir(parents=True, exist_ok=True)
    if msi is not None and Path(msi).is_file():
        return _install_service_msi(Path(msi), folders)
    if exe is None or not Path(exe).is_file():
        return "skipped: halvard-svc.exe was not next to this setup"
    configure = [str(exe), "configure"]
    for folder in folders:
        configure.extend(["--dir", str(folder)])
    try:
        placed = _run(configure)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"not installed: {e}"
    if placed.returncode != 0:
        return "not installed: " + ((placed.stderr or placed.stdout or "").strip() or f"configure exit {placed.returncode}")
    paths = _tripwire_paths()
    if not paths:
        return "not installed: configure did not leave any tripwire files"
    install = [str(exe), "service", "install"]
    for path in paths:
        install.extend(["--tripwire", path])
    try:
        done = _run(install)
        if done.returncode != 0:
            return "not installed: " + ((done.stderr or done.stdout or "").strip() or f"exit {done.returncode}")
        started = _run([str(exe), "service", "start"])
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"not installed: {e}"
    note = (done.stdout or "").strip() or "installed"
    if started.returncode != 0:
        return note + " Service was not started: " + ((started.stderr or started.stdout or "").strip())
    if not _tripwire_paths():
        return note + " Service is running, but no tripwire files were found."
    return note + " Service is running."


def _install_service_msi(msi: Path, folders: list[str]) -> str:
    dirs = ";".join(folders)
    cmd = ["msiexec", "/i", str(msi), "/qn", "/norestart", f"TRIPWIREDIRS={dirs}"]
    try:
        done = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"not installed: {e}"
    if done.returncode != 0:
        return "not installed: MSI exit " + str(done.returncode) + " " + ((done.stderr or done.stdout or "").strip())
    paths = _tripwire_paths()
    if not paths:
        return "not installed: the MSI finished but no tripwire files were found"
    return f"installed from {msi.name}. {len(paths)} tripwire file(s). Service is running."


def _tripwire_paths() -> list[str]:
    manifest = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "Halvard" / "tripwires.json"
    try:
        raw = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    found = []
    for item in raw.get("tripwires") or []:
        if isinstance(item, dict) and item.get("path"):
            found.append(str(item["path"]))
        elif isinstance(item, str):
            found.append(item)
    return found


def _is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _shortcut(cfg: ProductConfig) -> str:
    menu = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs"
    if not menu.is_dir():
        return "skipped: Start Menu was not found"
    link = menu / "Halvard Console.lnk"
    installed_exe = Path(cfg.install_dir) / "HalvardSetup.exe"
    if installed_exe.is_file():
        target, args = str(installed_exe), f'console --data "{cfg.data_dir}"'
    else:
        target, args = sys.executable, f'-m halvard.product console --data "{cfg.data_dir}"'
    ps = (
        "$s = (New-Object -ComObject WScript.Shell).CreateShortcut('" + str(link).replace("'", "''") + "')\n"
        "$s.TargetPath = '" + target.replace("'", "''") + "'\n"
        "$s.Arguments = '" + args.replace("'", "''") + "'\n"
        "$s.WorkingDirectory = '" + str(cfg.install_dir).replace("'", "''") + "'\n"
        "$s.Save()\n"
    )
    try:
        done = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"skipped: {e}"
    if done.returncode != 0:
        return "skipped: " + (done.stderr or "").strip()
    return str(link)


def uninstall_product(data_dir: str, *, purge_data: bool = False) -> dict:
    cfg_path = Path(data_dir) / "halvard.json"
    if not cfg_path.is_file():
        raise SetupError("No Halvard install was found in that data folder.")
    cfg = ProductConfig.load(cfg_path)
    install = Path(cfg.install_dir)
    if install.is_dir():
        shutil.rmtree(install, ignore_errors=True)
    link = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Halvard Console.lnk"
    if link.is_file():
        link.unlink()
    kept = str(cfg.data_dir)
    if purge_data:
        shutil.rmtree(cfg.data_dir, ignore_errors=True)
        kept = ""
    return {"removed": str(install), "data_kept": kept, "service_left": "Halvard Guard, if installed, is a separate Windows service. Remove it from an Administrator prompt with: halvard-svc service uninstall"}
