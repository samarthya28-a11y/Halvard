"""Windows setup wizard. Vista controls, Back / Next / Cancel, one choice of deployment."""
from __future__ import annotations

import subprocess
import sys
import tkinter as tk
from tkinter import filedialog, ttk

from halvard import __version__
from halvard.product.deploy import COMPANY, COMPANY_EMAIL, DEPLOYMENTS, LABELS, LIMITS, SUMMARIES, SetupError, compile_setup
from halvard.product.install import documents_dir, install_product


def run_wizard() -> int:
    if sys.platform == "win32":
        from halvard.product.install import ensure_admin
        if not ensure_admin():
            return 0
    Wizard().mainloop()
    return 0


class Wizard(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Halvard Setup")
        self.geometry("760x520")
        self.minsize(720, 500)
        self.configure(bg="#f8fafc")
        try:
            ttk.Style().theme_use("vista")
        except tk.TclError:
            pass
        self.step = 0
        self.vars = {
            "kind": tk.StringVar(value="pc"),
            "deployment": tk.StringVar(value="standalone"),
            "url": tk.StringVar(),
            "token": tk.StringVar(),
            "tenant": tk.StringVar(value="local"),
            "port": tk.StringVar(value="8470"),
            "protect": tk.StringVar(),
            "service": tk.BooleanVar(value=True),
            "accept": tk.BooleanVar(value=False),
        }
        self._default_dirs()
        header = tk.Frame(self, bg="#0A101D", height=72)
        header.pack(fill="x")
        tk.Label(header, text="HALVARD", fg="#0EA5E9", bg="#0A101D", font=("Segoe UI", 11)).pack(anchor="w", padx=18, pady=(12, 0))
        self.heading = tk.Label(header, text="Setup", fg="#FFFFFF", bg="#0A101D", font=("Segoe UI", 16))
        self.heading.pack(anchor="w", padx=18)
        self.body = ttk.Frame(self, padding=16)
        self.body.pack(fill="both", expand=True)
        bar = ttk.Frame(self, padding=12)
        bar.pack(fill="x")
        self.status = ttk.Label(bar, text="", wraplength=460)
        self.status.pack(side="left")
        ttk.Button(bar, text="Cancel", command=self.destroy).pack(side="right")
        self.next_btn = ttk.Button(bar, text="Next", command=self._next)
        self.next_btn.pack(side="right", padx=6)
        self.back_btn = ttk.Button(bar, text="Back", command=self._back)
        self.back_btn.pack(side="right")
        self._show()

    def _default_dirs(self):
        import os
        local = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        self.install_dir = os.path.join(local, "Programs", "Halvard")
        self.data_dir = os.path.join(local, "Halvard")
        from halvard.product.deploy import DEFAULT_TRIPWIRE_DIR
        self.vars["protect"].set(DEFAULT_TRIPWIRE_DIR)

    def _clear(self):
        for child in self.body.winfo_children():
            child.destroy()

    def _show(self):
        self._clear()
        self.back_btn.state(["!disabled"] if self.step else ["disabled"])
        titles = ["Welcome", "Before you install", "This computer", "How it connects", "Guard folder", "Ready"]
        self.heading.configure(text=titles[min(self.step, len(titles) - 1)])
        [self._welcome, self._terms, self._kind, self._deploy, self._folder, self._ready][self.step]()

    def _welcome(self):
        ttk.Label(self.body, text=f"Halvard {__version__}", font=("Segoe UI", 14)).pack(anchor="w")
        ttk.Label(self.body, wraplength=680, text=(
            "This setup installs the Halvard console and, if you are an administrator, Halvard Guard. "
            "You can keep it standalone, make this computer the onsite console, or join a console that is already running."
        )).pack(anchor="w", pady=8)
        ttk.Label(self.body, wraplength=680, text="This is a prototype build. The last page repeats what it will not claim.").pack(anchor="w")
        ttk.Label(self.body, wraplength=680, text=f"{COMPANY} · {COMPANY_EMAIL}").pack(anchor="w", pady=8)

    def _terms(self):
        box = tk.Text(self.body, height=16, wrap="word", font=("Segoe UI", 10))
        box.pack(fill="both", expand=True)
        box.insert("1.0", f"{COMPANY} End-User License Agreement\n\n" + "\n".join(LIMITS) + "\n\nThe installer license text is the full agreement. This setup is a prototype and is not ready to ship.")
        box.configure(state="disabled")
        ttk.Checkbutton(self.body, text="I have read the limits of this build", variable=self.vars["accept"]).pack(anchor="w", pady=8)

    def _kind(self):
        ttk.Label(self.body, text="What is this computer?").pack(anchor="w")
        ttk.Radiobutton(self.body, text="A PC", value="pc", variable=self.vars["kind"]).pack(anchor="w")
        ttk.Radiobutton(self.body, text="A server", value="server", variable=self.vars["kind"]).pack(anchor="w")

    def _deploy(self):
        for key in DEPLOYMENTS:
            ttk.Radiobutton(self.body, text=LABELS[key], value=key, variable=self.vars["deployment"]).pack(anchor="w")
            ttk.Label(self.body, wraplength=660, text=SUMMARIES[key]).pack(anchor="w", padx=22, pady=(0, 6))
        ttk.Label(self.body, text="Console address (only when joining)").pack(anchor="w", pady=(8, 0))
        ttk.Entry(self.body, textvariable=self.vars["url"], width=64).pack(anchor="w")
        ttk.Label(self.body, text="Enrollment token (only when joining)").pack(anchor="w", pady=(8, 0))
        ttk.Entry(self.body, textvariable=self.vars["token"], width=64, show="*").pack(anchor="w")

    def _folder(self):
        ttk.Label(self.body, wraplength=680, text=(
            "Halvard Guard places tripwire files in one folder. The default is C:\\HalvardPilot, created if it is missing. You can choose another folder."
        )).pack(anchor="w")
        ttk.Entry(self.body, textvariable=self.vars["protect"], width=70).pack(anchor="w", pady=8)
        ttk.Button(self.body, text="Browse", command=self._browse).pack(anchor="w")
        ttk.Checkbutton(self.body, text="Install the Halvard Guard service (needs Administrator)", variable=self.vars["service"]).pack(anchor="w", pady=12)

    def _browse(self):
        chosen = filedialog.askdirectory()
        if chosen:
            self.vars["protect"].set(chosen)

    def _ready(self):
        self.next_btn.configure(text="Install")
        text = f"{LABELS[self.vars['deployment'].get()]}\nInstall: {self.install_dir}\nData: {self.data_dir}"
        ttk.Label(self.body, text=text, wraplength=680).pack(anchor="w")

    def _back(self):
        if self.step:
            self.step -= 1
            self.next_btn.configure(text="Next")
            self._show()

    def _next(self):
        if self.step == 1 and not self.vars["accept"].get():
            self.status.configure(text="Read the limits and tick the box to continue.")
            return
        if self.step < 5:
            self.step += 1
            self.status.configure(text="")
            self._show()
            return
        self._install()

    def _install(self):
        self.status.configure(text="Installing…")
        self.update_idletasks()
        try:
            cfg = compile_setup(
                deployment=self.vars["deployment"].get(), kind=self.vars["kind"].get(),
                tenant=self.vars["tenant"].get(), install_dir=self.install_dir, data_dir=self.data_dir,
                console_url=self.vars["url"].get(), listen_port=int(self.vars["port"].get() or "8470"),
                guard_dirs=[self.vars["protect"].get()] if self.vars["service"].get() else [],
                install_service=self.vars["service"].get(), enrollment_token=self.vars["token"].get(),
            )
            result = install_product(cfg, docs=documents_dir(), shortcuts=True)
        except Exception as e:
            self.status.configure(text=str(e) or e.__class__.__name__)
            return
        self._clear()
        self.heading.configure(text="Finished")
        self.next_btn.pack_forget()
        self.back_btn.state(["disabled"])
        ttk.Label(self.body, wraplength=680, text=(
            f"Halvard is installed for {LABELS[cfg.deployment]}.\n{result.get('local_url') or cfg.console_url}\n"
            f"Guard: {result.get('service')}\nDocuments: {cfg.install_dir}\\docs"
        )).pack(anchor="w")
        if cfg.runs_console:
            _start_console(cfg.data_dir, cfg.install_dir)
        if sys.platform == "win32":
            from halvard.product.install import launch_tray
            launch_tray()
        self.status.configure(text="You can close this window.")


def _start_console(data_dir: str, install_dir: str) -> None:
    installed = __import__("pathlib").Path(install_dir) / "HalvardSetup.exe"
    if installed.is_file():
        cmd = [str(installed), "console", "--data", data_dir, "--open"]
    elif getattr(sys, "frozen", False):
        cmd = [sys.executable, "console", "--data", data_dir, "--open"]
    else:
        cmd = [sys.executable, "-m", "halvard.product", "console", "--data", data_dir, "--open"]
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    subprocess.Popen(cmd, close_fds=True, creationflags=flags)
