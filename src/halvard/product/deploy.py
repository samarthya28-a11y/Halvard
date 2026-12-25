"""One install, four ways it sits in a company. Facts here are what the console and the published documents both say."""
from __future__ import annotations

import json
import re
import secrets
import socket
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from halvard import __version__

COMPANY = "Alpha Web Innovations Pvt. Ltd."
COMPANY_WEB = "https://www.alphawebin.com"
COMPANY_EMAIL = "gm@alphawebin.com"

DEPLOYMENTS = ("standalone", "onsite_server", "join_onsite", "join_cloud")
KINDS = ("pc", "server")

DEFAULT_REPORTS = {
    "daily": True, "weekly": True, "monthly": True,
    "webhook": "", "webhook_header": "Authorization", "webhook_secret": "",
    "mail_to": "", "mail_from": "",
    "smtp_host": "", "smtp_port": 587, "smtp_tls": "starttls",
    "smtp_user": "", "smtp_password": "",
}

LABELS = {
    "standalone": "Standalone on this computer",
    "onsite_server": "Onsite console on this computer",
    "join_onsite": "Join an onsite console",
    "join_cloud": "Join a cloud console",
}

SUMMARIES = {
    "standalone": "This computer protects itself and keeps the console on itself. Heartbeats stay on this machine.",
    "onsite_server": "This computer is the console for the site. Other PCs and servers join it over the local network.",
    "join_onsite": "This computer is an endpoint. It reports to a Halvard console running on a server you operate.",
    "join_cloud": "This computer is an endpoint. It reports to a Halvard console reached over the network.",
}

MODULES = (
    ("Ward", "Stop harm on the computer, including with no network."),
    ("Relay", "Contain, restore, and record every action."),
    ("Ledger", "A tamper-evident record an auditor can check."),
    ("Signet", "Identity paths. Reference engine in this build."),
    ("Courier", "Mail. Reference engine in this build."),
    ("Atlas", "Cloud posture. Reference engine in this build."),
    ("Vaultline", "Data leaving by USB, mail, or upload. Reference engine in this build."),
    ("Glass", "What is exposed, and what to fix first. Reference engine in this build."),
    ("Lumen", "AI tools and agents. Reference engine in this build."),
    ("Hearth", "Tripwires the customer places. The Windows guard plants these."),
    ("Harbor", "Unknown devices on the network. Reference engine in this build."),
    ("Keeper", "A crew that may act only inside a written list. Reference engine in this build."),
)

LIMITS = (
    "This build is a prototype. It is not a certified product, the files are unsigned, and it is not ready to ship as a finished endpoint.",
    "The Windows guard sees writes after they happen. A fast burst can change some files before a freeze.",
    "There is no filesystem minifilter, so this build has no byte-for-byte rollback on Windows.",
    "The guard stops a burst of 8 distinct files inside 30 seconds. Seven files, or a slow burn, are not stopped.",
    "Default antivirus trust is the image path under a Defender folder. A name the owner types in --trust is still trusted in any folder.",
    "The console speaks HTTP. Keep an onsite console on a trusted network, or put a TLS proxy in front of it. Do not publish this console to the internet as it is.",
    "Signet, Courier, Atlas, Vaultline, Glass, Lumen, Harbor, and Keeper are tested reference engines in this same product. This setup does not connect them to a live directory, mail service, cloud account, or network tap.",
    "A log that lives only on the computer cannot prove itself to someone outside it. An outside witness is not built.",
    "Keys in the reference engines are HMAC stand-ins, not a customer key-management service.",
)

_DEVICE = re.compile(r"^[A-Za-z0-9._-]{4,64}$")


class SetupError(ValueError):
    pass


@dataclass
class ProductConfig:
    version: str = __version__
    deployment: str = "standalone"
    kind: str = "pc"
    tenant: str = "local"
    install_dir: str = ""
    data_dir: str = ""
    console_url: str = ""
    listen_host: str = "127.0.0.1"
    listen_port: int = 8470
    guard_dirs: list = field(default_factory=list)
    enrollment_token: str = ""
    admin_token: str = ""
    device_id: str = ""
    device_name: str = ""
    install_service: bool = False
    reports: dict = field(default_factory=lambda: dict(DEFAULT_REPORTS))

    def save(self, path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")

    @staticmethod
    def load(path) -> "ProductConfig":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        known = set(ProductConfig.__dataclass_fields__)
        cfg = ProductConfig(**{k: v for k, v in raw.items() if k in known})
        cfg.reports = merge_reports(cfg.reports)
        return cfg

    @property
    def runs_console(self) -> bool:
        return self.deployment in ("standalone", "onsite_server")

    @property
    def local_url(self) -> str:
        if not self.runs_console:
            return self.console_url
        return f"http://127.0.0.1:{int(self.listen_port)}/"


def merge_reports(raw) -> dict:
    merged = dict(DEFAULT_REPORTS)
    if isinstance(raw, dict):
        merged.update(raw)
    try:
        merged["smtp_port"] = int(merged.get("smtp_port") or 587)
    except (TypeError, ValueError):
        merged["smtp_port"] = 587
    tls = str(merged.get("smtp_tls") or "starttls").strip().lower()
    merged["smtp_tls"] = tls if tls in ("starttls", "tls", "none") else "starttls"
    header = str(merged.get("webhook_header") or "Authorization").strip() or "Authorization"
    merged["webhook_header"] = header[:80]
    return merged


def _check_url(url: str) -> str:
    url = (url or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or any(c in url for c in (" ", "\n", "\r")):
        raise SetupError("Enter a console address that starts with http:// or https://")
    return url.rstrip("/")


def compile_setup(*, deployment: str, kind: str = "pc", tenant: str = "local", install_dir: str, data_dir: str,
                  console_url: str = "", listen_port: int = 8470, guard_dirs=(), install_service: bool = False,
                  device_name: str = "", device_id: str = "", enrollment_token: str = "", admin_token: str = "") -> ProductConfig:
    if deployment not in DEPLOYMENTS:
        raise SetupError(f"Unknown deployment '{deployment}'.")
    if kind not in KINDS:
        raise SetupError("This computer is either a pc or a server.")
    if not str(install_dir).strip() or not str(data_dir).strip():
        raise SetupError("Choose an install folder and a data folder.")
    try:
        port = int(listen_port)
    except (TypeError, ValueError):
        raise SetupError("The console port must be a number.")
    if not 1 <= port <= 65535:
        raise SetupError("The console port must be between 1 and 65535.")
    name = (device_name or socket.gethostname() or "this-computer").strip()[:64]
    dirs = [str(Path(d)) for d in guard_dirs if str(d).strip()]
    if install_service and not dirs:
        raise SetupError("Name one folder for tripwire files. This setup does not place them in every Documents folder.")
    cfg = ProductConfig(
        version=__version__, deployment=deployment, kind=kind, tenant=(tenant or "local").strip() or "local",
        install_dir=str(Path(install_dir)), data_dir=str(Path(data_dir)), listen_port=port,
        guard_dirs=dirs, install_service=bool(install_service), device_name=name,
        device_id=device_id.strip() if device_id else "d-" + secrets.token_hex(6),
        enrollment_token=enrollment_token.strip() or secrets.token_urlsafe(18),
        admin_token=admin_token.strip() or secrets.token_urlsafe(18),
    )
    if not _DEVICE.match(cfg.device_id):
        raise SetupError("The device id must be 4 to 64 letters, digits, dots, or dashes.")
    if deployment == "standalone":
        cfg.listen_host = "127.0.0.1"
        cfg.console_url = f"http://127.0.0.1:{port}"
    elif deployment == "onsite_server":
        cfg.listen_host = "0.0.0.0"
        cfg.console_url = f"http://127.0.0.1:{port}"
    else:
        cfg.listen_host = ""
        cfg.listen_port = 0
        cfg.console_url = _check_url(console_url)
        if not enrollment_token.strip():
            raise SetupError("Joining a console needs the enrollment token from that console.")
        cfg.enrollment_token = enrollment_token.strip()
    return cfg
