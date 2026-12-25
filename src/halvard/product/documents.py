"""Brochure and security whitepaper. Both are generated from the same facts as the console."""
from __future__ import annotations

from pathlib import Path

from halvard import __version__
from halvard.product.deploy import LABELS, LIMITS, MODULES, SUMMARIES
from halvard.product.install import repo_root

_LOGO = repo_root() / "assets" / "logo"
_MARK = _LOGO / "halvard-mark-v2.svg"
_MARK_LIGHT = _LOGO / "halvard-mark-light.svg"


def _logo(instance: str, px: int, variant: str = "dark") -> str:
    """The Sentinel Monolith mark, with a unique title id so several marks can sit on one page."""
    raw = (_MARK_LIGHT if variant == "light" else _MARK).read_text(encoding="utf-8")
    raw = raw.replace('aria-labelledby="t"', f'aria-labelledby="t-{instance}"')
    raw = raw.replace('id="t"', f'id="t-{instance}"')
    return raw.replace("<svg ", f'<svg class="logo" width="{px}" height="{px}" ', 1)

CSS = """
body { margin:0; color:#0F172A; background:#f8fafc; font:17px/1.5 "Segoe UI", "Helvetica Neue", sans-serif; }
header { background:#0A101D; color:#FFFFFF; padding:28px 8vw 24px; }
header .brandline { display:flex; gap:16px; align-items:center; }
header .mark { color:#0EA5E9; letter-spacing:.18em; font-size:13px; }
h1 { font-weight:650; letter-spacing:.04em; margin:8px 0; }
header p { max-width:40rem; color:#E2E8F0; }
main { max-width:46rem; margin:0 auto; padding:28px 20px 64px; }
h2 { margin-top:2rem; }
.card, .limit { background:#fff; border:1px solid #d5dee3; border-radius:10px; padding:14px 16px; margin:10px 0; }
.limit { border-left:4px solid #0EA5E9; }
table { width:100%; border-collapse:collapse; background:#fff; }
td, th { text-align:left; vertical-align:top; padding:8px 10px; border-bottom:1px solid #e4ebef; }
footer { color:#5c6b76; font-size:14px; margin-top:2rem; }
@media print { body { background:#fff; } header, .logo { -webkit-print-color-adjust:exact; print-color-adjust:exact; } }
"""


def _shell(title: str, kicker: str, lede: str, body: str) -> str:
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>{CSS}</style></head><body>
<header><div class="brandline">{_logo("paper", 84)}<div>
<div class="mark">HALVARD · CORPORATE ASSURANCE</div>
<h1>{title}</h1><p>{lede}</p></div></div></header>
<main><p>{kicker} · version {__version__}</p>
{body}
<footer>Halvard {__version__}. Alpha Web Innovations Pvt. Ltd. Prototype build. Not a certification, not a signed release, and not a statement that the product is ready to ship.</footer>
</main></body></html>"""


FEATURE_LINES = {
    "Ward": ("Stop harm on the computer", "Bad behavior is stopped on the device, from a policy that is already there. The stop does not wait for a console."),
    "Relay": ("Contain, then bring the work back", "One action can isolate a computer, lock the account, and restore files from Halvard's own record of what changed."),
    "Ledger": ("Proof without the documents", "Detections, approvals, and actions are sealed. An auditor can see that a control worked without receiving employee files."),
    "Signet": ("Accounts and the paths in", "Stolen sessions, standing privilege, and service accounts are part of the same case as the computer."),
    "Courier": ("Mail in the same case", "A harmful attachment is tied to the mailbox and the laptop that opened it, and pulled back where it is still untouched."),
    "Atlas": ("Cloud left open", "A bucket or workload exposed to the internet is named, ranked, and closed again where you have allowed that."),
    "Vaultline": ("Data walking out", "Labelled data, such as card numbers, is stopped on USB, mail, and upload, including while the laptop is offline."),
    "Glass": ("What to fix first", "Open exposure is ranked in plain language, with a temporary block when the patch is not ready."),
    "Lumen": ("AI tools and agents", "See which AI tools are in use, what data may reach them, and when an agent has to be stopped."),
    "Hearth": ("Tripwires you choose", "Files nobody has a reason to touch. On Windows, Guard freezes a program when it changes one."),
    "Harbor": ("Machines you did not enroll", "An unknown device on the network is reported with the reason, not hidden as a quiet gap."),
    "Keeper": ("Help, inside a written limit", "A crew that works for you may do only what your authority list allows. Everything else waits for a person."),
}


def render_brochure() -> str:
    features = "".join(
        f"<article class='feat'><span>{name}</span><h3>{FEATURE_LINES[name][0]}</h3><p>{FEATURE_LINES[name][1]}</p></article>"
        for name, _ in MODULES
    )
    places = "".join(f"<article class='place'><h3>{LABELS[k]}</h3><p>{SUMMARIES[k]}</p></article>" for k in LABELS)
    limits = "".join(f"<li>{x}</li>" for x in LIMITS)
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Halvard product brochure</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
@page {{ size: A4; margin: 12mm; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; color: #14202b; background: #e7eef1; font: 15px/1.45 "Segoe UI", "Helvetica Neue", sans-serif; }}
.sheet {{ width: 186mm; margin: 0 auto 10mm; background: #fff; }}
.cover {{ background: #0A101D; color: #FFFFFF; padding: 16mm 14mm 14mm; min-height: 250mm; }}
.brand {{ display: flex; gap: 8mm; align-items: center; }}
.runhead {{ display: flex; align-items: center; gap: 3mm; color: #0284C7; font-size: 12px; letter-spacing: .16em; margin-bottom: 4mm; }}
.kicker {{ color: #0EA5E9; letter-spacing: .22em; font-size: 12px; margin: 0; }}
.cover h1 {{ font-size: 64px; letter-spacing: .08em; margin: 18mm 0 4mm; font-weight: 700; }}
.rule {{ width: 42mm; height: 4px; background: #0EA5E9; border: 0; margin: 0 0 8mm; }}
.tag {{ font-size: 18px; letter-spacing: .14em; color: #0EA5E9; margin: 0 0 14mm; }}
.lede {{ font-size: 22px; line-height: 1.35; max-width: 34rem; margin: 0; }}
.cover ul {{ margin: 16mm 0 0; padding: 0; list-style: none; }}
.cover li {{ border-top: 1px solid rgba(14,165,233,.35); padding: 4mm 0; font-size: 16px; }}
.page {{ padding: 12mm 0 4mm; page-break-before: always; }}
h2 {{ font-size: 26px; margin: 0 0 4mm; }}
.intro {{ font-size: 17px; max-width: 42rem; }}
.outcomes {{ display: grid; grid-template-columns: 1fr 1fr; gap: 4mm; margin-top: 6mm; }}
.outcomes article, .feat, .place {{ border: 1px solid #d5dee3; border-radius: 8px; padding: 4mm; background: #fff; }}
.outcomes strong {{ display: block; color: #0284C7; margin-bottom: 1mm; }}
.grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 3.5mm; }}
.feat span {{ color: #0284C7; font-size: 11px; letter-spacing: .12em; text-transform: uppercase; }}
.feat h3, .place h3 {{ margin: 1mm 0; font-size: 16px; }}
.feat p, .place p, td, th {{ font-size: 13px; }}
.feat p, .place p {{ margin: 0; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 4mm; }}
th {{ text-align: left; background: #0A101D; color: #FFFFFF; padding: 2.5mm; }}
td {{ vertical-align: top; padding: 2.5mm; border-bottom: 1px solid #e4ebef; }}
.unique {{ display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 3mm; margin: 4mm 0 2mm; }}
.unique article {{ background: #f0f9ff; border-top: 4px solid #0EA5E9; padding: 3mm; }}
.unique strong {{ display: block; margin-bottom: 1mm; }}
.note {{ font-size: 13px; color: #3d4d58; }}
.limits {{ font-size: 12px; }}
footer {{ margin-top: 6mm; color: #5c6b76; font-size: 12px; }}
@media print {{
  body {{ background: #fff; }}
  .cover, th, .logo {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
}}
</style></head><body>
<section class="sheet cover">
<div class="brand">{_logo("cover", 156)}<div>
<p class="kicker">CORPORATE ASSURANCE</p>
<h1>HALVARD</h1>
<hr class="rule">
<p class="tag">HOLD THE LINE</p>
</div></div>
<p class="lede">One product for the computers, the accounts, the data, and the proof. Stop the harm, keep it small, bring the work back, and show an auditor what happened.</p>
<ul>
<li>Stops harm on the computer, including when the network is down.</li>
<li>One action can contain a laptop, an account, and a mailbox together.</li>
<li>The record proves the control. It does not hand over employee documents.</li>
<li>Runs standalone, as your onsite console, or joined to a console you choose.</li>
</ul>
</section>
<section class="sheet page">
<div class="runhead">{_logo("p2", 28, "light")}<span>HALVARD</span></div>
<h2>The product</h2>
<p class="intro">Halvard is the assurance fabric for a company that runs on laptops, servers, email, cloud accounts, and people's logins. Endpoint tools stop a process. Halvard is built to stop the harm, limit how far it spreads, restore the work, and leave a record a board, an insurer, or an auditor can use.</p>
<p class="intro">A company with one IT person and a company with a security team use the same product. The difference is how much of it you turn on, and where the console sits.</p>
<div class="outcomes">
<article><strong>Shrink what can be hit</strong> Show what you have, what is exposed, and what to fix first.</article>
<article><strong>Stop active harm</strong> Ward on each computer blocks bad behavior. It keeps working with no internet.</article>
<article><strong>Limit the blast</strong> Isolate the laptop, lock the account, and pull the same mail from every inbox.</article>
<article><strong>Bring the work back</strong> Restore from Halvard's own journal. Attackers delete Windows shadow copies first.</article>
<article><strong>Prove it</strong> Ledger answers: are we covered, what is open, what did we stop, what can we hand over?</article>
<article><strong>Stay inside a written rule</strong> Every automatic action names who did it, why, how far it reached, who approved it, and how to undo it.</article>
</div>
</section>
<section class="sheet page">
<div class="runhead">{_logo("p3", 28, "light")}<span>HALVARD</span></div>
<h2>Key features</h2>
<p class="intro">Twelve capabilities, one product. You do not buy a separate tool for the endpoint, the mailbox, the cloud account, the data, and the audit pack.</p>
<div class="grid">{features}</div>
</section>
<section class="sheet page">
<div class="runhead">{_logo("p4", 28, "light")}<span>HALVARD</span></div>
<h2>What makes Halvard different</h2>
<p class="intro">CrowdStrike, SentinelOne, and Microsoft Defender are the products buyers compare. Each is strong at something else. Halvard is built for a different job: hold the line on the device, then prove it, on a console you can keep yourself.</p>
<div class="unique">
<article><strong>The device does not wait</strong> Prevention runs from the policy on the computer. A console outage does not switch protection off.</article>
<article><strong>Proof, not a screenshot</strong> Competitors report. Halvard's Ledger is a sealed record of the control, with employee documents left out of the export.</article>
<article><strong>Your console, or none</strong> Standalone on this computer, an onsite console, or join a cloud console. Private deployment is a placement, not a special project.</article>
</div>
<table>
<tr><th></th><th>Where they lead</th><th>Where Halvard is different</th></tr>
<tr><td>CrowdStrike</td><td>Threat intelligence and hunting, operated from their cloud.</td><td>The computer still stops harm when that cloud cannot be reached. The evidence stays in your Ledger, not only on a vendor dashboard.</td></tr>
<tr><td>SentinelOne</td><td>Autonomous response, and rollback that works offline.</td><td>Response follows a written authority rule: a preview, an approval when one is required, and a way to undo. Restore is designed from Halvard's journal, not from shadow copies.</td></tr>
<tr><td>Microsoft Defender</td><td>Already included with a Microsoft 365 licence.</td><td>One fabric for a company that wants the console on its own server, a written limit on any outside crew, and evidence an auditor can check.</td></tr>
</table>
<p class="note">Halvard does not claim CrowdStrike's intelligence library, SentinelOne's shipped rollback, or Defender's place inside a Microsoft licence. The difference is one product that stops, contains, restores, and proves, and that you can run without renting the vendor's operations cloud.</p>
</section>
<section class="sheet page">
<div class="runhead">{_logo("p5", 28, "light")}<span>HALVARD</span></div>
<h2>Where you run it</h2>
<p class="intro">The same setup, HalvardSetup.exe, asks which placement this computer is. A PC and a server use the same choices.</p>
<div class="grid">{places}</div>
<h2>This edition</h2>
<p class="note">Version {__version__}. On Windows, Halvard Guard is the resident sensor: tripwires and a freeze when a program starts overwriting documents in bulk. Identity, mail, cloud, and the other engines above are in this product and covered by tests. This edition does not yet connect them to a live directory, mailbox, or cloud account. The security whitepaper is the longer account. Read the limits before a pilot.</p>
<ul class="limits">{limits}</ul>
<footer>Halvard {__version__}. Alpha Web Innovations Pvt. Ltd. Product brochure. Prototype build. Not a certification, not a signed release, and not a statement that the product is ready to ship.</footer>
</section>
</body></html>"""


def render_whitepaper() -> str:
    limits = "".join(f"<li>{x}</li>" for x in LIMITS)
    body = f"""
<h2>1. What this paper is</h2>
<p>This is the security description of Halvard {__version__}, the build a person installs with HalvardSetup.exe. It covers the Windows guard, the console, and the reference engines that ship in the same tree. It is not a certification report, a penetration-test report, or a claim that the product is ready to ship.</p>
<h2>2. The pieces</h2>
<p>Module names in this product: {", ".join(n for n, _ in MODULES)}.</p>
<table>
<tr><th>Piece</th><th>Where it runs</th><th>What it is allowed to do</th></tr>
<tr><td>Halvard Guard</td><td>Windows service on the PC or server</td><td>Watch configured tripwire files through ETW and freeze the writing program. It sees the write after it has happened.</td></tr>
<tr><td>Console</td><td>This computer (standalone or onsite) or a console you join</td><td>Show guard alerts, enroll other computers, and store an enrollment token and device secrets on disk.</td></tr>
<tr><td>Reference engines</td><td>Same source tree, exercised by the test suite</td><td>Decide identity, mail, cloud, data-loss, exposure, AI, and multi-tenant cases against labelled models. They do not call your live systems in this build.</td></tr>
<tr><td>Ledger</td><td>On the device and in the reference control plane</td><td>Append a hash-chained record. The seal in this build is HMAC, not a customer-managed key.</td></tr>
</table>
<h2>3. Deployment</h2>
{"".join(f"<p><strong>{LABELS[k]}.</strong> {SUMMARIES[k]}</p>" for k in LABELS)}
<p><strong>Standalone.</strong> The console listens only on 127.0.0.1. Nothing in this mode is sent to another machine.</p>
<p><strong>Onsite console.</strong> The console listens on the network so other computers can enroll. The operator opens it with an admin token. Traffic is HTTP. Put it on a trusted network or behind TLS you terminate yourself.</p>
<p><strong>Join onsite / join cloud.</strong> The endpoint stores the console address and the enrollment token and sends heartbeats there. "Cloud" in this build means a console you reach over the network. Halvard does not operate a hosted console for you in this build.</p>
<p>Offline prevention stays on the computer. A missing console does not switch the guard off.</p>
<h2>4. What the guard will and will not stop</h2>
<p>Stage A reads ETW after the filesystem has accepted the write. The service can freeze the process that touched a tripwire or that crossed the bulk-encryption rule. It cannot roll the file bytes back, because that needs a minifilter driver and that driver is not in this build. A file the guard has never seen gives no "signature destroyed" signal. The rule fires at 8 distinct files inside 30 seconds. Default antivirus trust is the image path under a Defender folder. A name the owner types in --trust is still trusted in any folder. A reused process number is told apart by the process start time.</p>
<h2>5. Console trust</h2>
<p>Enrollment requires the token created at setup. After that, the console stores a per-device secret and later heartbeats must present it. Comparison is constant-time. The standalone console accepts the local user on loopback and does not ask for the admin token. A console bound to the network refuses the dashboard until the admin token is posted, and then keeps it in an HttpOnly cookie. Device secrets and tokens are files in the data folder of the account that installed Halvard. Protect that folder as you would a password.</p>
<p>The console does not receive document contents, keystrokes, webcam, or microphone audio. Guard alerts carry the process, the operation, and the path the service already wrote to its log.</p>
<p>Once a day, once a week, and once a month the console writes a report of attacks the guard stopped and attacks it saw but did not stop. The report stays on this computer and is shown under Attack reports. It is mailed or posted to a webhook only when those addresses are filled in. Log lines that have no clock are left out of the totals.</p>
<h2>6. Limits</h2>
<div class="limit"><ul>{limits}</ul></div>
<h2>7. What has been tested, and what has not</h2>
<p>This {__version__} tree is the Standalone Windows Stage A release-candidate line. The Python suite and the Rust unit tests are the proof for this build; the exact counts are in CHANGELOG.md. On this product line the owner has watched ETW write, delete, rename, and a bulk burst freeze a fake attacker, and has installed, started, killed, restarted, stopped, and removed the service. MSI smoke and a reboot start were also recorded on the 0.9.9 lab PC. The console can store SMTP and webhook report settings. The Windows service is built with the MSVC toolchain. The installer carries the Alpha Web Innovations Pvt. Ltd. licence. Not yet done: finishing the 30-day soak on the two lab PCs, and code signing. This whitepaper does not turn those gaps into a pass.</p>
<h2>8. Still open</h2>
<p>v1.0 is Standalone Windows Stage A: ETW, tripwires, the console, and automated reports. The Windows kernel minifilter is deferred to v2.0. Still open before anyone could treat a later build as a finished endpoint: complete the 30-day soak on the two lab PCs, and code signing. A trademark search on the name Halvard is still open. None of those are done by installing this EXE. Halvard is not ready to ship.</p>
"""
    return _shell("Halvard security whitepaper", "Security whitepaper", "How this build is put together, what it will stop, and what it will not claim.", body)


def write_documents(folder: Path | None = None) -> Path:
    folder = Path(folder) if folder else Path(__file__).resolve().parents[3] / "publish"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "Halvard-Brochure.html").write_text(render_brochure(), encoding="utf-8")
    (folder / "Halvard-Security-Whitepaper.html").write_text(render_whitepaper(), encoding="utf-8")
    return folder


if __name__ == "__main__":
    print(write_documents())
