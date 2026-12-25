# Halvard handoff (read first; update after every key request)

**State 2026-12-25: v0.12.2 on branch `cursor/halvard-tray-alerts-8516` (from `main` 0.12.1).** Sentinel Monolith is the locked brand mark. Python/Rust/`Cargo.lock`/`CHANGELOG.md` versions are 0.12.2. Full picture: `docs/29-product-handoff.md`. Rules: `CLAUDE.md`. Never call Halvard ready to ship. Code signing and the 30-day soak are still open.

**Owner lock 2026-12-25:** ship Standalone Windows Stage A (ETW + Tripwires + Console + Automated Reports) as v1.0. Defer Stage B Windows Kernel Minifilter to v2.0. Brand lock: Concept 2 — Sentinel Monolith.

## What exists
Python reference (Phases 1 to 8) with assurance slices 1–7 and review-batch 2–3. Rust Windows client `native/halvard-svc` (`halvard-svc.exe` + `halvard-tray.exe`). WiX MSI with the Alpha Web Innovations Pvt. Ltd. EULA and Sentinel Monolith installer art. `HalvardSetup.exe` + product console. Attack reports with a Console **Reports / Alert Delivery** form (webhook + SMTP). Soak Status panel and `soak-report` CLI. Brochure and whitepaper in `publish/`. CI: `python-linux`, `python-windows`, `rust-linux`, `rust-windows` (MSVC), plus `windows-release-artifacts` which uploads the unsigned MSI and `HalvardSetup.exe`.

Verified live by the owner on the lab PC at 0.9.9: ETW write/delete/rename/burst, service lifecycle, MSI smoke, reboot. Owner has also run the 0.12.1 one-shot `HalvardSetup.exe` (`HalvardGuard` running, tripwires planted). NOT verified on this 0.12.2 tree: tray icon and toast pop-ups on the owner's laptop, wizard/EULA/brand visuals on screen, completion of the 30-day soak, signing.

## 0.12.2 changes
1. `halvard-tray.exe`: System Tray icon (Sentinel Monolith), Windows balloon/toast pop-ups when a process is frozen, when tamper is seen but not stopped, and when `HalvardGuard` stops or resumes.
2. Shared `tray_alerts` logic (log tail from EOF, classify, dedupe bursts, service transitions) is unit-tested on Linux and Windows.
3. MSI / setup install the tray, set `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\HalvardTray`, stop an old tray on upgrade/uninstall, and launch the tray after install. Right-click **Send Test Alert Pop-up** lets the owner confirm desktop alerts in one click.
4. Version 0.12.2. Still an unsigned lab-soak RC, not ready to ship.

## Next milestones for v1.0
1. Merge [PR #9](https://github.com/samarthya28-a11y/Halvard/pull/9). CI on `44c5ab2` is green, including `windows-release-artifacts`.
2. Owner double-click `HalvardSetup.exe` from the GitHub artifact on a Windows 10/11 lab PC and confirm UAC, `C:\HalvardPilot` tripwires, `HalvardGuard` running, the Sentinel Monolith tray icon, a test pop-up, and a real freeze/tamper pop-up. Also confirm EULA, wizard art, and MSVC `halvard-svc.exe`.
3. Start/continue the 30-day soak on the two lab PCs; export `soak-report` regularly.
4. Code signing.

Still open, not v1.0: Stage B minifilter (v2.0), live directory/mail/cloud connectors, outside log witness, trademark search, pricing.

## Owner Windows laptop
```
git fetch origin
git checkout cursor/halvard-tray-alerts-8516
py -W ignore -m unittest discover -s tests
python tools\make_brand_art.py
cd native\halvard-svc
rustc -vV
cargo test --target x86_64-pc-windows-msvc
cargo build --release --target x86_64-pc-windows-msvc
cd ..\..
powershell -File tools\build_msi.ps1
powershell -File tools\build_setup.ps1
$env:PYTHONPATH="src"
py -m halvard.product console --data <data-dir> --open
py -m halvard.product soak-report --data <data-dir>
```
Needs Visual Studio Build Tools (MSVC) and `rustup default stable-x86_64-pc-windows-msvc`. Do not use the GNU toolchain for the release EXE. GitHub `windows-release-artifacts` is the CI path for the unsigned MSI and setup EXE. After install, look for the Halvard tray icon and use **Send Test Alert Pop-up**.

## Advisories
Private/on-prem deployment remains the first commercial path (docs/24). Do not sell before trademark check, signed licence, and a finished soak. Competitors still lead on cloud intel (CrowdStrike), shipped offline rollback (SentinelOne), and inbox bundling (Defender); Halvard's difference is on-device stop + sealed proof + a console the customer can keep. Legal entity for this build: Alpha Web Innovations Pvt. Ltd. GitHub installer artifacts are unsigned lab-soak RC files, not a customer release. A tray pop-up is a local notice; it is not a SIEM and it does not replace the sealed log.

## Gotchas
Never run `tools/run_acceptance*.py` on Windows. Mutation harness is slow on Windows (`HALVARD_MUT_WORKERS=1`). The console binds to loopback in standalone mode. Reports stay on the PC unless SMTP or a webhook is filled in. Saved SMTP passwords and webhook secrets live in `halvard.json`; the console masks them and does not log them. Do not treat uploaded MSI/setup artifacts as signed or ready to ship. **Exit Tray Monitor** leaves `HalvardGuard` running.