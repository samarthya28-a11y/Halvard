# Halvard handoff (read first; update after every key request)

**State 2026-12-26: v0.12.3 on branch `cursor/tray-open-console-8516` (from `main` 0.12.2).** Sentinel Monolith is the locked brand mark. Python/Rust/`Cargo.lock`/`CHANGELOG.md` versions are 0.12.3. Full picture: `docs/29-product-handoff.md`. Rules: `CLAUDE.md`. Never call Halvard ready to ship. Code signing and the 30-day soak are still open.

**Owner lock 2026-12-25:** ship Standalone Windows Stage A (ETW + Tripwires + Console + Automated Reports) as v1.0. Defer Stage B Windows Kernel Minifilter to v2.0. Brand lock: Concept 2 — Sentinel Monolith.

## What exists
Python reference (Phases 1 to 8) with assurance slices 1–7 and review-batch 2–3. Rust Windows client `native/halvard-svc` (`halvard-svc.exe` + `halvard-tray.exe`). WiX MSI with the Alpha Web Innovations Pvt. Ltd. EULA and Sentinel Monolith installer art. `HalvardSetup.exe` + product console. Attack reports with a Console **Reports / Alert Delivery** form (webhook + SMTP). Soak Status panel and `soak-report` CLI. Brochure and whitepaper in `publish/`. CI: `python-linux`, `python-windows`, `rust-linux`, `rust-windows` (MSVC), plus `windows-release-artifacts` which uploads the unsigned MSI and `HalvardSetup.exe`.

Verified live by the owner: 0.9.9 ETW/service/MSI/reboot; 0.12.1 `HalvardSetup.exe`; 0.12.2 tray icon and menu on the Windows laptop. Owner reported **Open Halvard Console** showed nothing. NOT verified on this 0.12.3 tree: the tray console open on that laptop, completion of the 30-day soak, signing.

## 0.12.3 changes
1. Tray **Open Halvard Console** and double-click start the local console if needed, wait until it listens, then open the browser. A warning pop-up appears if setup, config, or the browser launch fails.
2. `HalvardSetup.exe` is no longer `--uac-admin`, so opening the console does not need Administrator. Setup and uninstall still elevate. A second console start reuses the running page. On Windows a second bind can succeed, so the console checks whether the port is already listening before it starts.
3. **Open Guard Log** opens `guard.log` in Notepad. A PDF reader associated with `.log` cannot read that text file. If the log is not there yet, the Halvard folder opens and a pop-up says so.

## Next milestones for v1.0
1. Merge the 0.12.3 PR after CI, including `windows-release-artifacts`, is green.
2. Owner install the new unsigned `HalvardSetup.exe`, then from the tray: Open Halvard Console, Send Test Alert Pop-up, Open Guard Log, and a real freeze/tamper pop-up.
3. Start/continue the 30-day soak on the two lab PCs; export `soak-report` regularly.
4. Code signing.

Still open, not v1.0: Stage B minifilter (v2.0), live directory/mail/cloud connectors, outside log witness, trademark search, pricing.

## Owner Windows laptop
```
git fetch origin
git checkout cursor/tray-open-console-8516
py -W ignore -m unittest discover -s tests
cd native\halvard-svc
rustc -vV
cargo test --target x86_64-pc-windows-msvc
cargo build --release --target x86_64-pc-windows-msvc
cd ..\..
powershell -File tools\build_msi.ps1
powershell -File tools\build_setup.ps1
```
Needs Visual Studio Build Tools (MSVC) and `rustup default stable-x86_64-pc-windows-msvc`. After install, right-click the tray and use **Open Halvard Console**. The console page should appear in the browser.

## OneDrive check (2026-12-27)
Owner asked whether Halvard freezing OneDrive is legitimate. Code review, no laptop `guard.log` in this session: OneDrive is not on the default trust list and is not a never-freeze system process. A write, delete, or rename of a tripwire by `OneDrive.exe` freezes it. Reads do not. Default decoys live in `C:\HalvardPilot`, which OneDrive does not sync unless that folder was added. A freeze is a false positive against a needed sync client when OneDrive rewrites a decoy, especially if decoys sit in a OneDrive-backed Documents folder. Confirm from `C:\ProgramData\Halvard\guard.log`: process, path, and reason. Do not trust a bare `OneDrive.exe` name; a copy in Downloads would then be trusted too. On the owner's laptop, tray **Open Guard Log** launched Adobe Acrobat, which refused `guard.log` because `.log` is associated with Acrobat. Open it with `notepad C:\ProgramData\Halvard\guard.log` until the Notepad fix is installed.

## Advisories
Private/on-prem deployment remains the first commercial path (docs/24). Do not sell before trademark check, signed licence, and a finished soak. Competitors still lead on cloud intel (CrowdStrike), shipped offline rollback (SentinelOne), and inbox bundling (Defender); Halvard's difference is on-device stop + sealed proof + a console the customer can keep. Legal entity for this build: Alpha Web Innovations Pvt. Ltd. GitHub installer artifacts are unsigned lab-soak RC files, not a customer release.

## Gotchas
Never run `tools/run_acceptance*.py` on Windows. Mutation harness is slow on Windows (`HALVARD_MUT_WORKERS=1`). The console binds to loopback in standalone mode. Reports stay on the PC unless SMTP or a webhook is filled in. Saved SMTP passwords and webhook secrets live in `halvard.json`; the console masks them and does not log them. **Exit Tray Monitor** leaves `HalvardGuard` running. An already-installed 0.12.2 `HalvardSetup.exe` still asks for Administrator when the tray starts the console; installing 0.12.3 replaces that setup EXE.
