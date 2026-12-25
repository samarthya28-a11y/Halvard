# Halvard handoff (read first; update after every key request)

**State 2026-12-25: Step 2 v1.0 RC work at 0.12.0 on branch `cursor/step2-v1-rc-c431` (from consolidated `main` 0.11.0).** Python 667 OK (8 skipped); Rust on Linux 30 passed. Python/Rust/`Cargo.lock`/`CHANGELOG.md` versions are 0.12.0. Full picture: `docs/29-product-handoff.md`. Rules: `CLAUDE.md`. Never call Halvard ready to ship. Code signing and the 30-day soak are still open.

**Owner lock 2026-12-25:** ship Standalone Windows Stage A (ETW + Tripwires + Console + Automated Reports) as v1.0. Defer Stage B Windows Kernel Minifilter to v2.0.

## What exists
Python reference (Phases 1 to 8) with assurance slices 1–7 and review-batch 2–3. Rust Windows client `native/halvard-svc`. WiX MSI with the Alpha Web Innovations Pvt. Ltd. EULA. `HalvardSetup.exe` + product console. Attack reports with a Console **Reports / Alert Delivery** form (webhook + SMTP). Soak Status panel and `soak-report` CLI. Brochure and whitepaper in `publish/`. CI: `python-linux`, `python-windows`, `rust-linux`, `rust-windows` (MSVC).

Verified live by the owner on the lab PC at 0.9.9: ETW write/delete/rename/burst, service lifecycle, MSI smoke, reboot. NOT verified on this 0.12.0 tree: rebuild of the setup EXE on the owner's laptop, wizard/EULA visuals on screen, completion of the 30-day soak, signing.

## Step 2 changes
1. Console form for SMTP/webhook report delivery, masked secrets, Send Test Report.
2. MSVC (`x86_64-pc-windows-msvc`) release build; GNU/MinGW/`dlltool` are not required.
3. Real EULA and legal metadata for Alpha Web Innovations Pvt. Ltd.
4. 30-day lab soak tracker and Markdown/JSON export.

## Next milestones for v1.0
1. Owner rebuild on the Windows laptop (commands below) and confirm the console form, EULA, and MSVC `halvard-svc.exe`.
2. Start/continue the 30-day soak on the two lab PCs; export `soak-report` regularly.
3. Code signing.

Still open, not v1.0: Stage B minifilter (v2.0), live directory/mail/cloud connectors, outside log witness, trademark search, pricing.

## Owner Windows laptop
```
git fetch origin
git checkout cursor/step2-v1-rc-c431
py -W ignore -m unittest discover -s tests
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
Needs Visual Studio Build Tools (MSVC) and `rustup default stable-x86_64-pc-windows-msvc`. Do not use the GNU toolchain for the release EXE.

## Advisories
Private/on-prem deployment remains the first commercial path (docs/24). Do not sell before trademark check, signed licence, and a finished soak. Competitors still lead on cloud intel (CrowdStrike), shipped offline rollback (SentinelOne), and inbox bundling (Defender); Halvard's difference is on-device stop + sealed proof + a console the customer can keep. Legal entity for this build: Alpha Web Innovations Pvt. Ltd.

## Gotchas
Never run `tools/run_acceptance*.py` on Windows. Mutation harness is slow on Windows (`HALVARD_MUT_WORKERS=1`). The console binds to loopback in standalone mode. Reports stay on the PC unless SMTP or a webhook is filled in. Saved SMTP passwords and webhook secrets live in `halvard.json`; the console masks them and does not log them.
