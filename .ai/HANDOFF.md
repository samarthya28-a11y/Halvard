# Halvard handoff (read first; update after every key request)

**State 2026-12-25: v0.12.1 on branch `cursor/sentinel-monolith-brand-942f` (from `main` 0.12.0).** Sentinel Monolith is the locked brand mark. Python/Rust/`Cargo.lock`/`CHANGELOG.md` versions are 0.12.1. Full picture: `docs/29-product-handoff.md`. Rules: `CLAUDE.md`. Never call Halvard ready to ship. Code signing and the 30-day soak are still open.

**Owner lock 2026-12-25:** ship Standalone Windows Stage A (ETW + Tripwires + Console + Automated Reports) as v1.0. Defer Stage B Windows Kernel Minifilter to v2.0. Brand lock: Concept 2 — Sentinel Monolith.

## What exists
Python reference (Phases 1 to 8) with assurance slices 1–7 and review-batch 2–3. Rust Windows client `native/halvard-svc`. WiX MSI with the Alpha Web Innovations Pvt. Ltd. EULA and Sentinel Monolith installer art. `HalvardSetup.exe` + product console. Attack reports with a Console **Reports / Alert Delivery** form (webhook + SMTP). Soak Status panel and `soak-report` CLI. Brochure and whitepaper in `publish/`. CI: `python-linux`, `python-windows`, `rust-linux`, `rust-windows` (MSVC), plus `windows-release-artifacts` which uploads the unsigned MSI and `HalvardSetup.exe`.

Verified live by the owner on the lab PC at 0.9.9: ETW write/delete/rename/burst, service lifecycle, MSI smoke, reboot. NOT verified on this 0.12.1 tree: rebuild of the setup EXE on the owner's laptop, wizard/EULA/brand visuals on screen, completion of the 30-day soak, signing.

## 0.12.1 changes
1. Sentinel Monolith logo across `assets/logo/`, installer art, console, wizard, brochure, and whitepaper.
2. `tools/make_brand_art.py` regenerates the vectors and rasters; `tools/make_installer_art.ps1` calls it when Python/Pillow are present.
3. GitHub workflow `.github/workflows/windows-release-artifacts.yml` builds WiX 5.0.2 `Halvard-0.12.1.msi` + self-contained `HalvardSetup.exe` on `windows-latest`, smoke-installs the MSI with default `C:\HalvardPilot` tripwires, and uploads them as **unsigned lab-soak RC** artifacts (PRs, `main`, `workflow_dispatch`, `v*` tags). Not a shippable release.
4. Bare double-click of `HalvardSetup.exe` or the MSI uses `C:\HalvardPilot` (created if missing), installs and starts `HalvardGuard`, places tripwires, and the setup EXE opens the local console.

## Next milestones for v1.0
1. Merge the 0.12.1 PR after CI, including the Windows installer artifact job, is green.
2. Owner double-click `HalvardSetup.exe` from the GitHub artifact on a Windows 10/11 lab PC and confirm UAC, `C:\HalvardPilot` tripwires, `HalvardGuard` running, and the console opening. Also confirm EULA, Sentinel Monolith wizard art, and MSVC `halvard-svc.exe`.
3. Start/continue the 30-day soak on the two lab PCs; export `soak-report` regularly.
4. Code signing.

Still open, not v1.0: Stage B minifilter (v2.0), live directory/mail/cloud connectors, outside log witness, trademark search, pricing.

## Owner Windows laptop
```
git fetch origin
git checkout cursor/sentinel-monolith-brand-942f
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
Needs Visual Studio Build Tools (MSVC) and `rustup default stable-x86_64-pc-windows-msvc`. Do not use the GNU toolchain for the release EXE. GitHub `windows-release-artifacts` is the CI path for the unsigned MSI and setup EXE.

## Advisories
Private/on-prem deployment remains the first commercial path (docs/24). Do not sell before trademark check, signed licence, and a finished soak. Competitors still lead on cloud intel (CrowdStrike), shipped offline rollback (SentinelOne), and inbox bundling (Defender); Halvard's difference is on-device stop + sealed proof + a console the customer can keep. Legal entity for this build: Alpha Web Innovations Pvt. Ltd. GitHub installer artifacts are unsigned lab-soak RC files, not a customer release.

## Gotchas
Never run `tools/run_acceptance*.py` on Windows. Mutation harness is slow on Windows (`HALVARD_MUT_WORKERS=1`). The console binds to loopback in standalone mode. Reports stay on the PC unless SMTP or a webhook is filled in. Saved SMTP passwords and webhook secrets live in `halvard.json`; the console masks them and does not log them. Do not treat uploaded MSI/setup artifacts as signed or ready to ship.
