# Halvard handoff (read first; update after every key request)

**State 2026-12-25: unified consolidation at 0.11.0 on branch `cursor/halvard-v1-consolidation-d83d` (PR #3 into `main`).** `reconcile/pr2-and-review` (v0.10.11) and `wip/local-v0.9.9-installer` (`a989567`) are both merged. Python 657 OK (8 skipped); root fanotify 10 OK; Rust on Linux 30 passed; Windows `cargo test` passed on GitHub. CI follow-up: skip Linux `os.pread` exec-hook tests on Windows, and hash a copied Python interpreter rather than a renamed `sleep` (uutils coreutils). Python/Rust/`CHANGELOG.md` versions are 0.11.0. Full picture: `docs/29-product-handoff.md`. Rules: `CLAUDE.md`. Never call Halvard ready to ship.

**Owner lock 2026-12-25:** ship Standalone Windows Stage A (ETW + Tripwires + Console + Automated Reports) as v1.0. Defer Stage B Windows Kernel Minifilter to v2.0.

## What exists
Python reference (Phases 1 to 8) with assurance slices 1–7 and review-batch 2–3 (classifier/PDF/Office, Keeper, audit privacy). Journal restore retries a locked file and lists every rollback path. Rust Windows client `native/halvard-svc`: ETW guard, tripwires, burst detector, trust by image path, pid reuse by start time, rename-by-stem, overwrite-as-new-file counting, UTC alert timestamps. WiX MSI. `HalvardSetup.exe` + product console (`src/halvard/product/`), attack reports, brochure and whitepaper in `publish/`. CI workflows are in `.github/workflows/`.

Verified live by the owner on the lab PC at 0.9.9: ETW write/delete/rename/burst, service lifecycle, MSI smoke, reboot. NOT verified on this 0.11.0 tree: rebuild of the setup EXE, wizard visuals on screen, 30-day soak, signing.

## Next milestones for v1.0 RC
1. Console GUI for SMTP/Webhook report configuration (today those fields live in `halvard.json`).
2. MSVC release build of `halvard-svc`.
3. Real licence / EULA text (WiX `license.rtf` is still a placeholder).
4. 30-day soak on the two lab PCs.
5. Code signing.

Still open, not v1.0: Stage B minifilter (v2.0), live directory/mail/cloud connectors, outside log witness, trademark search, legal entity, pricing.

## Advisories
Private/on-prem deployment remains the first commercial path (docs/24). Do not sell before a legal entity, trademark check, and signed licence. Competitors still lead on cloud intel (CrowdStrike), shipped offline rollback (SentinelOne), and inbox bundling (Defender); Halvard's difference is on-device stop + sealed proof + a console the customer can keep.

## Gotchas
Never run `tools/run_acceptance*.py` on Windows. Mutation harness is slow on Windows (`HALVARD_MUT_WORKERS=1`). The console binds to loopback in standalone mode. Reports stay on the PC unless SMTP or a webhook is filled in.
