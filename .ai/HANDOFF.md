# Halvard handoff (read first; update after every key request)

**State: consolidating `reconcile/pr2-and-review` (v0.10.11) onto `main` (v0.9.3).** Next: merge `wip/local-v0.9.9-installer` (`a989567`) and unify the version. Full picture: `docs/29-product-handoff.md`. Rules: `CLAUDE.md`. Never call Halvard ready to ship.

## What exists
Python reference (Phases 1 to 8) with assurance slices 1–7 and review-batch 2–3 fixes; `dist\halvard.exe`; sensor interface + golden fixtures; Rust Windows client `native/halvard-svc`; WiX MSI. Journal restore retry from 0.9.3 is kept together with the 0.10.x per-file rollback listing.

## Next
Merge the installer/console branch, resolve remaining Rust/docs conflicts, bump to 0.11.0, run tests, open the consolidation PR.
