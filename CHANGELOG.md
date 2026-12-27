# Changelog

## 0.12.3 - 2026-12-26
Tray **Open Halvard Console** now starts the console and opens the browser. This is not a shippable endpoint. Code signing and the 30-day soak are still open.
- The 0.12.2 tray launched `HalvardSetup.exe` with `CreateProcess`. That setup EXE required Administrator, so Windows refused the start and the tray returned without opening anything. The tray now uses `ShellExecute`, waits until the console is listening, then opens `http://127.0.0.1:<port>/`. If the console cannot start, a warning pop-up says why.
- Double-click and **Open Halvard Console** share that path. **Open Guard Log** opens `guard.log` in Notepad, because Windows may hand `.log` files to a PDF reader. If the log is not there yet, the Halvard folder opens and a pop-up says so. A second console start reuses the page that is already listening. A missing install is explained instead of dying silently.
- `HalvardSetup.exe` is no longer built with `--uac-admin`, so opening the console does not need Administrator. Setup and uninstall still ask for elevation. Join-console installs open the joined console address.
- Still open: finish the 30-day soak on the two lab PCs, and code signing. Stage B minifilter stays deferred to v2.0.
- Tests on this VM (Linux): Python 668, OK, 8 skipped. Rust on Linux: 44 passed.

## 0.12.2 - 2026-12-25
Windows tray monitor and desktop pop-up alerts for the unsigned lab-soak RC. This is not a shippable endpoint. Code signing and the 30-day soak are still open.
- New `halvard-tray.exe` (MSVC, no console window) sits in the notification area with the Sentinel Monolith icon. Tooltip and menu show **Halvard Guard — Protected** or **Service Stopped**. Right-click opens the console, sends a test pop-up, opens `C:\ProgramData\Halvard\guard.log`, or exits the tray only. Double-click opens the console. A named mutex keeps a single tray icon.
- The tray tails new `guard.log` lines from EOF (old lines do not pop on reboot), classifies frozen attacks as error pop-ups and unfrozen tamper as warnings, and polls `HalvardGuard` so a stop or resume shows once. Rapid bursts collapse to one readable alert.
- MSI and `HalvardSetup.exe` install `halvard-tray.exe` and `halvard.ico` into `C:\Program Files\Halvard\`, register `HKLM\...\Run\HalvardTray`, stop an old tray before upgrade or uninstall, and start the tray after install. GitHub `windows-release-artifacts` checks that the tray is inside the MSI and present after the smoke install.
- Still open: finish the 30-day soak on the two lab PCs, and code signing. Stage B minifilter stays deferred to v2.0.
- Tests on this VM (Linux): Python 667, OK, 8 skipped. Rust on Linux: 42 passed (12 tray alert tests added).

## 0.12.1 - 2026-12-25
Brand lock and unsigned Windows lab-soak RC packaging. This is not a shippable endpoint. Code signing and the 30-day soak are still open.
- Official mark is **Concept 2 — Sentinel Monolith**: Ice Cyan / Brushed Platinum hexagonal shield, geometric H, Obsidian Navy `#0A101D`. Tracked logo files in `assets/logo/` now use that mark, including `halvard-logo-light.svg` for white pages. `tools/make_brand_art.py` regenerates the vectors and rasters; `tools/make_installer_art.ps1` rebuilds `native/installer/art` (`halvard.ico` 16–256 px, 24-bit `banner.bmp` 493×58, `dialog.bmp` 493×312, and previews).
- Console, setup wizard, brochure, and security whitepaper use the Sentinel Monolith mark and the navy / ice-cyan palette. The brochure and whitepaper HTML in `publish/` are regenerated from `src/halvard/product/documents.py`.
- GitHub Actions workflow `windows-release-artifacts` builds the MSVC `halvard-svc.exe`, `Halvard-0.12.1.msi`, and `HalvardSetup.exe` on `windows-latest`, smoke-installs the MSI with the default tripwire folder, then uploads those unsigned lab-soak RC files plus SHA-256 checksums. The artifacts are labelled not ready to ship until code signing and the 30-day soak complete.
- Bare MSI and `HalvardSetup.exe` installs now use `C:\HalvardPilot` as the default tripwire folder and create it when it is missing. An empty `TRIPWIREDIRS` no longer depends on every user's Documents folder. `HalvardSetup.exe` is a self-contained one-file setup: it requests Administrator, bundles the MSVC `halvard-svc.exe` and the MSI, installs and starts `HalvardGuard`, places tripwires, and opens the local console in the browser.
- Still open: finish the 30-day soak on the two lab PCs, and code signing. Stage B minifilter stays deferred to v2.0.
- Tests on this VM (Linux): Python 667, OK, 8 skipped. Rust on Linux: 30 passed.

## 0.12.0 - 2026-12-25
Step 2, v1.0 release-candidate line for Standalone Windows Stage A. This is not a shippable endpoint. Code signing and the 30-day soak are still open.
- Console **Reports / Alert Delivery** form: webhook URL with optional auth header and secret, SMTP host/port/TLS or STARTTLS, username, password, From and To. Settings persist in `halvard.json`. The page masks saved secrets. **Send Test Report** uses the real webhook and mail path and reports validation or connection errors in plain language.
- `native/halvard-svc`, `tools/build_msi.ps1`, `tools/build_setup.ps1`, and GitHub `rust-windows` build with `x86_64-pc-windows-msvc`. Linux `cargo test` stays on the host toolchain. MinGW and `dlltool` are not required.
- WiX `license.rtf` is the Alpha Web Innovations Pvt. Ltd. EULA for evaluation, pilot, and licensed standalone Windows use. MSI manufacturer and console footer name the same company.
- Console Soak Status panel and `python -m halvard.product soak-report --data <dir>` read the guard log, service state, incident counts, recorded false positives, and days elapsed toward the 30-day pilot, and export Markdown and JSON.
- Still open: finish the 30-day soak on the two lab PCs, and code signing. Stage B minifilter stays deferred to v2.0.
- Tests on this VM (Linux): Python 667, OK, 8 skipped. Rust on Linux: 30 passed; `place`, `service_config`, and `suspend` compile to 0 tests off Windows. Windows `cargo test` and the MSVC release build run on GitHub `windows-latest`.

## 0.11.0 - 2026-12-25
Unified `main` with `reconcile/pr2-and-review` (v0.10.11) and `wip/local-v0.9.9-installer` (`a989567`). This is not a shippable endpoint.
- Kept the 0.10.11 assurance slices, review-batch classifier/PDF/Office reading, Keeper and audit privacy, Rust trust-by-path and pid reuse, mutation harness, and CI workflows.
- Kept the 0.9.3 journal restore retry for a file Windows is briefly holding, together with the per-file rollback listing from the recovery slice.
- Brought in HalvardSetup, the product console, attack reports, `tools/build_setup.ps1`, the brochure and whitepaper, and the Stage A ETW/guard/smoke fixes: rename-by-stem, overwrite-as-new-file counting, UTC alert timestamps, and the PowerShell `$Out` smoke-script fix.
- Owner lock for v1.0 (2026-12-25): ship Standalone Windows Stage A (ETW + Tripwires + Console + Automated Reports). Stage B Windows Kernel Minifilter is deferred to v2.0.
- Still open for a v1.0 release candidate: console GUI for SMTP/webhook report configuration, MSVC release build, real licence text, 30-day soak on the two lab PCs, and code signing.
- A rename that a sensor journals after the move no longer treats the new name as an overwritten destination. Rollback was putting the encrypted `.locked` file back beside the restored original.
- The Linux exec verdict record again names `platform`, which the privileged fanotify test reads.
- Tests on this consolidation VM (Linux): Python 657, OK, 8 skipped in the default discover run; the same fanotify module as root: 10 tests, OK. Rust on Linux: 30 passed (conformance 7, guard 11, guard_content 8, guard_identity 4); `place` tests need Windows absolute paths; `service_config` and `suspend` compile to 0 tests off Windows. CI still runs `cargo test` on Windows.
- CI follow-up: the two Linux exec-hook tests skip on Windows, where `os.pread` does not exist. The shared-hash test copies the Python interpreter, because a renamed `sleep` exits at once on uutils coreutils.

## 0.10.11 - 2026-11-11
Merged `claude/review-batch-2-3` onto `cursor/assurance-slices-0dae`. This is not a shippable endpoint.
- Kept the 0.10.10 rules where the two branches overlapped: unread files stay regulated, tripwire paths use the prefix check, and the audit split keeps harmless fields public.
- Brought across the review branch's PDF and nested Office reading and the Windows mutation harness. A text part inside an Office file is read. A part that contains a null byte is still unread, so a binary object is not mined for numbers.
- `claude/pr2-verify` was not merged.

## 0.10.10 - 2026-10-20
Follow-up on the holes still open in 0.10.9. **Built** in the Python reference. This is not a shippable endpoint. There is still no kernel driver and no customer KMS.
- A legal hold is stored in two sealed copies: beside the log, and under `.halvard-witness/`. Deleting one copy leaves the pin. Hold and release read those copies before they change the list, so a second log object that still has an older list cannot drop a holder the first object already recorded. Whether the log is pinned is computed from the holders. The attribute is still `_holders`. Deleting both copies lifts the pin. A remote hold service is not built.
- Repeating one coverage reason on one device keeps a single open row, with a count, and a single ledger event and a single spool record, until that reason clears. A heartbeat still clears a failed-open row and a stopped-heartbeat row. A dropped pending record stays until the file is dealt with. An agent with no coverage monitor does not create a marker that would never clear; each note stays an audit line.
- A blocked-app row that carries an image hash and no publisher matches that hash, whatever the file is named. A row that names a publisher still needs that publisher and the same hash. A publisher with no hash does not match by file name. A name-only Glass row still matches the program name.
- The fanotify exec hook still returns deny inside the permission callback. Moving the file to quarantine is queued on the sensor's work queue and runs after that reply. A direct `pre_execute` call still quarantines before it raises. An allowed exec is still written as `ward.exec_verdict`. Dropping those allow records would hide the audit trail.
- Linux hashes an executable once per file identity (device, inode, size, and modification time). Two processes of that file share the hash. Replacing the file changes that identity, so the new bytes are hashed. Linux still reports no publisher.
- The install manifest no longer lists `halvard.conf`. The WiX installer does not lay that file down, and the service writes `service.json` when it is configured. The manifest still names `halvard-svc.exe` and the service `HalvardGuard`. `built` is still false. WiX does not read the manifest. The previous file list included a name nothing installs.

## 0.10.9 - 2026-10-20
Left-out reference holes from the review. **Built** in the Python reference. This is not a shippable endpoint. There is still no kernel driver and no customer KMS.
- A file the journal excludes, including `*.tmp`, is still named on the rollback. The report is not complete. A rename onto a file over the per-file cap names that destination on its own row. The source is restored when its pre-image was kept.
- A legal hold is stored beside the log. A new log object on the same path still has it. One of the two people can release it; compact and export refuse only while two people still hold it.
- The witness is also written under `.halvard-witness/`. Deleting the log, the `.head`, and the witness beside the log still fails verify. Deleting that second copy as well leaves a new log with nothing local to disagree with. A remote witness service is not built.
- A failed-open row and a stopped-heartbeat row clear on the next heartbeat. The ledger keeps both the row and the clear. A dropped pending record stays until the file is dealt with.
- Unread bytes cannot be justified onto an unsanctioned or personal upload, an AI prompt, partner mail, or a printer. A readable card sent to a partner is unchanged: it still asks for a reason.
- The connector HMAC is a new secret for this process. Resealing with the old published string `halvard-reference-connector-v1` does not verify. It is still not a customer KMS, and a second process does not share this secret.
- Linux `proc` hashes the image it can read and reports no publisher. The fanotify exec hook calls `pre_execute`.
- The install manifest service name is `HalvardGuard`, the same name the existing WiX service uses. `built` is still false. The old manifest name `HalvardSvc` disagreed with that installer.
- Isolate names the frozen pids and still ends with the residual line. The reference RSA key is unchanged: one shared 511-bit key, and revoking it hits every verifier.

## 0.10.8 - 2026-10-18
Review follow-up. **Built** in the Python reference and in the Stage A Rust guard. This is not a shippable endpoint, and there is still no kernel driver.
- Decoy placement treats a forbidden root as that folder and its children. `/run` does not refuse `/runner`, and `/opt` does not refuse `/optical`. `/var`, `/opt`, `/root`, and `/run`, including `/var/home`, stay refused.
- Card groups are still one card when the separator is a semicolon, a pipe, a figure space, a soft hyphen, a zero-width space, or a comma followed by a space. Unread files stay regulated. This commit does not add a PDF reader.
- Keeper matches a name token shorter than four characters in its own case. "Bo" is still hidden. "An" does not hide "an", and "Jo Do" does not hide "do".
- The Linux fanotify stand-in counts an error and stops the buffer when an event is shorter than its header, or skips the rest of an event when an info record is shorter than four bytes.
- The Windows guard trusts MsMpEng only when the image path is under a Defender folder. A bare name passed as trust is still trusted in any folder. An empty path still leaves the protected system names unfrozen. A known path outside the Windows folder does not protect a program named svchost. A changed process start time forgets that pid. The ETW path reads the full image path and the process start time. The minifilter is not in this commit.
- Continuous integration runs the Python suite on Linux and Windows, the fanotify tests as root on Linux, and the Rust tests on Windows.
- Limits that stay limits: a file over the journal cap, and a name the journal excludes, can be missing from a complete report; deleting the log, the head, and the witness together leaves a new log with nothing to check; legal hold lives in memory on one log object; several residual lines are fixed text; the reference RSA private exponent and the connector HMAC key are constants in this tree; fail-open rows are one per event and are not cleared; the install manifest still says `HalvardSvc` while the existing WiX service is `HalvardGuard`, and the manifest is not what the installer reads.

## 0.10.7 - 2026-10-17
Slice 7 — Windows contract, still not a driver (features 1 and 2). **Specified, native component not in this commit.**
- Windows sensor and installer are specified and fixture-tested. They are not built.
- `src/halvard/sensor.py` is the contract: the ProtectedFS cases, plus `\\?\` prefixes, 8.3 short names, alternate data streams, and delete-on-close. Fixtures are `tests/fixtures/sensor/win_prefix.jsonl`, `short_name.jsonl`, `ads_document.jsonl`, `ads_tripwire.jsonl`, `delete_on_close.jsonl`, and `delete_on_close_tripwire.jsonl`. The Python reference must reproduce each golden decision. The reference records a stream as `path:stream` because this tree has no NTFS.
- The install manifest and the update manifest name the service `HalvardSvc`, the files that would be laid down, that decoys are removed only by the product's remove command, and that a failed configure rolls back. `built` is false. There is no MSI in this commit.
- The fixture inventory test now lists these files. The previous list was the inventory before this contract.

## 0.10.6 - 2026-10-17
Slice 6 — Coverage (features 9 and 15). **Built** in the Python reference. Native component not in this commit.
- When the file hook allows an open because it threw, drops a pending record, or stops heartbeats, it writes one ledger event and one coverage row: device, reason, and time. The reason text is in the private half of the ledger because free-text reasons already live there.
- The board page lists live, quiet, failed open, and no agent. The coverage score counts a failed-open row, so a score that ignores it is lower when the row is present. There is no pager and no email integration. The Linux fanotify stand-in records the allow it already returns when the hook throws.

## 0.10.5 - 2026-10-17
Slice 5 — Identity of programs and of connectors (features 5 and 14). **Built** in the Python reference. Native component not in this commit.
- `trusted_writers`, `tripwire_exempt`, and an identity-shaped `blocked_apps` row match publisher plus image hash. The same file name with a different hash is not trusted and is not recorded as a block of the other program. A name-only row still matches a process that presents no image hash, and Glass temporary protections that do not yet know a hash still match the program name.
- Signet, Courier, and Atlas seal reference events with a connector HMAC. Automatic isolate, password reset, mail clawback, and cloud-exposure revert run only when that seal verifies. An unsigned event is still stored as a finding marked `reference_model`. The HMAC is the reference connector key, not a customer KMS.

## 0.10.4 - 2026-10-17
Slice 4 — Service boundary and keys (features 3 and 4). **Built** as a reference, native component not in this commit.
- `customer`, `export`, `import_bundle`, `external_call`, and `dependency_report` require an enrolled member. A test helper may open `rec.cp`. Production methods do not open another company by id alone.
- Policy bundles, device commands, and ledger entries can be verified with a reference RSA signature. The agent is given the public verifier. The private exponent stays on `CustomerSigner`. Revoking that key refuses export, sign-in, and new commands.
- The head anchor is a separate file. Its absence fails verify even when the log is empty (landed in 0.10.3).
- HMAC remains only as ReferenceKMS's stated cipher stand-in, and as the legacy shared-secret path the rest of this reference model still uses for bundles and commands that were not signed with the customer key. This RSA is not a hardware key and not a production KMS.

## 0.10.3 - 2026-10-17
Slice 3 — Privacy, sessions, and evidence (features 8, 13, 16, 18). **Built** in the Python reference.
- Untrusted-content taint, the runaway limit, and suspension follow the agent. A new session id does not clear them. An approval runs once, and only when the call still matches the stored digest.
- Ledger personal-data keys match without case sensitivity and inside nested dicts. The subject is scrubbed. Wiping the log and deleting the `.head` anchor fails verify, including after a new log is opened on those paths. A missing anchor fails verify even when the log is empty. The old local verify that returned clean after that wipe was wrong; the witness file is what a new log can still see.
- Two distinct people can pin the spool and the anchor. Compact, uninstall, and export then refuse.
- Keeper hides a first name when the HR name is longer, hides other case and entity ids, and does not hide that name inside a longer unrelated word.
- A non-member's export is refused and the refusal is in that company's ledger.
- Isolate, rollback, DLP, and the agent gateway end with a residual line taken from the result (minutes left, file not read, file not in the journal, pid frozen only until release).
- Still a reference model. HMAC remains the default ledger seal and the ReferenceKMS cipher. A customer signing key is the next slice.

## 0.10.2 - 2026-10-17
Slice 2 — Decoys, freeze, and unread data (features 7, 10, 11, 12). **Built** in the Python reference.
- A customer cannot place a decoy in `/var`, `/opt`, `/root`, or `/run` (same refusal as `/etc`). An unwritable folder is skipped and logged; later decoys in the same policy still run. Exclusive create and hash-checked removal were already in 0.9.2.
- Linux suspend refuses pids 0, 1, 2, the agent, its parent, and a configurable denylist. A frozen pid is stored with its start time and is cleared when containment is released. A reused pid with a new start time is not frozen.
- A card grouped by tab, comma, slash, underscore, colon, middle dot, or ideographic space is a card. Digits in other scripts that are the same number are a card. A lowercase IBAN is an IBAN. Samples live in `tests/fixtures/dlp/`.
- A PDF, a legacy Office file, an encrypted archive, an OOXML part that is not text, and unknown bytes are regulated when inspection is on. No justification copies them to an unapproved drive or an external address.
- Still a reference model. No kernel driver in this commit.

## 0.10.1 - 2026-10-17
Slice 1 — Recovery contract (features 6 and 17). **Built** in the Python reference.
- A customer can read the incident page and see every file the rollback considered, each as restored, left because it changed later, or not restorable, with the reason. The list comes from the journal report.
- An open whose close never arrives, and an open whose pending record was dropped, is not a clean rollback while the new bytes are still there.
- Rename onto an existing file, a write through a symlink, and a hard link to a tripwire were already restored or stopped in 0.9.2. This slice puts those files on the incident list.
- Still a reference model. The Linux fanotify stand-in marks a dropped pending open in the journal. A Windows minifilter is not in this commit.

Versioning: MAJOR.MINOR.PATCH. MINOR = a phase or feature; PATCH = fixes, docs, branding. Log every issue against the version it was found in.

## 0.9.9 - 2026-11-11
- A rename is tied to the decoy by the shared file stem (`!000-rename.xlsx` to `!000-rename.locked`) even when Windows sends only the new name and another decoy in that folder cannot be read. The live burst check spaces writes at 500 ms, because on this PC the event arrives about 2 s after the write and a faster pace finishes every file first. This is not a shippable endpoint.

## 0.9.8 - 2026-11-11
- A rename that reports only the new name still freezes the program when exactly one decoy in that folder is gone. An overwrite that arrives as a new-file event is compared with the original and counts toward the eight-file stop. This is not a shippable endpoint.

## 0.9.7 - 2026-11-11
- Daily, weekly, and monthly reports of attacks the guard stopped. Saved on the console. Mailed or posted to a webhook only when that address is configured. Guard alerts now carry a UTC timestamp.

## 0.9.6 - 2026-11-11
- The gold blade-shield mark is on the brochure cover and inside pages, and on the security whitepaper. PDFs reprinted.

## 0.9.5 - 2026-11-11
- Product brochure rewritten as a brochure: what Halvard is, the twelve features, and how it differs from CrowdStrike, SentinelOne, and Microsoft Defender. PDF reprinted beside the HTML.

## 0.9.4 - 2026-11-11
- One setup program, `HalvardSetup.exe`, for the same product as Halvard Guard: standalone on this computer, onsite console on this computer, join an onsite console, or join a console reached over the network. The console shows the guard log and enrolled computers. Brochure and security whitepaper are generated from the same facts (`publish/`).
- The guard service is installed only from an Administrator setup, and only into a folder the operator names. This build still has no minifilter, no code signature, and no live directory, mail, or cloud connectors. It is not ready to ship.
- The unmerged review branch that was also numbered 0.9.3 should be renumbered when it is reconciled; 0.9.4 is this installer.

## 0.9.3 - 2026-11-11
- **Fix (found while taking a clean test count for the handoff):** on Windows a rollback could stop with `PermissionError` at the first file a virus scanner or indexer was briefly holding (the final rename of the restored file), leaving the remaining files unrestored; the full suite failed at random on it (`test_without_the_tripwire_the_same_burst_gets_through_several_files_first`, passes alone). `Journal._restore` now retries the rename (about 3 s), and a file that stays unavailable is reported in `not_restorable` ("could not be restored: ...") while the rest are restored; no temporary file is left. Two tests name the hole (`tests/test_journal_restore_retry.py`); both failed before the fix.
- Handoff: `docs/29-product-handoff.md` (full product picture), rewritten `.ai/HANDOFF.md`, and a project `CLAUDE.md` so every session reads the handoff first and updates it after every key request. `.gitignore` now ignores stray clones and the review worktrees.
- Note: branch `claude/review-batch-2-3` is also numbered 0.9.3 and is not merged; renumber it (0.9.4) when it is reconciled with Cursor's PR #2.
- Tests: Python 542 (4 skipped), Rust 38.

## 0.9.3 - 2026-10-18  (branch claude/review-batch-2-3, later merged in 0.10.11)
Independent-review fixes, batch 2 and 3, written before Cursor's slice branch was seen. Overlaps its slices 2, 3 and 5: do not merge both blindly, reconcile.
- **Classifier**: card separators tab, comma, slash, underscore, colon, middle dot, ideographic space, thin spaces; digits of other scripts normalised; lowercase IBAN and an IBAN followed by an uppercase word (a pre-existing miss); best-effort PDF text (inflated streams); every part of an Office file read, nested documents to three levels, media skipped. Number-heavy files scan about 4x faster. Tests: `tests/test_review_findings_2.py`.
- **Keeper** redacts whole words only and first/family names on their own ("Ann" no longer turns "Annual" into "[person]ual"). **Audit log**: personal keys private whatever their capitalisation or nesting; subject scrubbed.
- **Tripwires**: system and service folders (/opt, /run, /snap, /var/tmp, /var/lib ...) refused. **fanotify**: zero-length event and info records can no longer spin the reader (Linux only; checked on source, not run here).
- **Rust**: trust by full image path or the owner's explicit name (a bare "MsMpEng.exe" is no longer trusted; the antivirus must run from its install folder); protected system process names only protected when they run from the Windows folder; process-number reuse detected by start time. 43 Rust tests.
- **Mutation harness**: works on Windows (work folder outside AppData\Local, which the Windows profile does not journal), copies native/ and CHANGELOG, several name filters (`"A|B"`), timeouts reported as TIMEOUT (never as killed), survivors print the suite tail. 21 new mutants. Verified by re-run: killed. One earlier run labelled two of them SURVIVED and a hand-run and a re-run kill them; the cause of that false label is not established. A real gap was found and fixed (witness test too loose).
- **CI**: `.github/workflows/ci.yml` (Linux incl. root fanotify lane, Windows Python, Rust) and a weekly mutation sweep. Not yet run on GitHub.
- Tests: Python 559 (4 skipped), Rust 43.

## 0.9.2 - 2026-10-17
Independent review (Cursor, against GitHub's stale copy at e9cb5ec) found real bugs in the Python reference; its Windows findings were moot (the Windows work had not been pushed). Batch 1, each with a test that FAILED before the fix (`tests/test_review_findings.py`, confirmed by temporarily reverting each fix):
- **Data loss**: rename onto an existing file destroyed the destination on rollback. The journal now keeps the overwritten destination (`dst_pre`, database migrated in place) and restores it.
- **Wrong inode**: a write through a symlink was journaled under the link, so rollback replaced the link and left the target encrypted. The journal now follows the link and restores the target. (Test skipped on this PC: creating symlinks needs special rights; the fix is exercised only where links are allowed.)
- **Silent gap**: a file opened but never reported written, then overwritten, was left encrypted with an empty report. Rollback now lists it as not restored, with the reason (`rep.complete` is false).
- **Tripwire bypass**: a hard link to a decoy escaped the gate. The agent now also tracks the decoy's file identity.
- **Tripwire races**: placement is an exclusive create (a file that appears after the check is never replaced); removal grabs the current file atomically, verifies it, and puts a changed file back instead of deleting it; one unwritable folder no longer aborts the other tripwires.
- **AI gateway**: untrusted-content taint and the runaway limit followed the session id, which the caller picks. They now follow the agent (30-minute carry) and a person can clear them (`clear_taint`, logged).
- **Authorization**: `export()` and `dependency_report()` worked with no caller. They now take a company member (owner or IT admin for export); all call sites updated.
- **Freeze safety (Linux)**: `LinuxHost.suspend(2)` would have signalled kthreadd. Pids 0, 1, 2 and children of kthreadd are refused; the test runs here by faking the signal constants.
- **Ledger**: deleting the log together with its local anchor verified clean. Added `AuditLog.witness` (off-box `(seq, hash)` sink, failures counted) and `verify(witnessed=...)`. Wiring a real off-box destination is NOT built; docs/04 T6 now says so.
- fanotify: dropping the oldest pending open (over 50,000) is now counted (`pending_dropped`), Linux only, not run here.
- Tests: Python 540 (4 skipped), Rust 38. Still open from the review: DLP separators and non-ASCII digits, PDF/OOXML scanning, Keeper word boundaries, audit field leaks, sensor guard, trust by path, the four surviving mutants, stale evidence counts (batch 2 and 3).
- The trademark claim in the review is unverified (one search found nothing); get a professional search before a pilot.

## 0.9.1 - 2026-10-17
- Owner feedback on the installer: the wizard showed no Halvard logo, and after install nothing opened. Fixed:
  - **Branding**: Halvard icon (`halvard.ico`, six sizes) for Add/Remove Programs and the shortcut; Halvard banner and welcome-page artwork in the wizard (`native/installer/art`, generated by `tools/make_installer_art.ps1` from `assets/logo/halvard-mark-v2.svg` using Edge headless and System.Drawing, nothing downloaded). Verified the package contains our bitmaps and icon byte for byte.
  - **Something to open**: new `halvard-svc status-report [--wait]` prints, in plain words, whether protection is running, how many tripwires are intact, and the last five alerts. The MSI adds a Start Menu shortcut "Halvard Guard status" and a ticked-by-default "Show Halvard Guard status now" checkbox on the finish screen that opens it.
- The Rust service now carries the product version (`Cargo.toml` 0.9.1; it said 0.1.0), and `tests/test_version_sync.py` keeps Python, Rust and the changelog in step. MSI is 1.46 MB.
- Not yet seen on screen (the wizard needs an Administrator install): owner to confirm the logo and the finish-screen checkbox.
- Process: standing rule from the owner, every commit and tag is pushed to GitHub immediately (post-commit hook + `push.followTags`); the 18 commits that were only local were pushed (main was at e9cb5ec).

## 0.9.0 - 2026-10-17
- **M2: the bulk-encryption detector is ported to Rust** (`native/halvard-svc/src/detect.rs`, `brain.rs::on_op`): same signals (magic destroyed, entropy jump, extension change), same thresholds (8 distinct files inside 30 s), same delete-after-random-sibling rule.
- **Conformance, not just claims:** fixtures now carry `golden` decisions recorded from the Python reference (`tools/gen_sensor_fixtures.py`); Python AND Rust must reproduce them exactly. Nine fixtures: ransomware overwrite+rename, copy+delete, entropy jump, tripwire first touch, below threshold (7 files, not stopped), slow burn (outside the 30 s window, not stopped), mixed processes (only the ransomware stopped), office session and compressor (never stopped). Python replay now advances its clock by each event's `t_ms`; random fixture data is a SHA-256 counter stream so any language reproduces it; new data kind `zeros`.
- Three deliberate weakenings of the Rust detector (threshold 9, window never expires, entropy-jump removed) were each caught by the golden test, then reverted.
- **Live guard is content-aware** (`guard.rs`): `Content` trait (`DiskContent` reads through `\\?\GLOBALROOT` for ETW's NT paths), before-picture cache warmed at start for the folders holding tripwires and refreshed by benign writes. With no before-picture a file gives no "signature destroyed" signal: documented Stage A limit, tested. Alerts now say `tripwire` or `bulk_encryption` and carry the reason.
- Journal/rollback was NOT ported: Stage A sees writes after they happen, so it cannot capture a before-image (that needs the Stage B minifilter, docs/25). Honest scope: detect and freeze, not restore.
- `tools/etw_smoke.ps1` gained a fourth attacker: a ransomware-style burst (16 documents overwritten with random bytes, no decoy) that must be frozen by the detector before it finishes. **Not yet run live** (Administrator): ETW delivers events up to about a second late, so a few files will be lost before the freeze; the check is "frozen before the burst finishes".
- Tests: Python 521 (3 skipped on Windows), Rust 38. MSI 0.9.0.

## 0.8.16 - 2026-10-17
- ETW delete and rename detection no longer relies on guessed property names: the guard asks Windows (TDH) which string properties the event has and judges every path-looking value (old and new name of a rename). `guard --debug` prints the real contents of delete, rename and new-file events (first 300) so the layout can be confirmed from a real run.
- `tools/etw_smoke.ps1` now runs three fake attackers at once (overwrite, delete, rename, each on its own decoy) and saves the guard's output with the debug dump. **NOT yet run live** (needs Administrator): run it and send `C:\Users\ASUS\halvard-etw-smoke.txt`. Delete and rename detection stay "unverified" until it passes.
- 30 Rust tests pass.

## 0.8.15 - 2026-10-17
- Installer wizard: WixUI_Minimal (license acceptance, Install, progress, finish) via the WiX UI extension 5.0.2; `native/installer/license.rtf` is a placeholder evaluation notice (replace with the real agreement before distributing). Silent installs (`/qn`) are unchanged and skip the wizard. MSI is 0.92 MB. Verified by decompiling the package (WelcomeEulaDlg, ProgressDlg, ExitDialog, MaintenanceTypeDlg and the rest are present); not yet seen on screen.
- Repo hygiene: a separate clone of the repository (folder `halvard`, at 0.8.0) sits inside the project folder; it is now git-ignored (`/halvard/`) so it can never be committed as an embedded repository. Not deleted.

## 0.8.14 - 2026-10-17
- Owner double-clicked the 0.8.13 MSI: it DID install (service running, decoys placed) but showed no window, so "nothing happened". The MSI has no wizard UI yet (adding one needs the WiX UI extension; pending approval).
- Bug found by that real install and fixed: with no folders given, `configure` enumerated every folder under the Users directory and placed decoys in service-account profiles (`.NET v4.5`, `DefaultAppPool`). Now reads the Windows profile list and only uses real people (`S-1-5-21-*` local/domain, `S-1-12-1-*` Azure AD): `is_user_sid`, `parse_profile_path`. 30 Rust tests pass (3 new, one runs against this machine).
- Docs: `docs/27-cursor-prompt-full-review.md`, a full-project test and review prompt for Cursor.
- Machine state to clean: 0.8.13 is installed on the owner's PC (decoys also in the service-account profiles). Uninstall with `msiexec /x` or Settings > Apps, then install 0.8.14.

## 0.8.13 - 2026-10-17
- Windows installer: `native/installer/halvard.wxs` (WiX 5.0.2 + Util extension) and `tools/build_msi.ps1` -> `dist/halvard-<ver>-x64.msi` (0.64 MB). Per-machine; installs to Program Files, creates the service (auto-start, LocalSystem, restart after failure 5 s x3), starts it. Optional `TRIPWIREDIRS="C:;D:"` property; empty = every user's Documents folder.
- New CLI: `configure [--dirs "a;b"|--dir D] [--trust name.exe]` (places decoys, writes the service config; fails only if no usable folder), `unconfigure` (removes decoys still unchanged, and the config), `service tune` (delayed auto-start, used by the MSI because the MSI table for it is documented as unreliable).
- Custom actions: ConfigureGuard (after InstallFiles, not on removal), DelayStart (after InstallServices), RemoveDecoys (only on a real uninstall, never on upgrade). Verified by decompiling the built package.
- Elevation: INSTALL and UNINSTALL need an Administrator (UAC prompt or elevated shell). Building the MSI, `place`, `tripwires list|remove`, `service status` do not.
- Signing: `build_msi.ps1 -PfxPath cert.pfx` signs with signtool (not exercised: no certificate yet). Unsigned MSIs install but show "Unknown publisher".
- Live install test script `tools/msi_smoke.ps1` (Administrator): NOT yet run. 28 Rust tests pass.

## 0.8.12 - 2026-10-17
- Windows client: tripwire placement (`native/halvard-svc/src/place.rs`). `place --dir <folder> [--name f.xlsx]... [--manifest m.json]` creates decoys; `tripwires list|remove [manifest]`. Prints the `service install --tripwire ...` line to use next. No administrator needed.
- Rules enforced and tested: absolute local folder only (never a drive root, network or `\?\` path, Windows, Program Files, ProgramData, Recycle Bin, Recovery, Boot); no `.`/`..`; refuses a folder reached through a junction or symlink (tested with a real junction); NEVER replaces an existing file (atomic create_new, no race); only safe names and document types; decoys are bland (no "halvard", "honeypot", "tripwire", "decoy" inside), deterministic, sort first (`!000-...`); `remove` deletes a file only if its SHA-256 still matches what was placed.
- 28 Rust tests pass (8 new). Two deliberate weakenings (allow overwrite; skip the junction check) were each caught by a named test, then reverted.
- New dependency: `sha2` 0.10 (pure Rust). Release exe 0.47 MB.

## 0.8.11 - 2026-10-17
- Windows service VERIFIED LIVE end to end (owner, Administrator PowerShell, 16:01, `tools/service_smoke.ps1`): RESULT ALL PASS. Install (auto-start delayed, LocalSystem), restart-on-failure actions, binary in Program Files, Running, attacker frozen and logged, service restarted itself after being killed, `stop` clean (the 0.8.10 fix works), uninstall removes the service, no firewall or other system settings changed.
- Not yet verified live: delete/rename of a tripwire (ETW events 26/27), behaviour after reboot (auto-start), behaviour under normal load, coexistence with other security products.

## 0.8.10 - 2026-10-17
- Service live test, first real run (owner, Administrator PowerShell, 15:58): PASS install (auto-start delayed, LocalSystem), restart-on-failure actions present, binary in Program Files, service Running, **service froze the attacker and logged it**, **service restarted itself after its process was killed**, no firewall or system settings changed. FAIL: stop ("IO error in winapi call"), which also left uninstall marked-for-deletion.
- Cause (likely, to confirm on re-run): the stop request arrived while the freshly restarted service was still StartPending, when it accepts no controls (win32 error 1061).
- Fix: `stop` now waits and retries through that window (up to 30 s) and reports the real win32 error code; `uninstall` says when the service could not be stopped first. Smoke script waits for Running before stopping. 20 Rust tests pass.

## 0.8.9 - 2026-10-17
- Fix: `tools/service_smoke.ps1` aborted at its first step on Windows PowerShell 5.1 (native stderr treated as an exception under `-ErrorAction Stop`), so the 0.8.8 live service test never actually ran (owner's run showed `ERROR: error: the service is not installed`). Exe calls now go through `cmd /c ... 2>&1`; checked that uninstall-when-absent no longer aborts.
- Docs: `docs/26-cursor-prompt-windows-client.md`, a review prompt for Cursor covering the native client.
- Service live test still pending.

## 0.8.8 - 2026-10-17
- Windows client: service wrapper (`native/halvard-svc`, `service.rs`, `logsink.rs`). Commands: `service install --tripwire <full path>... [--trust name.exe]`, `service uninstall|start|stop|status`; `service-run` is the entry point the service manager uses.
- Install: auto-start (delayed), LocalSystem, restart after failure (5 s, three times, counter resets after a day, also on non-crash failures), description set. Binary is COPIED to `C:\Program Files\Halvard` (admin-writable only; a SYSTEM service must never run from a user-writable folder). Config `C:\ProgramData\Halvard\service.json`, folder ACL set to admins/SYSTEM write, users read. Alerts go to `guard.log` (5 MB cap, one rotated file).
- Elevation: install, uninstall, start, stop need an Administrator PowerShell; `status` and everything else does not. Unelevated install is refused with a clear message before anything is written (checked).
- 20 Rust tests pass (4 new). Release exe 0.44 MB. Used `windows-service` 0.7 because 0.8 needs `dlltool` on the GNU toolchain.
- Live test script `tools/service_smoke.ps1` (Administrator): install, start, freeze an attacker, kill the service and check it restarts, stop, uninstall. NOT yet run.

## 0.8.7 - 2026-10-17
- Windows client M1b VERIFIED LIVE (owner ran `tools/etw_smoke.ps1` from an Administrator PowerShell, 2026-10-17): ETW attributed the write to the right process (powershell.exe, pid shown), `Open`+`Write` through the FileObject map matched the decoy, the process was frozen (`"frozen":true`, tick file stopped growing), PASS.
- Still unverified live: delete/rename events (ids 26/27 property names), ordinary-load behaviour, long soak, other EDR products running alongside.

## 0.8.6 - 2026-10-17
- Windows client M1b (`native/halvard-svc`): ETW session on Microsoft-Windows-Kernel-File (`etw.rs`) gives each file event its process; `guard.rs` maps FileObject to name and decides; a tripwire change freezes the offender via NtSuspendProcess. New command `halvard-svc guard <tripwire> [--trust name.exe]` (+ `stop`).
- Safety: never freezes itself, pid <= 4, or system processes (csrss, lsass, svchost ... alert only); antivirus (MsMpEng.exe) trusted by default; object map bounded; ETW session stopped on Ctrl+C and stale sessions cleaned on start.
- Event ids and keywords taken from this machine's provider manifest (`wevtutil gp Microsoft-Windows-Kernel-File /ge`).
- 16 Rust tests pass (7 new guard tests, unelevated). **NOT verified live:** ETW needs an elevated PowerShell and the UAC prompt was cancelled. Run `powershell -ExecutionPolicy Bypass -File tools\etw_smoke.ps1` from an Administrator PowerShell; PASS means a fake attacker was frozen. Unverified guesses: property names for events 26/27 (FileName/FilePath) and header ProcessId being the issuing process.
- Release exe 0.33 MB.

## 0.8.5 - 2026-10-17
- Windows client M1 (Stage A prototype), `native/halvard-svc` (Rust, GNU toolchain for now): tripwire brain mirroring `WardAgent.tripwire_gate`, fixture replay (same JSONL as Python), ReadDirectoryChangesW watcher (blocking, no polling), NtSuspendProcess/NtResumeProcess freeze and thaw.
- 9 Rust tests: conformance with the Python fixtures (tripwire first touch denied at event 1; office and compressor never blocked), real process freeze/thaw, protected pids refused, watcher latency under 500 ms.
- Measured (release): 0.31 MB binary, 3.5 MB RAM, 0.000% CPU idle over 10 s, tripwire alert about 1 ms after the write. Budget targets: 30 MB, 0.5% CPU, so far under.
- Not done: attribution of a write to a process (needs ETW, M1b), so the watcher alerts but cannot yet freeze the offender; the bulk-encryption detector (M2); service wrapper, installer, signing. Toolchain is GNU; switch to MSVC (needs Visual Studio Build Tools) before production.
- Run: `cd native/halvard-svc; cargo test; cargo build --release`.

## 0.8.4 - 2026-10-17
- Windows client M0: sensor interface v1 (`halvard/sensor.py`: event format, `replay`, `check_budget`), four deterministic event fixtures in `tests/fixtures/sensor/` (ransomware, tripwire first touch, office session, compressor; regenerate with `tools/gen_sensor_fixtures.py`), 11 new tests (515 total), and native-service targets in `policy/perf_budget.json` (`windows_native_service`).
- A native sensor passes M0 when its recordings of these scenarios replay to the same allow/deny answers.

## 0.8.3 - 2026-10-17
- Docs: `docs/25-windows-client-plan.md`: resident Windows client plan (budgets, Rust service, staged sensor: ETW+tripwires then minifilter, installer, signing, milestones). Design only; nothing built.

## 0.8.2 - 2026-10-17
- New: `halvard.exe` single-file build (`tools/build_exe.ps1`, needs `pip install pyinstaller` on the build machine only). 10.7 MB; peak 25-36 MB RAM while running a story; about 1.2-1.7 s start-to-finish (one-file extraction adds ~1 s per launch). All 11 stories verified from the exe.
- New: `halvard/launcher.py` (lazy imports; `--version`, `list`, `<story>`), `halvard/paths.py` (policy files found inside the exe).
- Fix: stories crashed on a default Windows console (cp1252 could not print the symbols); output is now UTF-8.
- Refactor: `cli.main()`.
- Scope note: this is the reference client, not a resident protection agent. No Windows file/process sensor, service, tray or installer yet.

## 0.8.1 - 2026-10-17
- Brand: gold "blade-shield" logo v2 (`assets/logo/halvard-logo-v2.svg`, `halvard-mark-v2.svg`); README uses it.
- Meaning of the name and backronym added (docs/24-strategy-and-market.md).
- Full manual pass on Windows: 504 tests OK (3 Linux-only skipped); all 11 CLI stories ran clean.
- Process: `.ai/HANDOFF.md` and this changelog are updated after every major change.
- Known: tools/run_acceptance*.py overwrite evidence docs with Windows-only output; run them only on Linux.

## 0.8.0 - Phases 1 to 8 complete (reference build), cross-check fixes merged.
