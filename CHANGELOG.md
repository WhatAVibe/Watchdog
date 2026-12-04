# Changelog

## 2026-12-04 - Black first-launch window fix

- Summary: A fresh launch could show a fully black native window because the native window was visible while the app believed it was hidden and returned before painting. The UI now always paints one complete frame, then hides to the tray when `show_window_on_start` is false. Tray Open/notification actions cancel the first-frame hide.
- Files touched:
  - `src/app.rs` - `hide_on_first_frame` flag; request hide only after a full frame; clear it when a tray action opens the window
  - `src/main.rs` - create the viewport visible for the first frame; the app hides it immediately afterward
  - `Cargo.toml`, `BUILD.md`, `README.md`, `CHANGELOG.md` - version 0.4.4
- Verification:
  - `cargo check` clean; `cargo test` 28/28 pass
  - `cargo build --release` -> `target\release\watchdog.exe`, 15,860,224 bytes, v0.4.4, SHA-256 `A8952930FFF9FF953518B5F3BC53A1D76A9F720922C678B4031D8B2EFCCC9419`
  - Fresh hidden-start launch paints the UI before hiding; the native `Watchdog` window is `Visible=False` after the first frame and no black window remains
  - Tray Open shows the already-painted window
- Open items:
  - There may be a brief one-frame flash on login when starting hidden; it is better than a persistent black window.

## 2026-12-02 - Mute alert spam

- Summary: Added a simple **Mute new alerts** switch to the Alerts tab, Settings and the tray menu. When muted, the collector skips new `Alert` and `Anomaly` rows at the source and the notifier stays silent. Bait hits and response events are still recorded. Existing history is left alone.
- Files touched:
  - `src/config.rs` - `alerts_muted` setting (default false)
  - `src/collector.rs` - skip rule alerts and filter new anomaly rows while muted
  - `src/app.rs` - mute switch in the Alerts tab and Settings, tray action handler
  - `src/tray.rs` - "Mute / unmute alerts" tray menu item
  - `src/main.rs` - notifier respects `alerts_muted`
  - `Cargo.toml`, `BUILD.md`, `README.md`, `CHANGELOG.md` - version 0.4.3
- Verification:
  - `cargo check` clean; `cargo test` 28/28 pass
  - `cargo build --release` -> `target\release\watchdog.exe`, 15,859,712 bytes, v0.4.3, SHA-256 `E982EB6A816D1F2333E2BEAB1AB546DCBD5733207744431F6D3099622BFBBEE0`
  - Toggle from the Alerts tab, Settings and tray menu writes `alerts_muted` to `config.json`
  - While muted, new anomaly rows are not inserted; bait/response rows continue
  - While muted, the Alerts tab hides historical Alert/Anomaly rows and shows only bait/response activity
  - Observed 0 new anomaly rows over 15 s while muted, compared with 35 anomalies in the preceding 5 min
- Open items:
  - Mute is persistent until you turn it off. Use the Alerts tab, Settings, or tray menu to unmute.

## 2026-12-02 - Tray Open fix

- Summary: The tray menu's **Open Watchdog** item now shows and focuses the native window directly before sending the Open action. The eframe viewport could believe it was already visible while the Win32 window had been hidden (for example after the window was hidden from outside the app), so the Visible(true) command alone was a no-op.
- Files touched:
  - `src/tray.rs` - extract `show_main_window()`; call it for the tray Open command and balloon clicks
  - `Cargo.toml`, `BUILD.md`, `README.md`, `CHANGELOG.md` - version 0.4.2
- Verification:
  - Hidden app; simulated the tray **Open Watchdog** command and confirmed the native window became visible
  - Balloon-click path still opens the related tab
  - `cargo check` clean; `cargo test` 28/28 pass
  - `cargo build --release` -> `target\release\watchdog.exe`, 15,855,616 bytes, v0.4.2, SHA-256 `D9087921BA289BCBDD02BE750729FA86567FCA7B5DDDA53C321D5C7B98543727`
- Open items:
  - None specific to this fix.

## 2026-12-02 - Notification click and bait log fix

- Summary: Clicking a Watchdog tray notification now opens the window on the related tab and selects the latest event. Bait notifications open **Baits**; other alerts open **Alerts**. Also fixed a startup bug where a hidden start never created the GUI/notification loop, and made the Baits activity log show all retained bait/response events instead of only the selected graph range.
- Files touched:
  - `src/tray.rs` - track the last notification target, handle `NIN_BALLOONUSERCLICK`, add `OpenAlerts`/`OpenBaits` tray actions
  - `src/app.rs` - handle the new tray actions, poll status/notifications while hidden, load all retained bait events for the Baits tab, add "Refresh log" and a stored-hit count
  - `src/main.rs` - always start the GUI hidden instead of blocking on the first tray open; dedicated status/notification poller
  - `Cargo.toml`, `BUILD.md`, `README.md`, `CHANGELOG.md` - version 0.4.1
- Verification:
  - `cargo check` clean
  - `cargo test` 28/28 pass
  - `cargo build --release` -> `target\release\watchdog.exe`, 15,855,104 bytes, v0.4.1, SHA-256 `C6E5002213D7175860441577A6085422F7F74D14F760BEF67926B9CF3DD2629E`
  - Hidden-start bait test: generated a bait hit with the window hidden; clicking the notification opened Watchdog on the **Baits** tab and selected the latest bait event.
  - Hidden-start alert test: generated a short-lived console process; clicking the notification opened the **Alerts** tab.
  - Baits tab shows all retained bait/response events (251 bait hits / 262 bait+response rows in the test database) instead of only the selected graph range, with a **Refresh log** button and a stored count beside the session counter.
- Open items:
  - A balloon click is a Windows notification interaction; if the shell suppresses balloon display entirely, there is nothing to click.
  - Notifications still depend on the app process running.

## 2026-12-01 - Release preparation

- Summary: Prepared Watchdog 0.4.0 for a private GitHub release. The X button now hides to the tray instead of stopping monitoring. Added interactive graph hover/click inspection, a right-side process detail pane, alert risk sorting/filtering, bait hit logging, more bait types, retention modes, database compaction, agent report/bundle exports, scheduled gzipped exports, tray notifications, signature publisher extraction, trusted-hash UI, settings tooltips/grouping, diagnostics, and a large pass of CPU/IO reductions. Added GPL-3.0-or-later, third-party notices, security/contributing docs, screenshots, CI and a tag release workflow.
- Files touched:
  - `Cargo.toml` (0.3.0 -> 0.4.0; added `flate2`; added `Win32_Security_Cryptography_Sip`)
  - `src/app.rs` - tray-close behavior, interactive plots, graph detail panel, process detail pane, alert sort/filter, bait event table, grouped settings with tooltips, diagnostics, agent report/export, trusted hashes, signature publisher display, correlation banner
  - `src/collector.rs` - 5 s default sample, targeted process refresh, thread/slow-sensor caches, window/persistence throttles, snapshot retention, auto-export, retention modes, DB error surfacing, signature cache invalidation, short-lived-child detector, clipboard ignore list
  - `src/store.rs` - busy timeout, snapshot-near query, database size/compact/trim, agent JSON export, safe CSV escaping, snapshot timestamp consistency
  - `src/config.rs` - retention mode/size, notifications, auto-export, clipboard ignore list, non-destructive bad-config handling
  - `src/models.rs` - `RetentionMode`, snake_case event serialization
  - `src/baits.rs` - browser/SSH/.env baits, repair emptied bait, safe removal
  - `src/guard.rs` - persistent oplock across timeouts, safer trusted-path matching, richer sweep scoring, guard health notes
  - `src/signature.rs` - publisher extraction, cache-friendly metadata
  - `src/tray.rs` - tray balloon notifications
  - `README.md`, `BUILD.md`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE`, `THIRD-PARTY-NOTICES.md`, `.gitignore`
  - `.github/workflows/ci.yml`, `.github/workflows/release.yml`
- Verification:
  - `cargo check` clean
  - `cargo test` 28/28 pass
  - `cargo build --release` -> `target\release\watchdog.exe`, 15,851,008 bytes, v0.4.0, SHA-256 `69FCB10788F9B1A28E8838C907DC24450CA838E573A804ACBC4BE89EEC4943AC`
  - Idle measurement on a 28-logical-core machine with the window hidden: 0.08% average CPU, 35.8 MB working set over 30 s. Visible UI: 0.15% average CPU, 177 MB working set.
  - UI smoke tests: overview graph hover/click; process detail on the right; event detail with ancestry; alerts risk filter; bait hit (`Notepad.exe` opened a planted password bait, recorded `10/100 alert`, guard armed 6/6); settings tooltips; diagnostics; agent export (728,625-byte JSON + 26,087-byte Markdown); X button hides to tray and the process stays alive.
  - Screenshots in `docs/screenshots/` (overview, process detail, event detail, alerts, baits, settings tooltip); username strips in the bait path column and the process user line are pixelated.
  - Release zip staged from the same exe and docs; see `dist\watchdog-0.4.0-win-x64.zip.sha256`.
- Open items:
  - The binary remains unsigned; SmartScreen will warn.
  - No single-instance guard yet. Do not run two copies at once.
  - Snapshot writes are throttled, but a dedicated writer thread is still future work.
  - Bait response overrides are global, not per-bait.
  - `tlk-wymcmd` is source-available and not open source; Watchdog includes independent code and credits it as prior art only. Confirm no copied code before public distribution.
  - The current Windows profile's database was compacted from 512.6 MB to 455.2 MB; the new retention controls will keep it bounded.

## 2026-11-29 - OpenCode agent

- Summary: Ported the tripwire half of A Better Antivirus (`a-better-antivirus`) into Watchdog. Watchdog can now plant decoy files, hold an opportunistic lock on each one, identify the program that opens it (thread-wake plus ghost/holder detection), classify it, and freeze or end a critical process tree. Added miner and clipboard-wallet-swap signals, a trusted-path list, a Baits tab, and freeze/resume/trust actions in the alert detail. Added `HOW-IT-WORKS.md` (full internals) and included it in the zip beside the README.
- Files touched:
  - `Cargo.toml` (version 0.2.0 -> 0.3.0; added `Win32_System_IO`)
  - `src/baits.rs` (new) - decoy files, planting/repair/removal, fingerprints
  - `src/classify.rs` (new) - location/signature/script-host classification and protected-process rules
  - `src/guard.rs` (new) - oplock guard, `SYSTEM_PROCESS_INFORMATION` thread sampler, thread-wake opener identification, hit handling
  - `src/response.rs` (new) - alert/freeze/kill presets
  - `src/miners.rs` (new) - miner binary/stratum/pool signals
  - `src/clipbait.rs` (new) - wallet-address swap detection and clipboard owner
  - `src/hash.rs` (new) - dependency-free SHA-256 for evidence
  - `src/actions.rs` - full image path, `NtSuspendProcess`/`NtResumeProcess`, suspend/resume trees
  - `src/models.rs` - `EventKind::{Bait,Response}`, `ResponsePreset`
  - `src/config.rs` - baits, response preset, miner/clipboard toggles, trusted paths/hashes
  - `src/store.rs` - `baits` table and accessors
  - `src/collector.rs` - guard lifecycle, miner responses, clipboard-swap handling, status counters
  - `src/app.rs` - Baits tab, response controls, freeze/resume/trust actions, status cards
  - `src/main.rs` - module declarations
  - `README.md`, `BUILD.md`
  - `HOW-IT-WORKS.md` (new) - full internals: thread model, collector cadence, data sources, launch analysis, oplock/thread-wake guard, classification, response, schema, UI, config, limitations, file map, glossary
- Verification:
  - `cargo check` clean; `cargo test` 22/22 pass (includes SHA-256 vectors, classifier tiers, bait fingerprint, miner/clipboard validators, and an oplock self-test)
  - `cargo build --release` -> `target\release\watchdog.exe`, 15,666,688 bytes, v0.3.0
  - Oplock self-test in the running app: `bait guard self-test: oplock available`
  - Held-open test: a separate PowerShell opened a planted bait and was frozen in ~25 ms; DB has a `bait` event (tier critical, risk 90) and a `response` event (`suspend`, 2 processes, ok true)
  - Fast-reader test: a copied `cmd.exe /c type <bait>` was identified by thread-wake and recorded as a `bait` event even though it exited before it could be frozen
  - Miner test: a copy named `xmrig.exe` was classified `miner_confidence: high`, risk 100, and a `response` event suspended 3 processes; the parent shell was not touched
  - UI screenshot: Baits tab showed `GUARD armed 1/1`, the planted passwords bait as `present`, and the response preset as `balanced (freeze critical)`
- Open items:
  - No kernel driver and no SYSTEM service: the guard runs only while Watchdog is running.
  - A program that keeps a bait open prevents re-arming until it lets go (the guard retries every second).
  - An ambiguous break (several candidates wake at once) is logged but not attributed; there is no 4663/Security-log fallback yet.
  - Trust is a simple path-prefix list; `trusted_hashes` exists in config but has no UI.
  - Miner and clipboard checks are heuristics: a signed tool that merely mentions a pool gets a low-confidence note only.
  - No network blocking, isolation or quarantine; response is suspend or kill tree.
  - The tripwire design and the oplock/thread-wake technique are adapted from A Better Antivirus (MIT); see README acknowledgements.

## 2026-11-28 - OpenCode agent

- Summary: Brought the launch-analysis ideas from the `tlk-wymcmd` project into Watchdog. New modules decode command lines, verify Authenticode plus security catalogs, rebuild ancestor chains, attribute a launch to a persistence source, score risk with explicit reasons, label MITRE techniques, and read Windows event logs retroactively. Rules gained parent/ancestor/state/risk matching, actions, trap deadlines and a history dry-run. The UI can now catch up from Windows logs, show a coverage readout, and perform explicit, guarded process actions.
- Files touched:
  - `Cargo.toml` (version 0.1.0 -> 0.2.0; added `Win32_Security_Cryptography_Catalog`)
  - `src/decode.rs` (new) - command-line decoding and intent analysis
  - `src/signature.rs` (new) - Authenticode + security-catalog verification, PE subsystem check
  - `src/risk.rs` (new) - 0-100 risk score with factors
  - `src/attribution.rs` (new) - persistence source index, attribution, MITRE mapping
  - `src/forensic.rs` (new) - Security 4688/4689, Sysmon 1, PowerShell 4104 catch-up
  - `src/actions.rs` (new) - guarded kill / kill-tree / hide-window
  - `src/models.rs` - `Event.risk`, richer `AlertRule`, `RuleAction`
  - `src/store.rs` - `risk` column + migration, deterministic forensic IDs, `process_chain`, `process_start_before`
  - `src/collector.rs` - analysis on process start, ancestry tracking, catalog signatures, hidden-window heuristic, richer rule matching and actions, service binary paths, IFEO/Winlogon/Active Setup persistence
  - `src/app.rs` - launch-analysis detail pane, risk bar, decoded command, ATT&CK list, catch-up button, process actions with confirmation, expanded rule editor and history test
  - `src/main.rs` - module declarations
  - `README.md`, `BUILD.md` (new), `CHANGELOG.md` (new)
- Verification:
  - `cargo check` clean (no warnings)
  - `cargo test` - 6/6 pass (encoded command, `cmd /c` unwrap, download cradle, attribution argument-match, attribution false-positive guard, parent-based attribution)
  - `cargo build --release` -> `target\release\watchdog.exe`, 15,531,520 bytes
  - Launched as v0.2.0; `%LOCALAPPDATA%\Watchdog\logs\watchdog.log` showed `watchdog 0.2.0 starting` and `collector running`
  - Live DB check: `events.risk` column present; a generated hidden `-EncodedCommand` launch was recorded at risk 25 with factors `encoded command` (+15) and `interpreter asked to hide its window` (+10), the decoded script, and ATT&CK T1564.003 / T1027 / T1059.001; `powershell.exe` and `conhost.exe` verified as `signed` through the security catalog
  - UI screenshot: Overview coverage card read `30% (13099 / 43199 samples)`; Events tab showed the `Catch up from Windows logs` button and attribution text such as `started by Browser launch brave`
- Open items:
  - ETW remains intentionally absent; the retroactive path is event-log based.
  - Hidden-window detection is a heuristic (console image + no visible/conhost window + no visible ancestor). It is advisory and never drives an automatic kill.
  - Reading the Security log requires administrator; without it catch-up imports only Sysmon/PowerShell data.
