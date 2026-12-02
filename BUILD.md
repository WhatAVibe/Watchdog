# Build and release

## Requirements

- Rust / Cargo 1.97+ (MSVC toolchain)
- Windows 10/11 x64
- No .NET runtime, no WebView2 and no external services

## Build

```powershell
cargo test
cargo build --release
```

Output: `target\release\watchdog.exe`.

The binary uses `#![windows_subsystem = "windows"]`, so it never opens a console.

## Test

```powershell
cargo test
```

The unit tests cover command-line decoding, launch attribution, risk/scoring helpers,
SHA-256 vectors, bait handling, miner and clipboard validators, and an oplock self-test.
`cargo check` should be warning-free.

## Run

```powershell
Start-Process .\target\release\watchdog.exe
```

Data root: `%LOCALAPPDATA%\Watchdog`

| Path | Purpose |
| --- | --- |
| `watchdog.db` | SQLite history (events, samples, processes, connections, persistence, baits) |
| `config.json` | sensor intervals, retention, rules, trusted paths/hashes, sensitive paths |
| `logs\watchdog.log` | rotating log |
| `exports\`, `snapshots\` | manual exports and point-in-time JSON snapshots |

Startup failures are written to `%LOCALAPPDATA%\Watchdog\logs\startup-error.txt`.

## Version

The version source is `Cargo.toml`. For this release:

| Component | Version |
| --- | --- |
| Watchdog | 0.4.3 |

Bump the version before cutting a release. Never reuse a version number for a changed
binary.

## Feature notes for a release

- **Tray-first behaviour.** The X button hides the window; monitoring continues. Exit is
  explicit in the tray menu or the Exit button.
- **Interactive graphs.** Hover a graph for the value at that moment; click a point to
  load the closest process snapshot and see what was consuming CPU, RAM, disk or network.
- **Agent workflow.** Settings -> Agent / export writes a Markdown report and JSON bundle.
  A scheduled export can write a gzipped bundle to any local/synced folder.
- **Bait logging.** The Baits tab lists all retained bait and response events with the
  opener, bait kind, risk and action taken.
- **Notifications.** Tray balloons for alerts and bait hits, default on. Clicking one opens
  the related tab and selects the newest event.
- **More bait kinds.** Password list, wallet seed, 2FA codes, KeePass-shaped file, AWS
  credentials, Discord token, browser login data, SSH key and `.env`.
- **Alerts filtering.** Sort by risk/time/severity and hide zero-risk rows. **Mute new alerts**
  stops anomaly/rule spam at the collector; bait hits and responses still record.
- **Retention controls.** Delete after N days (default 7), never delete, or keep the
  database under a size cap. Compact now runs VACUUM.
- **Publisher extraction.** Signed binaries show the signer's simple display name when
  Windows exposes it.
- **Trusted hashes UI.** Pin an exact file by SHA-256 from the Processes tab or Settings.
- **Performance.** Default sample interval is 5 seconds; process refresh only pulls the
  fields the UI uses; thread counts and slow sensors are cached; file watching only scans
  configured sensitive paths.
- **Process detail on the right.** Selecting a PID opens the detail beside the table
  instead of at the bottom.

## Artifact

The build produces a single self-contained `target\release\watchdog.exe`. Do not ship
`watchdog.pdb`, `watchdog.d`, or the `.cargo-*` lock files next to it.

A staged copy for other people lives in `dist\`:

| File | Purpose |
| --- | --- |
| `watchdog-0.4.3-win-x64.exe` | single-file build |
| `watchdog-0.4.3-win-x64.exe.sha256` | exe hash |
| `watchdog-0.4.3-win-x64.zip` | exe + README/CHANGELOG/BUILD/HOW-IT-WORKS/LICENSE/THIRD-PARTY-NOTICES + exe hash |
| `watchdog-0.4.3-win-x64.zip.sha256` | zip hash |

To restage after a rebuild:

```powershell
$version = "0.4.3"
$name = "watchdog-$version-win-x64"
Copy-Item target\release\watchdog.exe "dist\$name.exe" -Force
(Get-FileHash "dist\$name.exe" -Algorithm SHA256).Hash + "  $name.exe" |
  Out-File "dist\$name.exe.sha256" -Encoding ascii
Copy-Item README.md, CHANGELOG.md, BUILD.md, HOW-IT-WORKS.md, LICENSE, THIRD-PARTY-NOTICES.md dist\
Compress-Archive -Path "dist\$name.exe", "dist\$name.exe.sha256", "dist\README.md", `
  "dist\CHANGELOG.md", "dist\BUILD.md", "dist\HOW-IT-WORKS.md", "dist\LICENSE", `
  "dist\THIRD-PARTY-NOTICES.md" -DestinationPath "dist\$name.zip" -Force
(Get-FileHash "dist\$name.zip" -Algorithm SHA256).Hash + "  $name.zip" |
  Out-File "dist\$name.zip.sha256" -Encoding ascii
```

The exe is unsigned, so SmartScreen will show "Windows protected your PC" on first run
for people who download it. Sign it with an Authenticode certificate before distributing
broadly. First run creates `%LOCALAPPDATA%\Watchdog` and, by default, enables autostart
through `HKCU\...\Run`; turn that off in Settings or set `"autostart": false` in
`config.json` if the people receiving it should not get a startup entry.

## Release checklist

1. `cargo fmt --check`
2. `cargo check`
3. `cargo test`
4. `cargo build --release`
5. Launch the exe and smoke-test: tray icon, Overview graphs, Processes detail, Events
   correlation, Baits tab, Alerts filter, Settings tooltips, close-to-tray, Exit.
6. Record measured values (exe size, hash, test count) in `CHANGELOG.md`.
7. Bump `Cargo.toml` if the binary changed.
8. Stage `dist\` and verify both SHA-256 files.
9. Tag, push the tag, and let the GitHub Actions release workflow attach the assets.
