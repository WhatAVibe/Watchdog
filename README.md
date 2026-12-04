# Watchdog

**A local, tray-resident Windows activity monitor and tripwire.**

Watchdog records what starts on your PC, what it launched, where it came from, what it touched, and what it did next. It keeps a local SQLite history, shows live and historical activity in a dark desktop UI, and can plant decoy files that catch a stealer in the act.

- No cloud account, no telemetry, no server dependency.
- Runs from the tray with no console window.
- Built for two audiences: a person who wants a plain answer to "what just happened?", and an AI agent that needs a readable log dump.
- Windows 10/11 x64. One self-contained executable.

![Watchdog overview](docs/screenshots/overview.png)

## Screenshots

| | |
|---|---|
| **Overview** - live metrics and interactive history | **Process detail** - signature, publisher, ancestry, trust and actions |
| ![Overview](docs/screenshots/overview.png) | ![Process detail](docs/screenshots/processes-detail.png) |
| **Events** - risk, correlation and launch context | **Alerts** - sort by risk and hide zero-risk noise |
| ![Events](docs/screenshots/events-detail.png) | ![Alerts](docs/screenshots/alerts.png) |
| **Baits** - bait activity and response | **Settings** - grouped options with hover explanations |
| ![Baits](docs/screenshots/baits.png) | ![Settings](docs/screenshots/settings-tooltip.png) |

## What it does

- **Process launches** - command line, executable path, parent, user, start time, threads, signature and publisher.
- **Launch context** - rebuilds the ancestor chain even after the parent exits, matches the launch to Run keys, services, scheduled tasks, startup shortcuts, WMI subscriptions, IFEO, Winlogon and Active Setup, and labels a confidence.
- **Risk score** - a 0-100 score with explicit reasons: unsigned binaries, hidden windows, Temp/Downloads/AppData paths, encoded commands, download cradles, LOLBins, elevation and ancestry.
- **MITRE ATT&CK** - technique IDs only when the evidence already establishes them.
- **Network** - live TCP/UDP connections by owning PID, DNS queries, and estimated per-process traffic.
- **Events** - short-lived processes, unusual modules, new persistence, file changes in paths you choose, and optional clipboard hashes.
- **Alerts and rules** - configurable process/command/parent/ancestor/state/risk rules with log, notify, freeze, kill, kill-tree or hide actions.
- **Bait tripwire (optional)** - decoy password lists, wallet seeds, 2FA codes, KeePass-shaped files, AWS credentials, Discord tokens, browser login files, SSH keys and `.env` files. A Windows opportunistic lock identifies the program that opens one and freezes or ends it according to the response preset.
- **Miner and clipboard signals** - known miner binaries/stratum URLs, mining-pool DNS lookups, and an opt-in wallet-address clipboard swap check.
- **Exports** - CSV/JSON events, full JSON snapshots, a Markdown agent report, and a gzipped agent bundle that can be written to a synced folder on a schedule.

## Is it safe to use?

Watchdog is a **local monitoring tool**, not an antivirus. It is designed to be transparent:

- It stores data under `%LOCALAPPDATA%\Watchdog` and does not upload anything by default.
- It does not include a kernel driver, a SYSTEM service, network blocking, quarantine or a cloud backend.
- Bait files are only created when the path does not already exist. A real `.aws`, `.ssh`, Discord or Chrome file is never overwritten.
- The bait guard runs only while Watchdog is running. It is a tripwire, not a shield. Keep Windows Defender on.
- The executable is unsigned in this build. Windows SmartScreen may warn on first run; verify the SHA-256 published with the release.

The full internal design - threads, Windows APIs, oplock/thread-wake guard, database schema, rules and limitations - is in **[HOW-IT-WORKS.md](HOW-IT-WORKS.md)**.

## CPU and disk usage

Watchdog logs a lot. It is deliberately configurable because "everything" has a cost.

- The default sample interval is **5 seconds**. That is the lightweight setting. A 1-second interval is available, but it is noticeably heavier.
- Process and connection snapshots default to every 60 seconds, retained for 24 hours.
- GPU and temperature sensors refresh every 15 seconds. Full persistence scans run every 15 minutes.
- File watching only scans the folders you list under **Sensitive paths**, plus the Startup folder. It does not walk all of Program Files or AppData.
- The UI refreshes every 5 seconds and stops database/UI work while hidden in the tray.
- The database is pruned hourly according to your retention mode. Default is **7 days**. You can choose **Never delete** or **Keep under a size limit** instead.
- `Why is my PC slow?` and the process detail pane are on-demand; they do not run in the background.

If Watchdog feels heavy, raise the sample interval to 10-15 seconds, turn off DNS or persistence watching, and use the size-based retention mode. The Overview coverage card tells you whether samples are arriving at the expected rate.

## Install and run

1. Download `watchdog-<version>-win-x64.zip` from the GitHub release.
2. Verify the SHA-256 in the same release against the zip you downloaded:

   ```powershell
   Get-FileHash .\watchdog-0.4.4-win-x64.zip -Algorithm SHA256
   ```

3. Extract the zip and run `watchdog.exe`.
4. If SmartScreen appears, choose **More info -> Run anyway** only after verifying the hash.

The window is hidden on first launch by default. Right-click or left-click the tray icon to open Watchdog, open logs, hide the window, pause/resume capture, or exit.

**The X button hides the window to the tray. It does not stop monitoring.** Use **Exit Watchdog** in the tray menu or the **Exit** button to stop.

Clicking a Watchdog tray notification opens the window on the related tab and selects the newest matching event: bait hits open **Baits**, other alerts open **Alerts**.

Autostart is enabled by default through `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Watchdog`. Turn it off in Settings or remove that value if you do not want a startup entry.

## Using the UI

| Tab | What it is for |
|---|---|
| **Overview** | Live metrics, coverage, the "Why is my PC slow?" report, and CPU/memory/network/disk graphs. Hover a graph for the value at that moment; click a point to see the processes that were running then. |
| **Processes** | Sortable process table with CPU/RAM/disk/network. Click a PID and the detail opens on the right: path, command line, parent, user, signature/publisher, SHA-256, trust status, ancestry, history graphs and actions. |
| **Network** | Connections by process/PID/protocol/local/remote/state, plus DNS queries. |
| **Events** | The full timeline with search, severity, risk, sorting and ±5-second correlation. Click an event for decoded commands, risk factors, attribution, ATT&CK labels, related activity and guarded actions. |
| **Persistence** | Current Run keys, services, scheduled tasks, WMI subscriptions, IFEO, Winlogon and Active Setup entries. |
| **Baits** | The bait list, guard health, recent bait/response events, response preset, miner/clipboard toggles and diagnostics. |
| **Alerts** | Alerts sorted by risk/time/severity, a minimum-risk filter, hide-zero-risk, a **Mute new alerts** switch, and the rule editor with "test against history". |
| **Settings** | Capture, storage/retention, agent export, notifications/privacy, trusted paths and hashes, sensitive paths, Windows auditing, diagnostics and About. Every setting has a hover explanation. |

## For AI agents and log review

Watchdog is built for the "a command window flashed and closed" workflow. The user can hand an agent a dump and ask what happened.

- **Agent report** (Settings -> Agent / export, or Events -> Export agent report) writes a Markdown timeline with a "what to look for first" section and the launch context for every event.
- **Agent bundle** writes JSON with a schema header, time range, counts, process snapshots, events and samples. The automatic export writes the same bundle gzipped to a folder you choose.
- **Auto-export** is a local or synced folder, not a built-in cloud account. Point it at Syncthing, OneDrive, a network share or anything else that syncs files. Watchdog writes `watchdog-agent-<timestamp>.json.gz` there on the interval you set.
- **Copy agent report** puts the Markdown on the clipboard.
- The JSON `kind` values are stable snake_case strings (`process_start`, `process_exit`, `bait`, `response`, etc.). `risk` is 0-100. `detail` is the human summary. `extra` carries decoded commands, signatures, attribution, response actions and MITRE labels.

A useful prompt for an agent:

> Read the attached Watchdog agent report. Identify the process that opened the short-lived console window, what launched it, whether the binary is signed, whether it read a bait, and what Watchdog did in response. Quote the relevant events with timestamps.

## Data and retention

Root: `%LOCALAPPDATA%\Watchdog`

| Path | Purpose |
|---|---|
| `watchdog.db` | SQLite history: events, samples, processes, connections, persistence, baits |
| `config.json` | Capture intervals, retention, rules, trusted paths/hashes, sensitive paths |
| `exports\` | CSV/JSON exports, agent reports and agent bundles |
| `snapshots\` | Point-in-time JSON snapshots, pruned automatically |
| `logs\` | `watchdog.log` plus startup/error files |

Retention is under **Settings -> Storage and retention**:

- **Delete after N days** (default 7).
- **Never delete automatically**.
- **Keep the database under a size limit** (default 2 GB); the oldest rows are removed and the file is compacted.
- **Compact database now** runs `VACUUM` and reclaims free pages.

## Bait tripwire

The Baits tab plants decoys in the places infostealers sweep. Watchdog holds a Windows opportunistic lock on each file. When a program opens one, Windows pauses it inside the open, and Watchdog identifies it by the thread that wakes (or the handle a non-blocking open leaves), classifies it, and applies the response preset:

| Preset | Critical | Warning |
|---|---|---|
| Alert only | record | record |
| **Balanced** (default) | freeze the process tree | record |
| Strict | end the process tree | freeze |

An unsigned program in a user-writable folder, a script host or LOLBin, a runtime running a script from Desktop/Downloads/Temp, or a program that touches several different baits within two minutes is critical. Signed, installed software is only noted. Defender and the search indexer are ignored.

Every bait/response event has **Freeze**, **Resume** and **End tree** actions. **Trust this program** adds its path to the trusted list. Prefer **Trust this SHA-256** when you only trust one build.

A bait is a tripwire, not a shield. It only catches a program that goes looking; it does not scan files, block traffic or replace Defender.

## Windows auditing

**Settings -> Windows auditing** turns on native Windows process creation/termination auditing and the command-line policy value, so Watchdog can import launches that happened while it was not running.

It requires UAC because `auditpol` and the `HKLM` policy value are system-wide. Watchdog asks Windows for elevation; it does not store a password.

Disabling removes the process audit policy and the command-line value, but leaves the DNS-Client, Task Scheduler, PowerShell, Defender and Shell-Core operational logs enabled so the Network tab keeps working. The Security channel still needs administrator rights to read; the other channels are best-effort.

## Sensitive paths and trusted programs

- **Sensitive paths** are the folders or files Watchdog watches for new, changed or deleted files. Use a path you care about, not a whole drive. `%USERPROFILE%`, `%APPDATA%` and `%LOCALAPPDATA%` are expanded.
- **Trusted program paths** are programs that are never frozen or ended for touching a bait. A folder entry matches that folder and its children, not a similarly named folder next door.
- **Trusted SHA-256 hashes** pin one exact file.

## Uninstall / clean removal

1. In Watchdog, open **Baits** and press **Remove all baits** before deleting the data folder.
2. Turn off **Start Watchdog when I sign in** in Settings (or delete `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Watchdog`).
3. Exit Watchdog from the tray.
4. Delete `%LOCALAPPDATA%\Watchdog`.

## Build from source

Requirements: Rust 1.97+ with the MSVC toolchain, Windows 10/11 x64.

```powershell
cargo test
cargo build --release
```

Output: `target\release\watchdog.exe`.

The binary uses `#![windows_subsystem = "windows"]`, so it never opens a console. Startup failures are written to `%LOCALAPPDATA%\Watchdog\logs\startup-error.txt`. See **[BUILD.md](BUILD.md)** for the release checklist and artifact layout.

## License and notices

Watchdog is licensed under **GPL-3.0-or-later**. See [LICENSE](LICENSE).

Copyright (c) 2026 WhatAVibe.

The bait/tripwire design and the opportunistic-lock + thread-wake opener identification are adapted from [A Better Antivirus](https://github.com/vulnix0x4/a-better-antivirus) (MIT). Launch-analysis ideas are adapted from [tlk-wymcmd](https://github.com/Talkdedsec/tlk-wymcmd). See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for the upstream notices.

Contact: **admin@whatavibe.net**  
Repository: **https://github.com/WhatAVibe/Watchdog**

Watchdog is a personal project. It is provided as-is, with no warranty and no guarantee that it will detect every threat. Do not rely on it as your only security control.
