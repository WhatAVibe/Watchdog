# How Watchdog works

This is the internals document: what runs, when, which Windows APIs are used, what is written to disk, and where the sharp edges are. It describes Watchdog 0.3.0.

Watchdog is a single tray process. It is deliberately **not** a service and has **no kernel driver**. It polls Windows, reads event logs and registry state, holds opportunistic locks on optional decoy files, and writes everything to a local SQLite database. There is no network code, no telemetry and no auto-update.

---

## 1. Design goals

- **Low footprint.** A 5 s poll by default, cached slow sensors and targeted process refresh; no continuous broad file scanning; no idle network.
- **Local only.** The binary contains no HTTP client. DNS lookups, event logs and signatures are read locally.
- **Reversible.** Stop the tray app and the collector stops. Pausing capture is one click. Uninstall removes the autostart value and the data folder.
- **Optional tripwire.** The bait guard is off until you plant baits. It is an extra layer that runs beside Defender, not a replacement.
- **Honest answers.** A verdict carries its source and reasons; an unknown value is shown as unknown rather than guessed.

---

## 2. Process and thread model

```
watchdog.exe
├── UI thread            eframe/egui window; hidden when started in the tray; refreshes data every 5 s
├── tray thread          hidden Win32 window, Shell_NotifyIcon menu and balloon-click handling
├── notifier thread      polls status and raises tray balloons even while the UI is hidden
├── collector thread     the poller: samples, events, rules, database writes
└── guard threads        one per planted bait; only while the bait guard is armed
```

- The collector and tray are started from `main` before the UI.
- With `show_window_on_start = false` (the default), the UI paints one complete frame and then hides to the tray. The collector, tray, guard and notification poller run the whole time, so a notification can open the window later.
- The guard is started and stopped by the collector. It is not a separate process.
- A single `Arc<Mutex<Store>>` serialises SQLite access between the collector, the guard and the UI.

### Startup order

1. Resolve `%LOCALAPPDATA%\Watchdog` and open the rotating log.
2. Load `config.json` (missing fields take defaults).
3. Register/unregister autostart in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` with `reg.exe`.
4. Open `watchdog.db` (WAL mode).
5. Start the collector and the tray.
6. Create the UI, paint one frame, then hide to the tray unless `show_window_on_start` is true. Hidden mode still polls status for tray notifications.

### Shutdown

Tray **Exit** (or the **Exit** button) sets the shutdown flag, stops the tray, stops the guard (joining its watcher threads) and lets the collector exit. Closing the window with **X** only hides it; monitoring and the guard continue. **Pause** stops collection but leaves the tray and guard running, because the guard is a separate protection path. The guard follows `baits_enabled` and the bait list, not the pause button.

---

## 3. The collector loop

Default interval: **5000 ms** (`sample_interval_ms`, clamped 1000..60000).

Every tick:

1. Re-read `config`.
2. `manage_guard`: every 5 s, reconcile the running guard with the bait table and `baits_enabled`.
3. Refresh the fields the UI uses (CPU, memory, disk usage, exe/cmd/user on first sight); GPU and temperature sensors refresh every 15 s.
4. Read TCP/UDP owner tables.
5. Build `ProcessInfo` rows for every process with one snapshot timestamp; thread counts are cached for 15 s.
6. Update the in-memory ancestor map and visible-window set (visible windows every 5 s).
7. Generate process start/exit events and anomalies, including the short-lived-child burst detector.
8. Generate socket/window/DNS events (DNS at most every 30 s, windows at most every 3 s).
9. Refresh persistence every 900 s.
10. Scan only the configured sensitive paths every 30 s.
11. Read the clipboard if `clipboard` or `clipboard_swap` is on.
12. Prune old rows once an hour according to the retention mode; prune snapshot files too.
13. Build the system sample.
14. Apply rules, then miner responses.
15. Insert the sample, process/connection snapshots (every `snapshot_interval_ms`, default 60 s) and events.
16. Write a JSON snapshot at most every 30 s when an anomaly/alert/bait/response exists.
17. Auto-export a gzipped agent bundle when configured.
18. Publish a `CollectorStatus` snapshot for the UI.

While **paused**, the loop skips steps 3-17 and only updates `status.paused`.

---

## 4. Data sources

### 4.1 sysinfo (polling)

- CPU total and per-core usage, core frequency, memory and commit, process count.
- Per process: pid, parent, name, exe path, command line, user, start time, CPU %, memory, disk read/write, thread count.
- Network interfaces: total received/transmitted bytes.
- GPUs: usage and VRAM when the driver exposes it; temperatures from `Components`.

Per-process network rates are **estimated** by dividing the global NIC rate by the share of that process's active connections. True per-PID byte accounting would need ETW or `GetPerTcpConnectionEStats`; it is not implemented.

### 4.2 Win32 calls

| Area | API |
|---|---|
| Process image / path | `OpenProcess`, `QueryFullProcessImageNameW` |
| Process tree | Toolhelp `CreateToolhelp32Snapshot`, `Process32FirstW/NextW` |
| Thread count | Toolhelp `Thread32First/Next` |
| Loaded modules | Toolhelp `Module32First/Next` (unusual-module check) |
| TCP/UDP owners | `GetExtendedTcpTable`, `GetExtendedUdpTable` |
| Visible windows | `EnumWindows`, `GetWindowTextW`, `GetWindowThreadProcessId`, `IsWindowVisible` |
| Elevation | `OpenProcessToken`, `GetTokenInformation(TokenElevation)` |
| Signature | `WinVerifyTrustEx` + `CryptCATAdmin*` catalog lookup |
| Clipboard | `OpenClipboard`, `GetClipboardData`, `GetClipboardOwner` |
| Process response | `OpenProcess`, `TerminateProcess`, `NtSuspendProcess`/`NtResumeProcess` (loaded from `ntdll`) |
| Bait guard | `CreateFileW`, `DeviceIoControl(FSCTL_REQUEST_OPLOCK)`, `NtQueryInformationFile`, `NtQuerySystemInformation` |

### 4.3 Event logs

- **DNS Client/Operational** (event 3006/3008) is polled every 30 s in reverse order, with EventRecordID deduplication. This feeds the Network tab and miner pool detection.
- **Catch up from Windows logs** (Events tab) reads, for the selected time range:
  - Security **4688/4689** (process creation/termination, with command line if auditing enables it),
  - Sysmon **1** when Sysmon is installed,
  - PowerShell **4104** script blocks.
- Catch-up uses deterministic IDs (`forensic:<channel>:<record>`) so re-importing does not duplicate rows. Reading the Security channel needs administrator; the other channels are best-effort.
- Reading the Security log is a retroactive path. It is not the primary detection path.

### 4.4 Persistence sources

- `HKCU`/`HKLM` Run and RunOnce.
- Startup folder.
- Services via `EnumServicesStatusExW`; the binary path comes from `QueryServiceConfigW`.
- Scheduled tasks via `schtasks.exe /query /fo LIST /v`.
- WMI subscriptions via `Get-CimInstance` in `root\subscription`.
- IFEO `Debugger` entries.
- Winlogon `Shell` and `Userinit`.
- Active Setup `StubPath`.
- Extra paths listed in `sensitive_paths`.

The set is fingerprinted; additions/removals become `persistence` events. The same inventory is indexed for launch attribution.

---

## 5. Launch analysis pipeline

When a process is new (pid not in the in-memory map), the collector builds one `process_start` event:

1. **Ancestry.** A 30-minute map of pid -> (parent, name, path, command line, start) is kept. The chain survives a parent that already exited.
2. **Command decoding** (`decode.rs`):
   - PowerShell `-EncodedCommand`/`-enc`/`-ec`/`-e` base64 (UTF-16LE first, UTF-8 fallback), `cmd /c`/`/k` unwrap.
   - Flags: `-ExecutionPolicy Bypass`, `-WindowStyle Hidden`, `-NoProfile`, `-NonInteractive`.
   - Reasons: `encoded_command`, `hidden_interpreter`, `policy_bypass`, `download_cradle`, `in_memory`, `lolbin`, `cmd_wrapper`.
   - ATT&CK: T1027, T1059.001, T1105, T1218, T1564.003.
3. **Signature** (`signature.rs`): embedded Authenticode via `WinVerifyTrustEx`; if there is no embedded signature, the security catalog is checked by file hash (`CryptCATAdminAcquireContext` -> `CalcHashFromFileHandle` -> `EnumCatalogFromHash`). Status is `signed`, `unsigned`, `invalid`, `expired` or `unknown`. Publisher names are not extracted in this version.
4. **Console image.** The PE optional header's Subsystem field is read: 3 = console. This is used by the hidden-window heuristic.
5. **Hidden window.** A console image is flagged hidden when it has no visible window, and neither its parent nor any ancestor owns one. `conhost.exe` is mapped back to its parent so a normal console started from Explorer is not called hidden.
6. **Attribution** (`attribution.rs`): the persistence inventory is turned into a source index. A launch is credited to a scheduled task/Run key/service/startup/WMI/IFEO/Winlogon/Active Setup entry only when the executable matches **and** arguments agree (or the path appears in the entry). Confidence is `certain`, `high` or `inferred`. Without a source, parent heuristics explain launches from Explorer, a terminal, a service host, Task Scheduler, an installer, Office, a browser or a COM surrogate.
7. **Risk** (`risk.rs`): 0-100 with explicit factors. Weights: unsigned 30, hidden 25, temp path 20, download cradle 25, in-memory 20, encoded command 15, LOLBin 15, unusual path 15, policy bypass 10, elevated 10, no parent 10, recently created 10, hidden interpreter 10, short-lived 5. The score is mapped to the older severity buckets 0-3 for compatibility.
8. **ATT&CK.** Techniques already established by the evidence are listed; nothing is inferred beyond the finding.
9. **Miner signal** (see 6.4) is folded in.

The event's `extra` JSON carries the decoded command, flags, signature status/detail, ancestors, attribution, risk factors, techniques, hidden/elevated/temp flags, parent name and miner confidence. Exit events carry the same analysis plus lifetime; a process that lived at most `short_lived_ms` also produces an anomaly.

---

## 6. The tripwire (baits, guard, response)

### 6.1 Bait catalog

`baits.rs` plants only when a path does not already exist:

| Kind | Where | Shape |
|---|---|---|
| passwords | Desktop | `passwords-<6>.txt` |
| wallet | Documents | `wallet-recovery-<6>.txt` |
| keepass | Documents | `Passwords-<6>.kdbx` (text decoy) |
| twofactor | Downloads | `2fa-backup-codes-<6>.txt` |
| aws | `%USERPROFILE%\.aws\credentials` | only if `.aws` does not exist |
| discord | `%APPDATA%\discord\Local Storage\leveldb\000003.log` | only if `discord` does not exist |
| exodus | `%APPDATA%\Exodus\exodus.wallet\seed.seco` | only if `Exodus` does not exist |

Names use a random six-character suffix. A real file is never overwritten; an app folder that already exists is never touched. The bait list lives in the `baits` table; **Remove all baits** deletes only files Watchdog planted.

### 6.2 Oplock guard

For each bait, a watcher thread does the following:

1. `CreateFileW` (read access, all sharing, `FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS`).
2. `CreateEventW` (manual reset) and an `OVERLAPPED` pointing at it.
3. `DeviceIoControl(FSCTL_REQUEST_OPLOCK = 0x00090240)` with level `0x7` (read/cache/handle/write) and `OPLOCK_FLAG_REQUEST`.
   - `ERROR_IO_PENDING` means the oplock is held.
   - An immediate success or another error means it could not be held; retry after 1 s.
4. `WaitForSingleObject` on the event with a 500 ms timeout (so shutdown is responsive).
5. On a break, the opener is paused inside its `open()`.

Windows does not name the opener, so the guard identifies it by two independent signals:

- **Thread wake.** It records the kernel tick (`KUSER_SHARED_DATA.TickCount` at `0x7FFE0320`), then samples all threads via `NtQuerySystemInformation(SystemProcessInformation = 5)`. It keeps threads that entered a kernel wait (`State = 5`, `WaitReason = 0`) at the break and are still in the same wait after a 60 ms settle. It releases the oplock and samples again 3 ms later: the opener is the thread whose wait ended. One PID is an identification; several PIDs are ambiguous and left alone.
- **Holder fallback.** A "ghost" open (`FILE_COMPLETE_IF_OPLOCKED`) never pauses. The guard queries `NtQueryInformationFile(FileProcessIdsUsingFileInformation = 47)` on the guard handle after the settle window; a single new holder is the opener. If the holder appears only after release, the file is reopened attribute-only and queried again.

If no opener can be identified, the break is logged and no process is touched. If a program keeps the bait open, the oplock cannot be re-armed; the watcher retries every second and logs once.

The `SYSTEM_PROCESS_INFORMATION` offsets used (x64/arm64) are: process header 0x100, thread count 0x04, pid 0x50; thread entry 0x50, wait time 0x18, tid 0x30, context switches 0x40, state 0x44, wait reason 0x48.

After a hit the watcher waits 150 ms and re-arms. If the frozen process still holds the file, the watcher keeps retrying until it lets go.

### 6.3 Classification

`classify.rs` assigns a tier:

- **Ignored:** Defender paths, Search indexer/hosts, `watchdog.exe`, protected Windows processes by real path (csrss, lsass, services, wininit, winlogon, smss, svchost, explorer, dwm, MsMpEng, etc.).
- **Critical:** script hosts/LOLBins (PowerShell, cmd, wscript, mshta, rundll32, certutil, msbuild, AppLaunch, ...); runtimes (`python`, `node`, `java`, ...) running a script from Desktop/Downloads/Temp; unsigned program in a user-writable folder; unsigned program in the Windows folder.
- **Warn:** signed program in a user folder; signed Windows component with no reason to read app data; unsigned Program Files; unknown signature in a user folder.
- **Info:** signed installed software; kernel/network-share processes; ignored processes.

A **sweep** is separate: three or more different bait kinds touched by one process within 120 s, or three hits of the same kind within 120 s, escalates to critical regardless of signature, because a real app reads its own data, not several apps' data.

### 6.4 Hit handling

`guard.rs` builds a `bait` event with:

- bait id/kind/path, access mask and whether Windows reported it,
- tier and reasons, signature status/detail, SHA-256 of the image,
- pid, image path, command line, parent name,
- `guard: "oplock"`, and `exited_before_inspection` when the process was gone,
- the response action and result.

Then it applies the preset:

| Preset | Critical | Warning |
| --- | --- | --- |
| `alertonly` | record | record |
| `balanced` (default) | `suspend_tree` | record |
| `strict` | `kill_tree` | `suspend_tree` |

`actions.rs` protects critical Windows processes (and Watchdog itself) by name and real path. `suspend_tree` walks the Toolhelp snapshot root-first and calls `NtSuspendProcess`; `kill_tree` kills leaves first, then the root. A response is applied at most once per pid per 60 s. A `response` event is written for every action that is not `none`/`alert`.

**Fast readers:** the guard does not hold the opener after it classifies it. A program that reads and exits in a few milliseconds can finish before the suspend lands. The hit is still recorded, with `exited_before_inspection: true` and the pid.

### 6.5 Miner and clipboard signals

- **Miner command line:** known miner binary names (`xmrig`, `ethminer`, `nbminer`, ...), `stratum+tcp://`/`+ssl`, `--donate-level`, `cryptonight`, `randomx`, `--algo=`, `--coin=`, and pool hostnames.
  - `miner_confidence: high` only for a known miner binary or an unsigned program. Only high-confidence hits are auto-responded to; a signed tool that merely mentions a pool gets a low-confidence factor and no response.
- **Miner DNS:** DNS queries matching the pool list produce a critical `anomaly` (`miner_dns`) with risk 100. There is no DNS trap or fake pool: Watchdog observes, it does not intercept.
- **Clipboard swap (opt-in):** when the clipboard text changes, `clipbait.rs` validates a crypto address (Bitcoin base58/bech32, Ethereum, Monero, Litecoin, Tron). If a different address of the same coin replaces the previous one, it emits a `bait` event, names the clipboard owner (`GetClipboardOwner` -> pid) and applies the preset. Clipboard text is held in memory only while the check is enabled and is never written to SQLite.

### 6.6 Trust

`trusted_paths` is a config list of case-insensitive path prefixes. A matching program is downgraded to `info` and never frozen. `trusted_hashes` is read by the guard (`sha256` of the image) but has no UI yet.

---

## 7. Rules

`AlertRule` fields:

- `match_process`, `match_cmd`, `match_parent`, `match_ancestor`: case-insensitive `|`-separated substrings.
- `unusual_path`, `hidden_window`, `elevated`, `in_temp`, `unsigned_only`.
- `min_severity` (0-4) and `min_risk` (0-100).
- `min_lifetime_ms`: despite the name, this is the **maximum** lifetime; a rule with it set fires on `process_exit` only. A rule without it fires on `process_start`.
- `expires_at`: a trap deadline (Unix ms); expired rules are skipped.
- `action`: `log`, `notify`, `kill`, `kill tree`, `hide window`. Actions run only at start time.

**Test against history** evaluates every enabled rule against the stored events in the current range using the same matcher and reports how often it would have fired. **Save rules** writes `config.json`.

Rules never override the protected-process guard; a kill/hide action on a protected pid is refused by `actions.rs`.

---

## 8. Storage

`watchdog.db` uses SQLite WAL (`synchronous=NORMAL`, memory temp store, 64 MB journal cap, incremental vacuum).

| Table | Key | Contents |
| --- | --- | --- |
| `events` | `id` | ts, kind, severity, risk, pid, process, cmd, detail, extra JSON, path, parent, lifetime |
| `samples` | `ts` | CPU, cores/freqs, memory, commit, disk, network, process count, temps, GPU |
| `procs` | `(ts, pid)` | process snapshot at the snapshot interval |
| `conns` | - | connection snapshot |
| `persistence` | fingerprint | current autostart inventory |
| `baits` | `id` | kind, path, created, active |

Event kinds actually emitted: `process_start`, `process_exit`, `dns`, `persistence`, `file_change`, `window`, `bait`, `response`, `anomaly`, `alert`, `system`. The enum also reserves `network_connect`, `network_disconnect` and `snapshot` for future use; do not build a filter that assumes they are present.

There is a migration that adds `events.risk` to an older database (`ALTER TABLE` after a `PRAGMA table_info` check).

Retention: **Delete after N days** (default 7), **Never delete**, or **Keep under a size cap**. Process/connection snapshots default to 24 h. Pruning runs hourly. **Compact now** runs `VACUUM`. Exports are CSV, JSON, a full JSON snapshot, a Markdown agent report and a JSON agent bundle in `exports\`; manual snapshots go to `snapshots\` and are pruned automatically.

The database is the handoff point: the collector and guard write, the UI reads, and nothing else is shared.

---

## 9. The UI

Tabs:

- **Overview** - CPU/RAM/GPU/network/disk cards, coverage, bait guard, threat count, interactive CPU/memory/network/disk history (hover for value, click for the process snapshot), "Why is my PC slow?", "Explain last launch", snapshot, "Open baits".
- **Processes** - sortable process table with a filter; the selected PID opens on the right with path, command line, parent, user, signature/publisher, SHA-256, trust status, ancestry and history graphs; Freeze/Resume/End process/End tree/Hide window with confirmation.
- **Network** - global rates, per-connection owner/protocol/address/state/estimated bytes, DNS log.
- **Events** - searchable event table, severity/risk filter, sorting, correlate +/-5 s with a visible "Show all events" banner, CSV/JSON/full/agent export, **Catch up from Windows logs**.
- **Persistence** - the current autostart inventory and the number of sources indexed for attribution.
- **Baits** - guard status/notes, plant/repair/remove, response preset, miner/clipboard toggles, bait table, recent bait/response activity, guard self-test.
- **Alerts** - alert/bait/response feed sortable by risk/time/severity, hide-zero-risk, event detail, rule editor and history test.
- **Settings** - grouped Capture, Storage/retention, Agent/export, Notifications/privacy, Trusted paths/hashes/sensitive paths, Windows auditing, Diagnostics, About. Every option has a hover explanation.

Refresh is every 5 s while the window is visible. When hidden or minimized, UI/database work stops; the collector, guard and notifier keep running. Tray actions: Open, Open logs folder, Hide window, Pause/resume capture, Exit. Clicking a balloon opens the related tab: bait hits open **Baits**; other alerts open **Alerts**.

---

## 10. Configuration

`%LOCALAPPDATA%\Watchdog\config.json` (defaults):

| Field | Default | Meaning |
| --- | --- | --- |
| `sample_interval_ms` | 5000 | collector tick (1000..60000) |
| `snapshot_interval_ms` | 60000 | process/connection snapshot cadence (5..300 s) |
| `retention_mode` | `days` | `days`, `never` or `size` |
| `retention_days` | 7 | events/samples when mode is `days` |
| `database_max_mb` | 2048 | cap when mode is `size` |
| `snapshot_retention_hours` | 24 | process/connection snapshots |
| `short_lived_ms` | 2000 | short-lived anomaly threshold |
| `network_spike_mbps` | 20 | high-network anomaly threshold |
| `clipboard` | false | log clipboard changes as FNV-1a hashes only |
| `clipboard_swap` | false | wallet-address swap detection (reads text in memory) |
| `clipboard_swap_ignore` | empty | process names/paths that are allowed to touch the clipboard |
| `dns_events` | true | read DNS Client log |
| `file_watch` | true | scan only the configured sensitive paths |
| `persistence_watch` | true | refresh autostart inventory every 15 min |
| `notifications` | true | tray balloon on alerts and bait hits |
| `alerts_muted` | false | stop new anomaly/rule Alert rows and notifications |
| `auto_export_dir` / `auto_export_minutes` | empty / 0 | gzipped agent bundle destination and interval |
| `agent_mode` | false | auto-run the investigation when an alert fires |
| `show_window_on_start` | false | show the UI instead of starting in the tray |
| `autostart` | true | HKCU Run value |
| `baits_enabled` | false | arm the bait guard |
| `response_preset` | `balanced` | alertonly / balanced / strict |
| `miner_detection` | true | command-line/DNS miner signals |
| `trusted_paths` / `trusted_hashes` | empty | never freeze matching programs/files |
| `rules` | one short-lived console rule | alert rules |
| `sensitive_paths` | empty | extra folders scanned for changes |

There is no `WYMCMD_HOME`; the data root is fixed at `%LOCALAPPDATA%\Watchdog`.

---

## 11. What is intentionally not here

- **No service, no kernel driver.** The guard only protects while Watchdog runs.
- **No network blocking, isolation or quarantine.** Response is suspend or kill tree.
- **No ETW collector.** The DNS/event-log paths are used instead; ETW is a future option.
- **No WFP/firewall rules, no fake mining pool, no DNS interception.**
- **No auto-update and no telemetry.**
- **Publisher extraction is best-effort.** Embedded signers expose a simple display name; catalog-only signatures usually do not.

---

## 12. Security posture and limitations

- Everything is local. The only writes are the data folder, the autostart value, the SQLite database, exports/snapshots and (when you plant them) bait files.
- The auditing toggle elevates via a UAC prompt and runs a PowerShell one-liner (`-ExecutionPolicy Bypass -WindowStyle Hidden`). That string is one reason antivirus tools may look twice at the binary; it is not malicious, but it is a common malware pattern.
- The bait templates, miner pool names and process-suspension APIs are dual-use strings. Static scanners may flag the unsigned binary. This is a false positive, not an infection; signing the binary and moving the lists/templates into sidecar data files reduces it.
- The guard sees an **open**, not what was read. A very fast reader can exit before the suspend. A program that keeps a bait open prevents re-arming until it lets go. An ambiguous wake is logged but not attributed.
- Trust is a path prefix. It is weaker than signer+hash pinning; use it for your own scripts/backup tools.
- Miner and clipboard detection are heuristics. A signed tool that merely mentions a pool is not auto-frozen.
- The UI stops refreshing while hidden; the collector and guard do not.
- Defender remains the primary antivirus. Watchdog is a tripwire for what gets past it.

---

## 13. File map

| File | Responsibility |
| --- | --- |
| `main.rs` | startup, paths, logging, autostart, threads, eframe |
| `app.rs` | UI, tabs, exports, rule editor, actions, Baits tab |
| `collector.rs` | polling loop, events, rules, guard lifecycle, status |
| `guard.rs` | oplock guard, thread sampler, ghost/holder detection, hit handling |
| `baits.rs` | decoy catalog, planting/repair/removal, fingerprints |
| `classify.rs` | tier/reason rules and protected-process logic |
| `response.rs` | response preset decision |
| `miners.rs` | miner binary/stratum/pool signals |
| `clipbait.rs` | wallet address detection and clipboard owner |
| `decode.rs` | command-line decode and intent analysis |
| `signature.rs` | Authenticode + catalog verification, PE subsystem |
| `attribution.rs` | persistence source index, attribution, ATT&CK map |
| `risk.rs` | 0-100 score with factors |
| `forensic.rs` | Security 4688/4689, Sysmon 1, PowerShell 4104 catch-up |
| `actions.rs` | kill/suspend/resume/hide, protect list |
| `models.rs` | event/process/connection/rule/response types |
| `store.rs` | SQLite schema, queries, migrations, exports |
| `config.rs` | defaults, load/save, autostart |
| `auditing.rs` | elevated process/DNS/PowerShell auditing setup |
| `tray.rs` | Shell_NotifyIcon and menu |
| `logging.rs` | rotating file log |
| `hash.rs` | SHA-256 |

---

## 14. Testing

- `cargo check` must be warning-free.
- `cargo test` covers SHA-256 vectors, classifier tiers/protected paths, decode (`-EncodedCommand`, `cmd /c`, cradles), attribution false-positive guards, bait fingerprints, miner/address validators, and an oplock self-test.
- Runtime checks used during development:
  - `bait guard self-test: oplock available` in the log.
  - A separate PowerShell opening a bait is frozen (event + response rows in `events`).
  - A fast `cmd /c type <bait>` is recorded with `exited_before_inspection`.
  - A copy named `xmrig.exe` gets `miner_confidence: high`, risk 100, and a suspend response.
- To try the guard safely, plant baits in the Baits tab, then use a separate window:
  `powershell -NoProfile -Command "$fs=[IO.File]::OpenRead('<bait path>'); Start-Sleep -Seconds 5; $fs.Close()"`
  and use **Resume** on the resulting event. Do not open bait files directly.

---

## 15. Glossary

- **Bait / decoy** - a harmless file planted where stealers look.
- **Oplock** - a Windows opportunistic lock; the holder is told when another program opens the file.
- **Oplock break** - the notification; the opener is paused inside its open.
- **Ghost open** - an open that asks Windows not to pause (`FILE_COMPLETE_IF_OPLOCKED`); identified by the holder.
- **Thread-wake** - identifying the opener by the thread whose kernel wait ends when the oplock is released.
- **Sweep** - one process touching several apps' data/bait kinds in a short window.
- **LOLBin** - a signed Windows binary abused as a launcher (PowerShell, mshta, certutil, ...).
- **ATT&CK** - MITRE's technique vocabulary; only evidence-backed techniques are labelled.
- **WFP** - Windows Filtering Platform; not used here.
- **ETW** - Event Tracing for Windows; not used here.
