# Security policy

Watchdog is a personal Windows monitoring tool. It is not a managed security product and
does not include a kernel driver, a SYSTEM service, network blocking or cloud telemetry.

## Reporting a problem

If you find a bug that could cause data loss, a false freeze/kill, a silent detection
failure, or a privacy issue, please report it privately first:

**admin@whatavibe.net**

Include:

- Watchdog version (Settings -> About, or `watchdog.exe` properties)
- Windows version
- What you expected, what happened, and whether the window was visible or in the tray
- Relevant lines from `%LOCALAPPDATA%\Watchdog\logs\watchdog.log`
- Whether the machine was using auditing, bait files, or a custom rule

Do not attach a full database or an unfiltered agent report unless you have reviewed it
for personal information. A short timeline and the relevant event IDs are enough.

## Scope

In scope:

- The Watchdog executable and its local data handling
- The bait guard, response actions and trusted-path logic
- The collector, rule engine, exports and release artifacts

Out of scope:

- Windows itself, Windows Defender, or third-party applications Watchdog observes
- Machines you do not own or administer
- "It did not detect my specific malware" - Watchdog is a tripwire, not an antivirus

## Release verification

Every release publishes a SHA-256 for the executable and the zip. Verify before running:

```powershell
Get-FileHash .\watchdog-<version>-win-x64.zip -Algorithm SHA256
```

The executable is currently unsigned, so SmartScreen may warn. Verify the hash before
choosing "Run anyway".
