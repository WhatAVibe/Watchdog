# Third-party notices

Watchdog is licensed under GPL-3.0-or-later. This file records the upstream work whose
designs or ideas influenced Watchdog, and the notices that must travel with the binary.

## A Better Antivirus

The decoy/tripwire design and the opportunistic-lock + thread-wake opener identification
are adapted from **A Better Antivirus** by vulnix0x4:

https://github.com/vulnix0x4/a-better-antivirus

```
MIT License

Copyright (c) 2026 A Better Antivirus contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

Watchdog does not include A Better Antivirus's SYSTEM service, Windows Filtering
Platform isolation, kernel-adjacent machinery or mining-pool DNS trap.

## tlk-wymcmd

Launch-analysis ideas (command-line decoding, attribution, risk factors, ATT&CK labels)
were explored alongside **tlk-wymcmd** by Talkdedsec:

https://github.com/Talkdedsec/tlk-wymcmd

Watchdog does **not** include source code from tlk-wymcmd. That project is
source-available, not open source, and its licence does not permit derivative works or
redistribution. The Watchdog implementation is independent Rust code; the project is
credited here as prior art and inspiration only. If you believe any code was carried
over, contact admin@whatavibe.net before distributing Watchdog.

## Rust crates

Watchdog links the crates recorded in `Cargo.lock`. Their licences are available from
their respective crates.io package pages. The main runtime crates are permissively
licensed (MIT/Apache-2.0/BSD family), and `rusqlite` includes SQLite, which is in the
public domain.
