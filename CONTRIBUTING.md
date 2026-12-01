# Contributing

Watchdog is a personal project. Small, focused fixes and reproducible bug reports are
welcome; large rewrites are unlikely to be merged without discussion first.

## Before you open a pull request

1. Read `AGENTS.md` if you are working in the author's local project tree, and
   `README.md` + `HOW-IT-WORKS.md` for the design.
2. Keep the change scoped. Do not reformat unrelated code.
3. Run:

   ```powershell
   cargo test
   cargo check
   cargo build --release
   ```

4. If you touched a release artifact, update the version, the hash files, the feed (if
   any) and `BUILD.md` in the same change. Never reuse a version number for a different
   binary.
5. UI strings stay ASCII: use `-` and straight quotes, not em dashes or curly quotes.

## Style

The project generally follows the "Overcaffeinated CS Grad" style used elsewhere in the
author's projects: camelCase functions/locals (including Python), PascalCase types,
explicit asserts, small helpers, early returns, and comments that explain *why*.

## Licensing

By contributing, you agree that your contribution is licensed under GPL-3.0-or-later,
the same licence as Watchdog. Do not paste code from a project whose licence is
incompatible. In particular, `tlk-wymcmd` is source-available and not open source; use
it as prior art only.
