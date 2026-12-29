# Holdfast

## Current State
MVP built: scanner, guard, quarantine, updates, optional ClamAV, window and CLI. Stages and limits are in PLAN.md.
No license file yet: the owner has to choose one before publishing.

## Commands
- `cargo test`, `cargo build --release`
- Window screenshot: build with `--features screenshot`, set `EFRAME_SCREENSHOT_TO=out.png`, optional `HOLDFAST_PAGE=quarantine|activity`

## Traps
- Test the guard only with a debug build plus `HOLDFAST_DATA` and `HOLDFAST_WATCH`. Without them it acts on real files and processes.
- `HOLDFAST_WATCH` exists only in debug builds, so it cannot be used to blind an installed copy.
- Never write the whole EICAR string or test marker in source: other scanners (and Holdfast) will quarantine it.
- Rule matches are treated as less certain than hashes or ClamAV: signed files and archive contents only get a warning. A real
  app update package (Fathom) matched a rule during testing, so keep it that way.
- ClamAV must unpack into its own temp folder. In the Windows one, the guard scans everything ClamAV unpacks.
- Timing scans while a build runs, or after killing a scan, gives wrong numbers: ClamAV keeps working through its backlog.
- "Incomplete" must never be shown as clean.
