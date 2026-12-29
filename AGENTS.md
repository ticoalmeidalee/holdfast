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
- The service runs as SYSTEM. Its .exe must stay in Program Files and its data in SYSTEM's own profile: a normal user who can
  write the first gains full control, and one who can read the second can lock `guard.lock` and keep the guard from starting.
- Delete threats through the open handle (`win::delete_open`), never by path: the service could be tricked into deleting other files.
- "Incomplete" must never be shown as clean.
