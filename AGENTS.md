# Holdfast

## Current State
Phase 2 adds offline web warnings and Windows Firewall blocks for flagged programs. A WireGuard VPN (import, connect, disconnect, status) drives the official WireGuard for Windows client.
MVP (scanner, guard, quarantine, updates, optional ClamAV, window, CLI) is unchanged underneath. Stages and limits are in PLAN.md.
The deferred-gap round is closed: canaries refresh every 5 minutes, the overload re-check covers each user's Temp and Startup, the per-user guard stands by while the service runs, uninstall-service removes the VPN tunnel and stored config, command-line redaction catches bare secrets and short secret flags, and the VPN checks folder ownership on import and connect, hides split keys, and keeps its own error codes apart from Windows'.
No license file yet: the owner has to choose one before publishing. Nothing is pushed; this is a local-only scratch repo.

## Known gaps (deferred, not fixed)
- Web warnings cover visible HTTP(S) launch URLs and selected UTF-8 files. There is no browser or network interception.
- Firewall changes need elevation and Windows PowerShell. Rules follow the executable path. Restore removes its rules and uninstall-service clears all Holdfast rules, including canary blocks. Live elevated firewall changes remain untested.
- Redaction trades precision for coverage: technical identifiers that mix letters and digits (`SHA256`, `user123`) are redacted, and a bare secret of ordinary lowercase letters shorter than 20 characters still leaks unless a keyword precedes it. Key pieces shorter than 22 characters (an uneven split) still leak from WireGuard output; mixed-case paths with forward slashes are over-redacted from 22 characters.
- The per-user guard stands by while the service reports running. If the service dies without the user guard noticing, coverage pauses until `restart_on_failure` brings it back; untested live.
- A real elevated install/service start-stop test has not been run; it needs a VM or the owner present.
- The VPN needs the official WireGuard for Windows installed separately; it is not bundled. No live tunnel, UAC step, or import into Program Files has been tested. There is no server picker and no VPN button in the window. Holdfast brings no VPN servers, so the user supplies a config from a provider or their own server.
- The stored VPN config is protected by folder permissions, not encrypted.

## Commands
- `cargo test`, `cargo build --release`
- Window screenshot: build with `--features screenshot`, set `EFRAME_SCREENSHOT_TO=out.png`, optional `HOLDFAST_PAGE=quarantine|activity`

## Traps
- Test the guard only with a debug build plus `HOLDFAST_DATA` and `HOLDFAST_WATCH`. Without them it acts on real files and processes.
  Canaries go only into Documents, Desktop and Downloads, so create one of those inside the `HOLDFAST_WATCH` folder.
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
