# Holdfast

## Current State
Phase 2 adds offline web warnings and Windows Firewall blocks for flagged programs. A WireGuard VPN (import, connect, disconnect, status) drives the official WireGuard for Windows client.
MVP (scanner, guard, quarantine, updates, optional ClamAV, window, CLI) is unchanged underneath. Stages and limits are in PLAN.md.
No license file yet: the owner has to choose one before publishing. Nothing is pushed; this is a local-only scratch repo.

## Known gaps (deferred, not fixed)
- Web warnings cover visible HTTP(S) launch URLs and selected UTF-8 files. There is no browser or network interception.
- Firewall changes need elevation and Windows PowerShell. Rules follow the executable path. Restore removes its rules and uninstall-service clears all Holdfast rules, including canary blocks. Live elevated firewall changes remain untested.
- Canaries are planted once at startup, so a user added later gets none until the next start.
- The service's overload re-check covers users' document folders, but not their Temp and Startup folders.
- Command lines in events.jsonl are redacted by the word before a secret, so a bare one (`tool.ps1 hunter2`, `-p hunter2`) still leaks.
- The service and the per-user guard can double-log or double-alert the same threat.
- A real elevated install/service start-stop test has not been run; it needs a VM or the owner present.
- The VPN needs the official WireGuard for Windows installed separately; it is not bundled. No live tunnel, UAC step, or import into Program Files has been tested. There is no server picker and no VPN button in the window. Holdfast brings no VPN servers, so the user supplies a config from a provider or their own server.
- The stored VPN config is protected by folder permissions, not encrypted, and `uninstall-service` leaves it and any active tunnel in place; delete `Program Files\Holdfast\vpn` by hand.
- VPN security review (ticketed, not fixed): the split-key redaction threshold in `safe_text` is tuned for full 44-char keys, so two whitespace-separated 22-char halves of a key would still leak; the raw Windows error codes across the elevation boundary could theoretically collide; `turn_off` accepts `SERVICE_STOPPED` as success while `clean_up` requires absence, which may matter if the tunnel must survive reboot. All three need live testing to judge.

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
