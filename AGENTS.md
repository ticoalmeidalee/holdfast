# Holdfast

## Current State
Holdfast is a two-crate Rust workspace (`holdfast.exe` + `holdfast_amsi.dll`) plus a WDK-verified Stage 3 kernel minifilter scaffold (`driver/`). All user-mode phases of PLAN.md are built, audited by GPT-6.3-astra, hardened, and wired into a 7-tab desktop UI (Home, Shields, VPN, Vault, Optimize, Quarantine, filtered Activity):
- Detection & guard: YARA-X, optional ClamAV, hash lists, process/script monitor, ransomware canaries + shadow-copy wipe blocking.
- Hardened shields: Volume Shadow Copy rollback (`src/rollback.rs`, reparse-safe ancestor checks, junction pruning, 64 KB streaming, versioned backups), system-wide local DNS Web Shield (`src/web.rs`, `127.0.0.53:53`, backup persisted before mutation, RFC 5452 validation, Quad9 fallback), AMSI COM provider (`amsi/` -> `holdfast_amsi.dll` + `src/amsi.rs`, chunked `IAmsiStream::Read`, PE64 validation), Windows Firewall management (`src/firewall.rs`), WireGuard VPN (`src/vpn.rs`), SYSTEM service (`src/service.rs`).
- Phase 4 suite: offline CNG AES-256-GCM Password Vault (`src/vault.rs`) and safe reversible Startup & Junk Optimizer (`src/optimize.rs`).
- Stage 3 scaffold: `driver/holdfast_minifilt.c`, `protocol.h`, `holdfast_minifilt.inf`, `driver/README.md` (compiled & linked against WDK 10.0.26100.6584, passed `InfVerif /w`) + Rust `fltlib.dll` port client loop (`src/driver.rs`, wired into `src/service.rs`, compile-time 2,080B / 24B FltMgr framing checks).
No license file yet: the owner has to choose one before publishing. Local-only repo at `C:\Users\ticoa\Desktop\work\holdfast`, nothing pushed.

## Known gaps (deferred or externally gated)
- Stage 3 kernel minifilter, ELAM driver, and PPL anti-tamper require a company identity, EV certificate, Microsoft-assigned altitude, WHQL signing, and MVI membership (the `fltlib.dll` client loop is built and tested against named pipes, not yet tested against a loaded driver).
- Live elevated paths have not yet been run end-to-end (needs a VM or the owner present for UAC): service install/start/stop/recovery, live AMSI registration in PowerShell, live Web Shield adapter DNS switching/restoration, live Windows Firewall COM mutations, live Volume Shadow Copy creation/restore, live WireGuard tunnel/Program Files import, and live `optimize clean` / startup toggling.
- `holdfast_amsi.dll` is unsigned; it loads on default Windows 10/11 (`AMSI\FeatureBits=1`), but strict code-integrity/PPL environments (`FeatureBits=2`) require an Authenticode-signed DLL.
- Redaction trades precision for coverage: mixed letter+digit technical identifiers (`SHA256`, `user123`) are redacted; lowercase bare secrets < 20 chars leak without a keyword; uneven split WireGuard keys < 22 chars leak.
- The per-user guard stands by while the service reports running; live service recovery (`restart_on_failure`) is untested.
- The VPN needs WireGuard for Windows installed separately and a user-supplied `.conf`; stored config is protected by folder ACL + owner checks rather than encryption.
- `optimize` startup list omits entries disabled in Task Manager and 32-bit all-users keys. `vault` CLI passphrase entry may echo in Git Bash's mintty (works hidden in Windows Terminal / PowerShell / cmd and the desktop UI).

## Commands
- `cargo test --workspace`, `cargo build --release --workspace`
- Window screenshot: build with `--features screenshot`, set `EFRAME_SCREENSHOT_TO=out.png`, optional `HOLDFAST_PAGE=shields|vpn|vault|optimize|quarantine|activity`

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
