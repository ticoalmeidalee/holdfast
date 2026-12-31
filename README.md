<h1><img src="docs/brand/holdfast.png" width="48" align="absmiddle" alt=""> Holdfast</h1>

[![macOS build](https://github.com/ticoalmeidalee/holdfast/actions/workflows/macos.yml/badge.svg)](https://github.com/ticoalmeidalee/holdfast/actions/workflows/macos.yml)
[![License: MIT](https://img.shields.io/github/license/ticoalmeidalee/holdfast)](LICENSE)

An open-source antivirus and security suite for Windows 10 and 11 (x64) built in Rust, paired with a shared Rust core and universal SwiftUI client for macOS 13+ and iOS 16+.

![Holdfast dashboard](docs/dashboard.png)

*Captured at startup while Holdfast checks protection status.*

[Home](docs/home.png) | [Shields](docs/shields.png) | [Password Vault](docs/vault.png)

## What this is / What this is not

**What this is:**
- A single-executable Windows security tool (`holdfast.exe` plus optional `holdfast_amsi.dll`) combining YARA-X scanning, background protection, DNS filtering, firewall rules, Volume Shadow Copy rollback, WireGuard VPN management, a local password vault, and a reversible startup/temp optimizer.
- Fully local: no account, no telemetry, and scanned files never leave the device.

**What this is not (yet):**
- **Not a drop-in primary antivirus yet.** Keep your established antivirus active until the validation steps below pass. The scanner and per-user guard work in isolated Windows 10 tests, but elevated shields still need end-to-end validation in a disposable Windows VM.
- **Unsigned builds.** `holdfast.exe` and `holdfast_amsi.dll` are not code-signed, so Windows SmartScreen may warn on fresh PCs, and strict code-integrity/PPL environments (`AMSI\FeatureBits=2`) reject unsigned AMSI DLLs.
- **Kernel driver not yet proven against a loaded driver.** The Stage 3 minifilter scaffold (`driver/`) compiled in the WDK and its Rust service client is tested against named pipes, not a loaded driver. Its pre-execution scan is fail-open (allows after 75 ms), and WHQL signing, a Microsoft-assigned altitude, an ELAM boot driver, and a PPL service remain external gates.
- **Apple client untested in Xcode.** `holdfast-core` cross-compiles cleanly for all 5 Apple targets on Windows, and `.github/workflows/macos.yml` defines an unsigned macOS build, but the SwiftUI app (`apple/`) has not been run or tested interactively in Xcode yet. iOS is on-demand only.

## Features

| Category | Capabilities |
|---|---|
| **Detection** | YARA-X engine with [YARA Forge](https://github.com/YARAHQ/yara-forge) rules, optional ClamAV integration (226 MB download, >1 GB RAM), custom SHA-256 hash imports, bounded nested ZIP inspection, and strict scan exit codes that never report incomplete scans as clean. |
| **Real-time protection** | Per-user background guard (file changes, running processes/scripts, ransomware decoy canaries in Documents/Desktop/Downloads, shadow-copy wipe blocking), tamper-resistant `SYSTEM` Windows service, AMSI in-memory script shield (`holdfast_amsi.dll`), system-wide local DNS Web Shield (`127.0.0.53` with Quad9 fallback and malware/scam blocklists), Windows Firewall blocking for matching/quarantined executables, encrypted quarantine, and Volume Shadow Copy snapshots/rollback. |
| **Privacy** | Zero accounts and zero telemetry; WireGuard VPN tunnel management via official WireGuard for Windows; offline Password Vault v2 (ML-KEM-768 + X25519 + AES-256-GCM, PBKDF2 600k) and password generator. |
| **Extras** | Native desktop dashboard UI (Dashboard, Shields, VPN, Vault, Optimize, Quarantine, Activity), full CLI (`holdfast help`), reversible Startup & Junk Optimizer (24h+ temp cleanup, Task Manager StartupApproved + 32-bit WOW64 startup control with byte-exact backups), and a universal macOS/iOS SwiftUI client on a shared Rust core. |

## Where it runs

Holdfast runs entirely on the machine you install it on: your own PC, or a Windows cloud VM you control. There is no Holdfast server and it never connects to the maintainer's computer. Each copy downloads its own rules and blocklists straight from the projects listed under [Credits](#credits). Signed app updates come from this repository's GitHub releases once the first one is published.

Until then, get the program one of these ways:

- **Ready-made:** open the latest green [Windows build](https://github.com/ticoalmeidalee/holdfast/actions/workflows/windows.yml), sign in to GitHub and download `holdfast-windows-unsigned`.
- **Your own build, without using your PC:** fork this repository, enable Actions, then run **Windows build** from the Actions tab. GitHub's machines compile it.
- **Your own build, locally:** see [Build](#build).

To check a copy on any PC or VM, run `powershell -ExecutionPolicy Bypass -File tools\smoke.ps1 <path to holdfast.exe>` from the repository. It scans in a throwaway folder and changes no system settings. CI runs the same check on a fresh Windows cloud VM after each build. It covers rule downloads and scanning, not the app window or the elevated shields.

## Quick start (Windows)

Keep `holdfast_amsi.dll` next to `holdfast.exe` if you want AMSI script scanning. Because `holdfast.exe` is a windowed binary, pipe CLI commands to `Out-Host` in PowerShell so the terminal waits for output.

1. **Launch the UI and turn protection on.** This installs Holdfast for your account in `%LOCALAPPDATA%\Holdfast` (no administrator needed), adds a Start menu shortcut and an entry in **Settings > Apps**, starts the guard and its tray icon at sign-in, and downloads YARA rules and domain blocklists. Running a newer `holdfast.exe` and pressing **Turn on** again upgrades it. `holdfast install` does the same from a script, and uninstalling from **Settings > Apps** (or `holdfast uninstall`) removes the program but keeps your vault and quarantine:
   ```powershell
   .\holdfast.exe
   ```
   Click **Turn on**, or run your first update and quick scan from the CLI:
   ```powershell
   .\holdfast.exe update | Out-Host
   .\holdfast.exe quick | Out-Host
   ```
2. **Enable elevated shields** (optional; open **Shields** in the UI or run from an elevated prompt):
   ```powershell
   .\holdfast.exe install-service | Out-Host
   .\holdfast.exe amsi install | Out-Host
   .\holdfast.exe web enable | Out-Host
   ```
   `install-service` copies Holdfast to `Program Files` and runs as `SYSTEM` so non-admin malware cannot stop it. `holdfast uninstall-service` removes the service, firewall rules, Web Shield DNS settings, AMSI registration, and VPN tunnel/config.
3. **Optional extras:** press **Add ClamAV** (or run `holdfast install-clamav`) for broader signatures, or open **VPN** to import a WireGuard `.conf` (requires [WireGuard for Windows](https://www.wireguard.com/install/)).

The guard tries to quarantine confirmed threats and requests Windows Firewall blocks for matching running programs and quarantined executables (admin required; check Activity for failures). Suspicious files are reported only, and on-demand scans leave files in place unless you pass `--quarantine`.

| Scan exit | Meaning |
|---|---|
| `0` | Scan completed with no findings. Previously checked, unchanged files count unless `--fresh` is passed. |
| `1` | At least one finding (takes priority even if the scan was incomplete). Check stderr for incomplete coverage and stdout for quarantine failures. |
| `2` | Error or incomplete scan without findings (missing rules, unavailable installed ClamAV, unreadable items, online-only files, cancelled scan, or zero files checked). |

## Verify it works

Run `holdfast update` first, then drop a harmless test marker into a watched folder while the guard or service is running:

```powershell
.\holdfast.exe test-file "$env:USERPROFILE\Downloads\test.txt" | Out-Host
.\holdfast.exe quarantine | Out-Host
```

The file should vanish into quarantine and appear in `holdfast quarantine` (or the **Quarantine** tab in the UI). Restore it with `holdfast restore <id>` to put it back and trust that exact content.

The Windows service quarantines into its own store that only `SYSTEM` can open. As administrator, `holdfast quarantine --service` lists it and `holdfast restore --service <id>` (or `--all`) puts entries back; this works before or after the service is uninstalled.

> **Caveat:** Built-in test rules detect this harmless marker even when the malware rule pack is missing. A marker test verifies the quarantine workflow only; it does not measure real-world malware detection coverage.

## Architecture

Holdfast separates Windows platform protection from portable indicator matching. On Windows, one Rust binary (`holdfast.exe`) serves both the `eframe` desktop dashboard and the CLI, coordinating a per-user guard, an optional `SYSTEM` service, an AMSI COM DLL, and an experimental WDK minifilter client. Shared hashing, domain matching, marker detection, and bounded nested ZIP inspection live in `holdfast-core` so Windows and Apple share one core implementation.

- **CLI & Desktop UI (`src/main.rs`, `src/ui.rs`):** Windowed Rust executable (`holdfast.exe`); opens the `eframe` dashboard with no arguments or attaches to the parent console for CLI subcommands.
- **Per-user guard (`src/guard.rs`, `src/ransom.rs`, `src/script.rs`):** Watches user-writable roots for file changes, polls launched processes/scripts, plants ransomware decoy canaries, and stands by while the Windows service is running.
- **Windows service (`src/service.rs`, `src/driver.rs`):** Runs as `SYSTEM` from `Program Files` with isolated definitions, activity log, and quarantine, and hosts the `fltlib.dll` minifilter client loop.
- **AMSI DLL (`amsi/` -> `holdfast_amsi.dll`, `src/amsi.rs`):** In-memory COM AMSI provider using chunked `IAmsiStream::Read` and PE64 validation.
- **Kernel minifilter (`driver/`):** Experimental Stage 3 x64 WDK minifilter scaffold with separate INF packages for Windows 10 22H2 / Windows 11 21H2-23H2 (`driver/pre-24h2/`) and Windows 11 24H2+ (`driver/`), communicating over `\HoldfastScanPort` with a 75 ms fail-open timeout.
- **Core crate (`core/` -> `holdfast-core`):** Shared Rust `rlib`/`staticlib` exposing C ABI `hf_check` for SHA-256 hash lists, domain lists, harmless test markers, and nested ZIP inspection.
- **Apple client (`apple/`):** Universal SwiftUI app for macOS 13+ and iOS 16+ linked against `holdfast-core` static libraries.

## Security model

| Store | Location | Protection and honest limits |
|---|---|---|
| **Password Vault** | `%LOCALAPPDATA%\Holdfast\vault.hfv` | Version 2 wraps a random AES-256-GCM data key using ML-KEM-768 + X25519 plus a passphrase key (PBKDF2-HMAC-SHA256, 600,000 iterations), sealing both entries and private keys with AES-256-GCM. **Caveat:** the ML-KEM ciphertext and encrypted private keys live in the same file, so the passphrase alone opens everything; this gives a post-quantum key hierarchy, not full harvest-now-decrypt-later resistance against a guessed or leaked passphrase. |
| **Quarantine** | `<data_dir>\quarantine\*.vault` | Each quarantined file gets a random per-file AES-256-GCM key encrypting both metadata and file bytes; that key is wrapped by Windows DPAPI (`CryptProtectData`) for the owning account (user or `SYSTEM`). Vault filenames use a timestamp and hash of the sealed blob so filenames do not leak original paths or content hashes. |
| **VPN config** | `%ProgramFiles%\Holdfast\vpn\holdfast.conf.dpapi` | Encrypted with Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`, matching WireGuard's `.conf.dpapi` format so the `SYSTEM` tunnel can read it) inside an admin/SYSTEM-ACL-locked folder with owner verification. |
| **Activity log** | `<data_dir>\events.jsonl` (`events.old.jsonl` at 2 MB) | **Not encrypted** (plaintext JSON Lines). Command-line arguments are not logged; guard paths shorten user profiles to `~\` and prune to 30 days / 2,000 events (some restore messages in driver/firewall/UI/rollback still log full paths). |

Threats are deleted through an open file handle (`win::delete_open`) rather than by path to avoid symlink/reparse swaps, and `HOLDFAST_DATA` overrides reject reparse points and folders owned by other users.

## Platform support

| Platform | What works today | Current limits |
|---|---|---|
| **Windows 10 / 11 (x64)** | Full scanner, per-user guard, desktop UI, CLI, quarantine, vault, optimizer, VPN, and code for `SYSTEM` service, AMSI, Web Shield, Firewall, Shadow Copy rollback, and Stage 3 minifilter scaffold. | Unsigned binaries (SmartScreen warns; AMSI `FeatureBits=2`/PPL rejects unsigned DLL); elevated shields await end-to-end VM validation; minifilter is fail-open (75 ms), pipe-tested only, and lacks WHQL signing, assigned altitude, ELAM, and PPL. |
| **macOS 13+** (Apple Silicon & Intel) | Shared `holdfast-core` cross-compiles for macOS targets; universal SwiftUI app (`apple/`) for on-demand file, folder, nested ZIP (3 levels / 32 MiB), and link checks. | Untested interactively in Xcode (`.github/workflows/macos.yml` targets an unsigned build only); no real-time protection yet (requires Apple Developer ID + Endpoint Security System Extension entitlement). |
| **iOS 16+** (iPhone & iPad) | Shared `holdfast-core` cross-compiles for iOS / Simulator; universal SwiftUI app (`apple/`) for on-demand user-selected files and pasted links. | Untested interactively in Xcode; strictly on-demand because Apple's App Sandbox prevents third-party apps from background scanning or process interception. |

See [PLAN.md](PLAN.md) and [apple/README.md](apple/README.md) for details.

## Replacing your primary antivirus

**Not yet.** Holdfast runs as a companion next to your current antivirus until every gate in [docs/release/readiness.md](docs/release/readiness.md) passes. Do not uninstall your current antivirus.

What you can do today:

1. Keep your current antivirus active and run Holdfast alongside it: scans, the per-user guard, quarantine, vault and optimizer.
2. In a disposable Windows VM (not your daily machine), run `tools/verify-guest.ps1 -Release` from an elevated prompt. It exits 0 only when every check closed with a pass, 1 on a failure and 2 when anything is open, skipped, manual or a dry run. Without `-Release` it is a diagnostic run that exits 0 with open items.

The switch itself is rehearsed in a guest and decided per configuration; the steps will be published here once those gates pass. Builds are not code-signed yet, so SmartScreen warns on fresh PCs.

## Known hashes

abuse.ch offers a large malware hash list with a free account. Download an export, then run `holdfast add-hashes <file>`.

## Build

- **Windows:** `cargo build --release --workspace` with the Rust MSVC toolchain. Outputs are `target\release\holdfast.exe` and `target\release\holdfast_amsi.dll`. Build output can grow to many gigabytes; `cargo clean` removes it. See [driver/README.md](driver/README.md) for the Windows 10 and 11 WDK kernel minifilter build and signing checklist.
- **macOS & iOS:** On a Mac with Xcode 16+ and Rust, run `sh apple/build-core.sh` and build `apple/Holdfast.xcodeproj` (details in [apple/README.md](apple/README.md)).

## Credits

Detection uses [YARA-X](https://github.com/VirusTotal/yara-x), rules from [YARA Forge](https://github.com/YARAHQ/yara-forge), domain blocklists from [ShadowWhisperer/BlockLists](https://github.com/ShadowWhisperer/BlockLists), and optionally [ClamAV](https://www.clamav.net). External lists and ClamAV are downloaded from their own projects under their own licenses and are not included here.

## License

MIT. See [LICENSE](LICENSE).
