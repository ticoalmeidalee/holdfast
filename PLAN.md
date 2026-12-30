# Holdfast plan

Goal: an open source antivirus suite for Windows (`holdfast.exe` + `holdfast_amsi.dll`, plus Stage 3 `driver/` WDK minifilter scaffold) that can eventually replace Bitdefender.
Holdfast is an original program. It contains no Bitdefender code, signatures or branding.

## What a commercial suite does, and where Holdfast stands

| Protection | Status | How |
|---|---|---|
| Known malware | Done | YARA Forge rules, optional ClamAV signatures, optional hash lists |
| Quick, full and folder scans | Done | Parallel, remembers unchanged clean files |
| Zip archives | Done | Nested, with zip-bomb limits. ClamAV opens more formats |
| New file protection | After the write | Watches user-writable folders |
| Program protection | After the start | Checks each new process within about a quarter second, then stops it |
| Quarantine and undo | Done | Restoring a file also trusts that exact content |
| Daily updates | Done | YARA rules, ShadowWhisperer Malware + Scam domain lists, and ClamAV, kept only if valid |
| Script and in-memory attacks | Done (command line + AMSI) | Watches script hosts' command lines and ships an AMSI COM provider (`holdfast_amsi.dll`) for PowerShell, WSH, VBA and .NET |
| Web and phishing blocking | Done (DNS Web Shield) | Local RFC 1035/5452 DNS filter (`127.0.0.53:53`) with Quad9 (`9.9.9.9`) fallback + command-line URL warnings |
| Ransomware protection and rollback | Done (canaries + wipe guard + VSS rollback) | Decoy files, blocks `vssadmin`/`wbadmin`/`wmic`/`bcdedit`/PowerShell shadow-copy wipes, creates/restores Windows Volume Shadow Copy snapshots |
| Firewall | Done | Inbound and outbound Windows Firewall blocks for flagged programs, with UI/CLI inspection and unblock |
| VPN | Done | WireGuard tunnel control (import, connect, disconnect, status) in both CLI and desktop UI |
| Password manager | Done | Offline Windows CNG AES-256-GCM vault (`PBKDF2-SHA256`, 600k rounds) in CLI and desktop UI |
| System & startup optimizer | Done | Safe 24h+ temp/crash-dump cleanup (reparse-safe) and reversible user startup manager in CLI and desktop UI |
| Block before a file opens or runs | Scaffold compiled; externally gated | WDK x64 minifilter (`driver/`) compiles and passes `InfVerif /w`; Rust ABI bridge in `src/driver.rs`; production load needs EV cert + Microsoft WHQL signing + altitude assignment |
| Protection from admin-level kill | Externally gated (Stage 3) | Windows service blocks non-admin malware; admin-level PPL + ELAM require Microsoft Virus Initiative (MVI) membership |

## Stages

1. **MVP (done).** Second-opinion scanner, background guard, quarantine, daily updates, desktop UI and CLI.
2. **Full user-mode suite (done in code, needs live elevated testing).** Ransomware canaries, shadow-copy wipe blocking, Volume Shadow Copy rollback, script host monitoring, AMSI in-memory COM provider (`holdfast_amsi.dll`), system-wide DNS Web Shield (`127.0.0.53`), Windows Firewall management, tamper-resistant SYSTEM service, WireGuard VPN, offline AES-256-GCM Password Vault, reversible Startup & Junk Optimizer, and unified 7-tab desktop UI.
3. **Standalone commercial-grade replacement (scaffold built, signing externally gated).**
   - WDK x64 filesystem minifilter (`driver/holdfast_minifilt.c`, `protocol.h`, `holdfast_minifilt.inf`, `driver/README.md`) + Rust wire-protocol bridge (`src/driver.rs`). Still needs a connected FltMgr service loop, Microsoft-assigned altitude, EV code-signing certificate, and Partner Center WHQL certification.
   - Separate ELAM boot driver + Protected Process Light (PPL) via Microsoft Virus Initiative (MVI) membership.
   - Code-signed releases (for SmartScreen and strict `AMSI\FeatureBits=2` enforcement) and independent testing (AV-TEST or AV-Comparatives).

## Bitdefender feature clone

| Bitdefender feature | Holdfast | Phase |
|---|---|---|
| Real-time AV, on-demand scans, quarantine | Done | MVP |
| Ransomware protection | Done: canary files + shadow-copy wipe blocking | 1 / 3 |
| Script and fileless blocking | Done: command-line scan + AMSI COM provider (`holdfast_amsi.dll`) | 1 / 2 |
| Cannot be turned off by non-admin malware | Done: Windows service (`SYSTEM`) | 1 |
| Web and phishing blocking | Done: system-wide local DNS Web Shield + Malware/Scam blocklists | 2 |
| Firewall | Done: Windows Firewall rules + UI/CLI list/unblock/clear | 2 |
| Ransomware rollback | Done: Volume Shadow Copy snapshot + safe versioned restore | 3 |
| VPN | Done: WireGuard in CLI + desktop UI | 4 |
| Password manager | Done: offline CNG AES-256-GCM vault in CLI + desktop UI | 4 |
| System / startup optimizer | Done: safe 24h+ temp cleanup + reversible startup manager in CLI + UI | 4 |
| Block before a file runs | WDK minifilter scaffold compiled (`driver/`); needs EV cert + WHQL + connected service client | 3 |

## When it is fair to remove Bitdefender

Removing Bitdefender now is reasonable **with Microsoft Defender taking over as the kernel-level primary antivirus** and Holdfast running beside it (after a live elevated test pass of the service, AMSI, Web Shield, firewall, rollback, and VPN).
Running **Holdfast alone without Defender** should wait until Stage 3 (signed minifilter + ELAM + PPL) is signed, wired end-to-end, and independently tested.
