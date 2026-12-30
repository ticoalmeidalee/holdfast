# Holdfast

An open source antivirus and security suite for Windows 10 and 11 (64-bit) (`holdfast.exe` + `holdfast_amsi.dll`, Stage 3 WDK minifilter packages in `driver/`), plus a shared Rust core (`core/`) and universal SwiftUI client for macOS 13+ and iOS 16+ (`apple/`). No account, no telemetry. Files never leave the device.

**Keep your primary antivirus active.** The Windows scanner and per-user guard work in local tests. The elevated shields still need end-to-end testing in a disposable Windows VM. Experimental kernel driver INFs cover both Windows 10 22H2 / Windows 11 21H2–23H2 and Windows 11 24H2+ (absent from the desktop build). The Apple client needs a Mac with Xcode 16+ to build and is on-demand only on iOS. See [PLAN.md](PLAN.md) and [apple/README.md](apple/README.md).

## Use

1. Run `holdfast.exe` (keep `holdfast_amsi.dll` beside it if you want AMSI). The build is not code-signed, so Windows SmartScreen may warn on other PCs.
2. Press **Turn on**. It downloads detection rules and malware/scam domain lists, copies itself to `%LOCALAPPDATA%\Holdfast`, and starts at sign-in.
3. Open **Shields** to install the tamper-resistant Windows service, enable the AMSI in-memory script shield, turn on the system-wide DNS Web Shield (`127.0.0.53` with Quad9 fallback), inspect/unblock Windows Firewall rules, or create/restore Volume Shadow Copy snapshots.
4. Open **VPN** to import a WireGuard `.conf` and connect/disconnect (requires official WireGuard for Windows).
5. Open **Vault** for the offline post-quantum hybrid password vault and generator, or **Optimize** for 24h+ temp cleanup and reversible startup control. See [AGENTS.md](AGENTS.md) for what the vault's quantum resistance does and does not cover.
6. Optional: press **Add ClamAV** on Home for far more signatures (226 MB download, over 1 GB memory).

**Dashboard** shows protection status, last scan, quarantine, VPN, vault and recent events at a glance. Until the first status refresh it says `Checking...` rather than guessing.

The guard tries to quarantine confirmed threats. For matching running programs and quarantined executables, it also requests Windows Firewall blocks, which require administrator access. Check Activity for failures. Suspicious files are reported only. On-demand scans leave files in place unless you choose quarantine.

For stronger protection install the Windows service from **Shields** or `holdfast install-service`. It copies Holdfast to `Program Files` and runs as `SYSTEM`, so non-admin malware cannot stop it. `holdfast uninstall-service` removes the service, firewall rules, Web Shield DNS settings, AMSI registration, and VPN tunnel/config.

Run `holdfast help` for the full command line. In PowerShell add `| Out-Host` so it waits for output.

Run `holdfast update` before your first CLI scan. The built-in test rules can detect the harmless marker even when the malware rule pack is missing. A successful marker test alone cannot establish coverage.

| Scan exit | Meaning |
|---|---|
| 0 | The requested scan completed with no findings. Previously checked, unchanged files count unless you use `--fresh`. |
| 1 | At least one finding. Check stderr for incomplete coverage and stdout for quarantine failures. |
| 2 | Error or incomplete scan without findings. Check the reported reason, address it and scan again. |

The desktop scan result and Activity log flag incomplete coverage. This includes unavailable detection rules, an unavailable installed ClamAV engine, unreadable items, online-only files, cancelled scans and scans that checked no files.

To check that protection works: `holdfast test-file "%USERPROFILE%\Downloads\test.txt"`. The file should vanish into quarantine.

## Replacing your primary antivirus

Do this per machine, in order, and keep the old antivirus active until step 4 passes:

1. In a disposable Windows VM (not your daily machine), run `tools/verify-guest.ps1` from an elevated prompt. It automates the Stage 2 checklist in [PLAN.md](PLAN.md) and prints the manual remainder (reboots, UAC, checkpoint revert). `-DryRun` inspects without changing anything.
2. Uninstall the old antivirus with its official uninstaller, reboot, and confirm no leftover service, driver or scheduled task.
3. Install Holdfast: put `holdfast.exe` and `holdfast_amsi.dll` in a stable folder, run it, press **Turn on**, then install the service from **Shields** (or `holdfast install-service`). Reboot.
4. Run `tools/verify-guest.ps1` again against the installed state and confirm every check passes.

Until step 4 passes on a machine, treat Holdfast as secondary. The builds are not code-signed yet, so SmartScreen warns on fresh PCs; signing, the ELAM boot driver and the Microsoft-assigned minifilter altitude are the remaining external gates (see [PLAN.md](PLAN.md) Stage 3 blockers).

## Known hashes

abuse.ch offers a large malware hash list with a free account. Download an export, then run `holdfast add-hashes <file>`.

## Build

- **Windows:** `cargo build --release --workspace` with the Rust MSVC toolchain. Outputs are `target\release\holdfast.exe` and `target\release\holdfast_amsi.dll`. See [driver/README.md](driver/README.md) for the Windows 10 and 11 WDK kernel minifilter build and signing checklist.
- **macOS & iOS:** On a Mac with Xcode 16+ and Rust, run `sh apple/build-core.sh` and build `apple/Holdfast.xcodeproj` (details in [apple/README.md](apple/README.md)).

## Credits

Detection uses [YARA-X](https://github.com/VirusTotal/yara-x), rules from [YARA Forge](https://github.com/YARAHQ/yara-forge), domain blocklists from [ShadowWhisperer/BlockLists](https://github.com/ShadowWhisperer/BlockLists), and optionally [ClamAV](https://www.clamav.net). External lists and ClamAV are downloaded from their own projects under their own licenses and are not included here.

## License

MIT. See [LICENSE](LICENSE).
