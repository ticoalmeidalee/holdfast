# Holdfast

An open source antivirus and security suite for Windows 10 and 11 (64-bit) (`holdfast.exe` + `holdfast_amsi.dll`, plus Stage 3 WDK minifilter scaffold in `driver/`). No account, no telemetry. Files never leave the PC.

**Keep your primary antivirus active.** The scanner and per-user guard work in local tests. The elevated shields still need end-to-end testing in a disposable Windows VM. The experimental kernel driver targets Windows 11 24H2 or later and is absent from the desktop build. See [PLAN.md](PLAN.md).

## Use

1. Run `holdfast.exe` (keep `holdfast_amsi.dll` beside it if you want AMSI). The build is not code-signed, so Windows SmartScreen may warn on other PCs.
2. Press **Turn on**. It downloads detection rules and malware/scam domain lists, copies itself to `%LOCALAPPDATA%\Holdfast`, and starts at sign-in.
3. Open **Shields** to install the tamper-resistant Windows service, enable the AMSI in-memory script shield, turn on the system-wide DNS Web Shield (`127.0.0.53` with Quad9 fallback), inspect/unblock Windows Firewall rules, or create/restore Volume Shadow Copy snapshots.
4. Open **VPN** to import a WireGuard `.conf` and connect/disconnect (requires official WireGuard for Windows).
5. Open **Vault** for the offline AES-256-GCM password manager and generator, or **Optimize** for 24h+ temp cleanup and reversible startup control.
6. Optional: press **Add ClamAV** on Home for far more signatures (226 MB download, over 1 GB memory).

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

## Known hashes

abuse.ch offers a large malware hash list with a free account. Download an export, then run `holdfast add-hashes <file>`.

## Build

`cargo build --release --workspace` with the Rust MSVC toolchain. Outputs are `target\release\holdfast.exe` and `target\release\holdfast_amsi.dll`. See [driver/README.md](driver/README.md) for the Stage 3 WDK kernel minifilter build and signing checklist.

## Credits

Detection uses [YARA-X](https://github.com/VirusTotal/yara-x), rules from [YARA Forge](https://github.com/YARAHQ/yara-forge), domain blocklists from [ShadowWhisperer/BlockLists](https://github.com/ShadowWhisperer/BlockLists), and optionally [ClamAV](https://www.clamav.net). External lists and ClamAV are downloaded from their own projects under their own licenses and are not included here.
