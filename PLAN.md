# Holdfast plan

Holdfast is an original Windows antivirus project. The goal is to protect a PC independently. For now, keep an established primary antivirus active alongside Holdfast.

See the [open-source replacement roadmap](docs/superpowers/plans/2026-12-31-holdfast-replacement.md) for release decisions, comparison targets and the work beyond these Windows checks.

## Current progress

| Stage | Evidence | Still open |
|---|---|---|
| 1. Scanner and per-user guard | Built. A Windows 10 Home debug guard with isolated watch and data folders quarantined a harmless marker, preserved an ordinary file and accepted the restored marker. A live update loaded 5,093 rules and refreshed the domain list. | Check detection and false positives on a representative test set. A marker test checks the workflow only. |
| 2. Windows suite | The desktop UI, CLI and service code are built. Automated tests cover individual components. | Run the elevated checks below in a disposable guest and record recovery after restart and uninstall. |
| 3. Standalone antivirus | The x64 minifilter scaffold compiled in the WDK, with source INFs for both Windows 10 22H2 / Windows 11 21H2–23H2 (`driver/pre-24h2/`) and Windows 11 24H2+ (`driver/`), verified by `driver/check-packages.ps1`. The Rust service connects through FltMgr and scans file content before execution (hashes, YARA-X, markers, ClamAV when running), blocking only Malicious verdicts. Tests use a named pipe in place of a loaded driver. | Validate pre-execution decisions in a kernel-debugging guest (first-run slippage over 75 ms, cache identity, cancellation), test both Windows 10 and 11 packages with a loaded driver, complete signing, boot protection, tamper protection and independent evaluation. |
| 4. macOS and iOS client | Shared `holdfast-core` crate (`core/`) and universal SwiftUI macOS 13+ / iOS 16+ project (`apple/`) built; `holdfast-core` cross-compiled for all 5 Apple Mach-O targets (`arm64`/`x86_64` macOS, iOS, iOS Simulator) and verified via C FFI tests. | Compile, sign, and test `apple/Holdfast.xcodeproj` on a Mac with Xcode 16+. Background protection on macOS requires an Apple Endpoint Security System Extension; iOS remains on-demand only under Apple's App Sandbox. |

The Windows desktop build runs on x64 Windows 10 and 11, and [driver/README.md](driver/README.md) documents separate INF packages for Windows 10 22H2 / Windows 11 21H2–23H2 and Windows 11 24H2+. The Apple client is documented in [apple/README.md](apple/README.md).

## Stage 1 coverage

- Quick, folder and drive scans use YARA Forge rules, optional SHA-256 lists and optional ClamAV. Nested ZIP inspection has size, count and depth limits.
- Complete scans with no findings return 0. Findings take priority and return 1 even on an incomplete scan. Other incomplete scans and errors return 2. See [scan results](README.md#quick-start-windows).
- The guard checks changed files after a write. It polls for processes after they start. It attempts quarantine for confirmed threats and reports suspicious items. Restoring an item trusts that exact content.
- The guard checks for daily updates and retries missing or invalid rule packs. The service and the user account have separate definitions, activity logs and quarantine stores.

## Stage 2 validation checklist

Use disposable files, a test account and a guest checkpoint. Record Windows build, Holdfast revision, expected and actual results, and the final state for each test. Leave a check open if any part of it was skipped. Run `tools/verify-guest.ps1` from an elevated prompt in the guest: it automates the items below, writes an atomic log, and prints the manual remainder (reboots, UAC, checkpoint revert). `-DryRun` inspects the environment without changing anything. Add `-Release` for the release gate: it exits 0 only when every item closed with a pass, 1 on a failure and 2 for anything open, skipped, manual or dry-run. `tools/test-readiness.ps1` checks those exit codes.

- [ ] **Service.** Install and restart the guest. Check that the service starts, loads its own definitions and handles a marker once while the user guard stands by. Test recovery after interruption and handoff to the user guard when the service stops.
- [ ] **AMSI.** Register the provider and confirm a real host invokes it with harmless fixtures. Check a benign script, provider load failure and clean unregistration. COM construction alone cannot prove host integration.
- [ ] **Web Shield.** Record adapter identity and IPv4 DNS settings for DHCP and static configurations. Check a test domain and a permitted lookup, then verify exact restoration after disable, interrupted setup and uninstall.
- [ ] **Firewall.** Exercise both directions with a disposable program. Check add, list, repeated add, restore and removal. Confirm unrelated rules stay intact.
- [ ] **Recovery.** Create a volume snapshot with a disposable folder. Change the files, restore them and check bytes and versioned backups. Exercise a canary change in the guest.
- [ ] **VPN.** With a test WireGuard profile, check import, connect, routes, DNS, disconnect and cleanup. Verify the baseline network settings return.
- [ ] **Optimizer and vault.** Test reversible startup changes, age-based cleanup and exclusions with fixtures. Check vault create, reload, wrong passphrase and concurrent edits with dummy entries.
- [ ] **Uninstall.** Verify service removal, DNS restoration, firewall cleanup, AMSI unregistration and VPN cleanup. Restart and check the baseline again.

## Stage 3 blockers

The current service policy scans execution and script-read file content (hashes, YARA-X, markers, ClamAV when running) and blocks only Malicious verdicts, with a memory cache and fail-open behavior: the driver allows access on disconnect, invalid replies or timeout, and the first run of an unseen file slips through if its scan exceeds 75 ms. Validate actual file identity, latency, cancellation and safe fallback in a kernel-debugging guest before considering deployment.

Follow the [driver checklist](driver/README.md) for the assigned altitude, signing and certification work. A separate ELAM boot driver and protected antimalware service are still outstanding. Sign the desktop releases and provider, then obtain independent results for detection, false positives and performance before evaluating Holdfast as a primary antivirus.
