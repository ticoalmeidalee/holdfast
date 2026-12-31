# What is left to launch Holdfast

Holdfast can launch in three steps. Each one is a real launch with an honest claim. Gate status is tracked in [readiness.md](readiness.md), and feature parity in [ultimate-matrix.md](ultimate-matrix.md).

| Launch | Claim | Main blockers |
|---|---|---|
| 1. Public preview | "Open-source security companion. Run it next to your antivirus." | One elevated VM pass, a release page, an installer |
| 2. Primary antivirus | "Can replace Windows antivirus on Windows 10 22H2 and 11." | Signing, Microsoft programs, loaded driver, independent lab results |
| 3. Full suite | "Covers what Bitdefender Ultimate does, and wins on named measures." | Browser and scam protection, sync, managed VPN, identity monitoring, Mac, iOS, Android, head-to-head lab test |

## Launch 1: public preview (weeks, little or no money)

Engineering:
- [ ] Get the first green Windows CI run and fix anything that fails only on the GitHub runner.
- [ ] Run `tools/verify-guest.ps1 -Release` in a disposable Windows 10 22H2 VM and a Windows 11 VM (Hyper-V or VirtualBox, with checkpoints). Fix failures until each one exits 0, or record why an item is out of scope for the preview.
- [ ] Prove live alert delivery: install the service in the VM, trigger a harmless marker, and confirm the pop-up reaches a signed-in standard user. Run `holdfast test-alert` too.
- [x] Per-user install built into the app (Turn on / `holdfast install`): Start menu shortcut, Settings > Apps entry, sign-in start, upgrade by re-running, `holdfast uninstall` that keeps user data. Tested on Windows 10 22H2 with isolated data.
- [ ] Test install, upgrade and uninstall in the VM, including with the service installed. A signed MSI is only worth it once there is a code-signing certificate.
- [x] Quiet hours, full-screen hold, a 1-hour pause and a tray icon (Task 3). Alert history is the Activity page.
- [x] Add webcam and microphone access visibility and an outdated-apps scan (Task 9). These are the cheapest visible Ultimate features.
- [ ] Publish a GitHub release with the unsigned binaries, `SHA256SUMS.txt`, release notes and a clear "companion, not a replacement" statement.

Owner decisions:
- [x] Update-signing key (Task 4): decided 2026-12-31. The release key lives only on the owner's offline E: drive and is created there directly; CI never holds it. Manifests are hosted on GitHub Releases. Signed, rollback-safe updates ship before any public "auto-update" promise.
- [x] GitHub private vulnerability reporting is on (2026-12-31).
- [x] Support channel: GitHub Issues, with a bug template that sends vulnerabilities to private reporting. Still to decide: the response time to promise.

## Launch 2: primary antivirus (months, real money and approvals)

External, mostly paperwork and fees:
- [ ] Register a legal entity. Microsoft's antimalware programs require a company, not an individual.
- [ ] Buy an EV code-signing certificate (yearly fee) and sign the app, service, AMSI DLL and installer.
- [ ] Request a minifilter altitude from Microsoft.
- [ ] Open a Windows Hardware Dev Center account, then submit the driver for attestation or WHQL signing.
- [ ] Apply to the Microsoft Virus Initiative (MVI). Membership is what unlocks ELAM and a protected (PPL) service, and MVI expects independent test results.
- [ ] Commission independent detection, false-positive and performance testing (for example AV-Comparatives or AV-TEST). Budget for lab fees.

Engineering once those arrive:
- [ ] Test the signed minifilter with a kernel debugger on each Windows branch: first-open decisions, timeouts, reboots and service outages. Settle the 75 ms fail-open policy (Task 5).
- [ ] Build the ELAM driver and the protected service. Register with Windows Security Center.
- [ ] Ship signed staged updates with rollback and emergency revocation (Task 4).
- [ ] Strengthen detection from the lab's misses: behavioral rules, script coverage, reputation and false-positive handling (Task 6).
- [ ] Run a 30-day pilot per supported configuration, and get an independent security review with all critical and high findings closed (Task 7).
- [ ] Rehearse the switch from an existing antivirus and the rollback in a VM, then publish the replacement steps (Task 8).

## Launch 3: full Ultimate replacement (a year or more, ongoing costs)

- [ ] Browser companion for Chrome, Edge and Firefox: phishing, fake shops, scam warnings and malicious ads (Task 10).
- [ ] Email and message scam warnings where platforms allow it, with a separate privacy and safety review for any AI feature.
- [ ] Interactive per-app firewall, secure banking isolation and a Wi-Fi advisor (Task 9).
- [ ] Password manager autofill, import and export, and optional end-to-end encrypted sync (Task 11).
- [ ] Managed VPN: partner with a WireGuard provider or run servers. This is a recurring cost per user (Task 11).
- [ ] Breach and identity monitoring through a licensed data source. Also a recurring cost (Task 11).
- [ ] macOS app built and signed on a Mac (Apple Developer ID plus the Endpoint Security entitlement), iOS app tested on devices, and an Android app on `core/` (Task 12).
- [ ] Family and device management, and parental controls (Task 12).
- [ ] Two blinded head-to-head evaluations against Bitdefender Ultimate, published with methods, counts and uncertainty (Task 13).

## Money to plan for

| Item | Kind of cost |
|---|---|
| EV code-signing certificate | Yearly |
| Legal entity | One-time plus yearly filings |
| Independent lab tests | Per test round |
| Apple Developer Program | Yearly |
| Google Play developer account | One-time |
| Managed VPN servers or partner | Monthly, grows with users |
| Breach-monitoring data license | Monthly or per lookup |
| Sync and update hosting | Small, monthly |

Get current prices from each vendor before committing. None are listed here because they change.
