# Holdfast open-source replacement implementation plan

**Decision today: keep Bitdefender active.** The last Windows run at revision `7750ded` passed 168 tests and built in release mode. It did not establish protection rates, recovery under failure or reliable desktop alerts from the installed service.

**Goal:** Earn three separate claims. First, Holdfast can serve as the primary antivirus on a specified Windows configuration. Second, an open-source suite can replace every relevant outcome in Canadian Bitdefender Ultimate Security Family, including Individual. Third, independent comparison demonstrates specific advantages.

**Architecture:** Keep the Rust engine and shared core independent of the desktop. The Windows service owns system protection, a signed-in companion presents events, and optional hosted services stay outside the local protection path. Use the existing Rust workspace, egui, PowerShell guest harness, WDK driver and SwiftUI client.

**Starting specifications:** [Project status and guest checklist](../../../PLAN.md), [driver requirements](../../../driver/README.md), [Apple client](../../../apple/README.md). Work through one independently reviewed task at a time using the executing-plans or subagent-driven-development skill.

## What counts as better

Use 100% as a coverage target. A product already stopping over half of threats cannot double its protection percentage. A valid twofold improvement could mean half as many compromises on the same trials. Publish the denominator, absolute difference and uncertainty with every claim.

| Decision | Required evidence | What blocks it |
|---|---|---|
| A. Windows replacement | Tasks 1–8 pass on each advertised OS and hardware class. Independent assessment and migration rehearsal pass. | Any missing evidence, unsupported OS, unresolved critical or high finding, data loss, silent outage or failed rollback |
| B. Ultimate replacement | A plus tasks 9–12. Every in-scope outcome maps to a passing test on each applicable platform. | Missing device, paid dependency hidden from users, unavailable regional service or unverified feature |
| C. Demonstrated superiority | A and B plus task 13. Publish exact dimensions won, tied and lost. | A competing advantage concealed by averaging, a material safety regression or inconclusive results presented as a win |

### Proposed comparison protocol

Freeze the comparison before testing. Record Canadian SKU, versions, default settings, subscriptions, update dates, machine images, hardware, connectivity, workloads and sample sizes. Use separate matched systems with one primary product each. Test default installs first and disclose all optional engines. Repeat on two independent evaluation windows with fresh holdouts. Use [AV-Comparatives' real-world methodology](https://av-comparatives.org/wp-content/uploads/2026/11/avc_real-world_protection_2026b.pdf) as a reference. Its Total Security results cannot stand in for an Ultimate head-to-head trial.

| Metric | Proposed minimum for A | Proposed win for C |
|---|---|---|
| Online compromise and offline malware misses | Independent lab rates protection acceptable. Upper 95% confidence bound on excess failure rate versus Bitdefender at most 0.2 percentage points in each category. | At least 50% fewer compromises or misses in a named category |
| False positives | No critical business or OS app blocked. Upper 95% bound on excess blocks at most 1 per 10,000 legitimate cases. | At least 50% fewer false blocks |
| Impact | No workload more than 10% slower at p95 for boot, app launch, build and copy. Record CPU, working set, battery and scan duration. | At least 20% lower p95 latency in three workloads or 30% lower idle memory |
| Recovery | All protected fixtures recover byte-for-byte in supported scenarios. Explicit failure when no recovery copy exists. | At least 50% shorter median verified recovery time with equal coverage |
| User experience | Every critical event reaches durable history. At least 99% of eligible alerts appear within five seconds in an unlocked session. | At least 50% fewer duplicate interruptions with no missed critical events |

These are proposed engineering targets, not published standards or measured results. Have the lab pre-register sample sizes, matched analyses and confidence intervals. Count user-dependent outcomes separately. Require a statistically supported security win and two other wins for C, with all minimums preserved. Zero baseline failures mean no relative reduction claim. Insufficient power means inconclusive. Publish a scoped result even when the overall goal is missed.

## Global constraints

- Keep primary protection active on the daily PC. Use disposable guests, checkpoints, synthetic identities and harmless fixtures. Commission independent labs for hazardous testing. Keep private logs and samples out of Git.
- Keep incomplete scans visibly incomplete. Preserve CLI exits 0 complete, 1 findings, 2 incomplete without findings. Never silently disable another provider or conceal a degraded state.
- Before each implementation, add a failing regression case and record its failure. Commit each reviewed change separately after its targeted check. Run `cargo test --workspace` and `cargo build --release --workspace` on the release candidate. Review security-sensitive changes independently before merge. Obtain approval before implementing authentication or permission changes.
- Record evidence by revision, OS build, definition version, date, operator, expected result, actual result and recovery state. Reopen affected checks after changes. A skipped, stale or manual result cannot automatically pass.

## Review focus

1. A successful automation run can hide unfinished manual checks. Task 1 must reject this.
2. A user may sign out while SYSTEM detects a threat. Task 3 must retain the alert without exposing it to another account.
3. Updates may stop halfway through activation. Task 4 must preserve the last verified installation.
4. A file can change without an obvious metadata change. Task 5 must invalidate stale decisions.
5. Migration may fail after the old provider is removed. Task 8 must demonstrate a working fallback.

## A. Earn the Windows replacement decision

Start tasks 1 and 2 immediately. Begin external applications in parallel with engineering. Tasks 3–6 can proceed against isolated fixtures. Task 7 needs their integrated build. Task 8 needs all prior evidence.

### 1. Make readiness verifiable

- [x] Add `tools/test-readiness.ps1` covering all passed, skipped, manual, missing, dry-run and failed reports. Verify that today's open-result path can return success.
- [ ] Add a strict release mode to `tools/verify-guest.ps1`. Return 1 for failures, 2 for open or missing evidence and 0 only for a complete pass. Preserve ordinary diagnostic use. Bind signed-off manual results to the tested build.
- [x] Replace the premature uninstall sequence in [README.md](../../../README.md#replacing-your-primary-antivirus) with the current companion-only guidance. Create `docs/release/readiness.md` with an owner and evidence link for every gate. Verify dry runs never certify a release.

### 2. Start the Windows trust and distribution work

- [ ] Record OS servicing eligibility, signing costs, organization requirements, assigned minifilter altitude, certification path and Windows Security Center provider eligibility in `driver/README.md`. Confirm requirements with Microsoft before committing funds. Verify the owner's Windows 10 servicing status separately.
- [ ] Validate both INF layouts with the Windows SDK and `driver/check-packages.ps1`. Sign and verify the app, installer, service, AMSI provider and driver packages. Keep development signing confined to guests.
- [ ] Complete the supported boot protection and protected service path using [Microsoft's protected antimalware service requirements](https://learn.microsoft.com/en-us/windows/desktop/Services/protecting-anti-malware-services-). Verify startup, recognized provider status, authorized maintenance and removal on production-policy systems. If this path is unavailable, retain companion status.

### 3. Deliver trustworthy desktop notifications

- [ ] In `src/guard.rs`, `src/driver.rs`, `src/service.rs` and `src/store.rs`, define one durable event record with ID, time, scope, severity, outcome and safe action. Separate found, blocked, quarantined and unresolved. Keep sensitive details out of toast history.
- [ ] Add `src/notifications.rs` and connect it to `src/main.rs` and `src/ui.rs`. Use a Holdfast app identity and signed-in tray companion. Replace PowerShell identity and ignored delivery errors. Include scan results, stale updates, protection failures, ransomware and service recovery.
- [ ] Add grouped history, unread counts, direct navigation, quiet hours and gaming controls. Require confirmation in the app for sensitive actions. Verify locked sessions, account switching, disconnected companion, Windows suppression and replay without duplicates. Reconcile all event IDs with history.

### 4. Keep releases and intelligence current

- [ ] In `src/update.rs`, `src/engine.rs` and `src/service.rs`, validate signed versioned manifests, provenance, expiry, compatibility and integrity before activation. Use maintained update libraries. Cover app, rules, domain feeds and optional engines.
- [ ] Stage updates atomically. Test interrupted downloads, invalid signatures, downgrade attempts, expired metadata, disk-full and restart. Preserve a verified working version and surface stale coverage for both user and service stores.
- [ ] Add staged release channels, emergency revocation, rollback drills and a maintainer response rota. Prove a faulty release can be withdrawn and repaired without manual file edits.

### 5. Prove protection before execution

- [ ] In `src/scan.rs`, `src/guard.rs` and `src/driver.rs`, share conservative cache invalidation. Add same-size, same-time middle-edit, concurrent-write and definition-change tests. Recheck when identity is uncertain. An incomplete check must never become a cached clean result.
- [ ] Test `driver/holdfast_minifilt.c` and `driver/protocol.h` with a loaded driver on each supported Windows branch. Record actual first-open decisions, timeouts, cancellations, service outages, reboots and disk pressure. Pipe tests remain unit evidence only.
- [ ] Resolve the current 75 ms first-run gap with a reviewed bounded decision policy. Require zero unintended launches in the agreed blocking fixtures, no deadlocks or boot failures, and accurate reporting of every unresolved decision. Do not equate a late detection with prevention.

### 6. Improve detection and recovery

- [ ] Map coverage in `src/engine.rs`, `src/script.rs`, `src/ransom.rs`, `src/web.rs` and `amsi/`. Prioritize misses from independent evaluations. Validate behavioral decisions against legitimate developer tools, installers, signed apps and archives.
- [ ] Exercise quarantine, trusted restore, canary alerts and snapshot recovery in `src/quarantine.rs` and `src/rollback.rs`. Check inaccessible files, unavailable snapshots, interrupted restores, competing edits and low disk. Preserve originals and report exact recovery limits.
- [ ] Establish consent-based false-positive submissions, correction turnaround, definition rollback and independent retesting. Never upload personal files by default.

### 7. Qualify the integrated release

- [ ] Execute all eight [elevated guest checks](../../../PLAN.md#stage-2-validation-checklist) on each supported build, including service recovery, real AMSI hosts, DNS restoration, firewall, snapshots, VPN, optimizer/vault and uninstall. Include interrupted upgrade, reboot and standard-user sessions.
- [ ] Add Windows CI alongside `.github/workflows/macos.yml`. Publish signed binaries, checksums, dependency inventory, build instructions, license review for redistributed feeds, a security reporting policy and a supported-version schedule. Have a second builder reproduce the unsigned artifacts.
- [ ] Obtain independent security review and the first comparison results. Close critical and high findings, repeat affected checks and document residual risks. Require 30 continuous pilot days per supported configuration without unexplained protection loss, crashes causing lost protection or data loss.

### 8. Rehearse the switch and rollback

- [ ] In a disposable guest, document current protection, backups, recovery media, reinstall access and a verified fallback. Rehearse the vendor-supported handoff, restart and Windows Security status checks. Avoid concurrent competing real-time engines.
- [ ] Simulate installation failure and verify fallback protection before reconnecting. Rehearse restoring the previous provider, DNS, firewall and network state. Record actual recovery time and check access to quarantined items.
- [ ] Require a signed readiness decision for the exact target configuration. Only then schedule a separately approved personal cutover. Confirm active protection, fresh rules, notification delivery, scan completion and recovery after reboot. Revert immediately on a failed check.

## B. Replace the entire consumer suite

### 9. Freeze the feature inventory and close Windows gaps

- [x] Create `docs/release/ultimate-matrix.md` from the [Canadian Ultimate Family listing](https://www.bitdefender.com/en-ca/consumer/ultimate-security), installed product walkthrough and regional terms. Record each outcome, platform, default, limit, cost, Holdfast equivalent and test. Refresh before each comparison. Count missing and unknown rows in the denominator.
- [ ] Implement and independently test interactive application firewall decisions, webcam and microphone visibility, vulnerability and Wi-Fi assessments, secure banking isolation, privacy controls and reversible optimization. Verify genuine permissions, unsupported devices, safe reversal and accurate scope for each.

### 10. Protect browsing and communications

- [ ] Extend `core/` and `src/web.rs` with a browser companion in `browser/`. Test phishing, fake shops, scam checkout warnings, malicious ads, tracking protection and benign lookalikes across supported browsers. Explain each warning and provide a correction path.
- [ ] Cover consent-based email, chat and SMS scam warnings where platforms permit. Measure language-specific false positives and misses. Keep private content local by default. Require separate privacy and model safety evaluation before shipping any AI feature.

### 11. Deliver the premium services transparently

- [ ] Extend `src/vault.rs` and the browser companion with import/export, origin-bound autofill and optional encrypted sync. Independently review key management and test account loss, offline edits, recovery and removal using dummy entries.
- [ ] Expand `src/vpn.rs` with provider choice, connection health, leak protection and tested recovery. Measure traffic limits, geographic coverage, availability and costs. A user-supplied WireGuard profile alone cannot satisfy managed unlimited VPN parity.
- [ ] Add opt-in breach monitoring, identity alerts and remediation guidance through licensed sources. Verify timely alerts and deletion with synthetic identities. Record unavailable benefits explicitly.
- [ ] Publish self-hostable service code, protocols, deployment instructions and monthly cost estimates. Test with hosted services unavailable. Keep core protection free and account-free. Budget signing, lab fees, feed rights, VPN traffic and incident response before promising ongoing service.

### 12. Complete devices and family protection

- [ ] Build and test `apple/Holdfast.xcodeproj` on real Apple hardware. Obtain macOS entitlements, validate upgrades and removal, and document actual iOS coverage. Build `android/` against `core/` and test supported Android versions.
- [ ] Deliver optional device management, family roles, content categories, routines and screen-time controls. Test consent, revocation, lost devices, offline enforcement and separation between households. Verify the advertised household limits with real device enrollments.
- [ ] Require every matrix row to pass, including accessibility, support and recovery workflows. Publish partial coverage when a platform or external service prevents parity.

## C. Publish the verdict

### 13. Repeat the independent comparison

- [ ] Commission the second blinded evaluation with fresh cases. Publish methodology, funding, versions, raw aggregate counts, uncertainty, limitations and regressions in `docs/release/comparison.md`.
- [ ] Have an independent reviewer recompute the results and verify 100% outcome coverage. Publish only claims the data supports. Reassess after major changes and at least every six months. Withdraw affected claims when evidence expires or a regression appears.

**First deliverable:** a strict readiness report that correctly says Holdfast is not ready today. The next visible deliverable is reliable branded desktop alerts. The longest external dependencies are Windows eligibility, independent testing and funded service coverage. No completion date is credible until those are confirmed.
