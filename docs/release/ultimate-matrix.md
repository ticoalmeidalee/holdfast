# Bitdefender Ultimate Security feature matrix

Source: the [Canadian Ultimate Security listing](https://www.bitdefender.com/en-ca/consumer/ultimate-security), as reviewed on 2026-12-31. This is from the public listing only. Before any comparison, refresh it from an installed walkthrough and the regional terms, and record versions, limits and prices.

Status: **pass** means a test proves the outcome on that platform. **built** means code exists but has not been proven live. **partial** means a narrower version exists. **missing** means nothing exists yet. **unknown** means the Bitdefender side still needs checking. Missing and unknown rows count against coverage.

Coverage today: 0 of 30 rows pass.

| # | Outcome | Platforms | Holdfast equivalent | Status | Test or blocker |
|---|---|---|---|---|---|
| 1 | On-demand malware scanning | Win, Mac, iOS, Android | `scan.rs`, `core/`, Apple app | built (Win), partial (Apple) | Detection rate needs an independent lab |
| 2 | Real-time file protection | Win, Mac, Android | `guard.rs`, service | built | Elevated guest run (readiness gate 1) |
| 3 | Pre-execution blocking | Win | `driver.rs` + minifilter | partial | Loaded, signed driver; 75 ms fail-open |
| 4 | Behavioral threat detection | Win | process and script monitors | partial | Coverage map, Task 6 |
| 5 | Ransomware protection | Win | canaries, shadow-copy wipe blocking | built | Elevated guest run |
| 6 | Ransomware file recovery | Win | `rollback.rs` | built | Live shadow-copy restore |
| 7 | Quarantine and restore | Win | `quarantine.rs` | built | Unit tests only |
| 8 | Script protection (AMSI) | Win | `amsi/` | built | Live AMSI host registration |
| 9 | Malicious website blocking | Win | Web Shield (`web.rs`) | built | Live DNS switching and restore |
| 10 | Phishing and fraud site detection | Win, Mac, iOS, Android | domain blocklist only | partial | Browser companion, Task 10 |
| 11 | Browser security extension | Win, Mac | none | missing | Task 10 |
| 12 | Email and message scam protection | all | none | missing | Task 10 |
| 13 | AI scam assistant | all | none | missing | Task 10, separate privacy and safety review |
| 14 | Firewall | Win | `firewall.rs` | partial | Interactive per-app decisions, Task 9 |
| 15 | Webcam protection | Win, Mac | Privacy page: which apps used the camera, and when | partial | Visibility only; blocking is not built |
| 16 | Microphone monitoring | Win, Mac | Privacy page: which apps used the microphone, and when | built | `privacy::tests`; live alert on new use not built |
| 17 | Secure banking browser | Win | none | missing | Task 9 |
| 18 | Vulnerability assessment | Win | Privacy page: outdated apps via winget | partial | Outdated apps only; no CVE matching or Windows settings audit |
| 19 | Wi-Fi security advisor | Win | none | missing | Task 9 |
| 20 | Password manager | all | offline vault (`vault.rs`) | partial | Autofill, sync, extensions, Task 11 |
| 21 | Unlimited VPN service | all | user-supplied WireGuard (`vpn.rs`) | partial | Managed servers cost money, Task 11 |
| 22 | Identity and dark web monitoring | all | none | missing | Licensed breach source, Task 11 |
| 23 | System optimizer | Win | `optimize.rs` | built | Live `optimize clean` and startup toggles |
| 24 | Desktop notifications | Win, Mac | `notifications.rs`, tray icon (`tray.rs`), quiet hours, full-screen hold, 1-hour pause | built | Live relay from the installed service |
| 25 | Boot-time protection (ELAM) | Win | none | missing | EV certificate, MVI membership |
| 26 | Anti-tamper protection | Win | SYSTEM service only | partial | PPL needs ELAM signing |
| 27 | Central device management | all | none | missing | Task 12 |
| 28 | Parental controls | all | none | missing | Task 12 |
| 29 | macOS and iOS apps | Mac, iOS | `apple/` | partial | Build on a Mac; Endpoint Security entitlement |
| 30 | Android app | Android | none | missing | Task 12 |

Rows to confirm on an installed copy: device limits per plan, VPN traffic and country limits, identity-monitoring coverage in Canada, which features differ between Individual and Family, and which are add-ons in this region (unknown until checked).
