# Holdfast plan

Goal: an open source antivirus for Windows, shipped as one .exe, that can eventually replace Bitdefender.
Holdfast is an original program. It contains no Bitdefender code, signatures or branding.

## What a commercial suite does, and where Holdfast stands

| Protection | MVP | How |
|---|---|---|
| Known malware | Yes | YARA Forge rules, optional ClamAV signatures, optional hash lists |
| Quick, full and folder scans | Yes | Parallel, remembers unchanged clean files |
| Zip archives | Yes | Nested, with zip-bomb limits. ClamAV opens more formats |
| New file protection | After the write | Watches user-writable folders |
| Program protection | After the start | Checks each new process within about a quarter second, then stops it |
| Quarantine and undo | Yes | Restoring a file also trusts that exact content |
| Daily updates | Yes | Rules and ClamAV, kept only if they load |
| Block before a file opens or runs | No | Needs a signed kernel driver |
| Behavior and ransomware rollback | No | Stage 2 and 3 |
| Script and in-memory attacks | Partly, after the start | Checks script hosts' command lines and the scripts they name. Code hidden inside a running script needs AMSI (stage 2) |
| Web, phishing and email filtering | Partial | URL warnings only. No traffic interception or mail integration |
| Protection from being killed | No | Needs Microsoft's anti-malware vendor program |

## Stages

1. **MVP (this version).** Second-opinion scanner and background guard. Use it beside a main antivirus.
2. **Stronger without a driver.** Ransomware bait files, watching script hosts' command lines, an AMSI provider,
   a Windows service so malware running as the user cannot simply stop it, signed releases.
3. **Real replacement.** A minifilter driver that blocks before open and run, plus an early-launch driver.
   This needs a company identity, an EV certificate, Microsoft driver signing and membership of the
   Microsoft Virus Initiative. Then independent testing (AV-TEST or AV-Comparatives) to prove the quality.

## Bitdefender feature clone

Goal: match the protection in Bitdefender's top plan, with original code and no Bitdefender
assets. Feature set below is from Bitdefender's current Total Security / Premium offering; re-check
the live product page before claiming parity.

| Bitdefender feature | Holdfast | Phase |
|---|---|---|
| Real-time AV, on-demand scans, quarantine | Done | MVP |
| Ransomware protection | Done: canary files + rapid-encryption stop | 1 |
| Script and fileless blocking | Done: command-line scan of script hosts | 1 |
| Cannot be turned off by malware | Done: Windows service | 1 |
| Web and phishing blocking | Domain blocklist | 2 |
| Firewall | Windows Firewall rules | 2 |
| Block before a file runs | Kernel minifilter | 3 (needs MS signing) |
| Ransomware rollback | Shadow-copy restore | 3 |
| VPN | Done: WireGuard, drives the official client | 4 |
| Password manager, optimizer | Separate modules, not built | 4 |

Phase 1 is built and committed: ransomware canaries, script/fileless detection, and the self-protection service.
Phase 2 adds warnings from the ShadowWhisperer Malware domain list and inbound and outbound Windows Firewall rules. A WireGuard VPN (import, connect, disconnect, status) is added on top, driving the official WireGuard for Windows client. AMSI is optional and needs more work.

## When it is fair to remove Bitdefender

Removing it now is reasonable only if Microsoft Defender takes over as the main antivirus, with Holdfast beside it.
Holdfast alone should wait until stage 3 is done and independently tested.
