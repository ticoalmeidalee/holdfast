# Security policy

Holdfast is security software, so a flaw in it can put the PC it protects at risk. Please report vulnerabilities privately.

## Reporting

Use GitHub's private vulnerability reporting on this repository (**Security** tab, **Report a vulnerability**). Do not open a public issue for a vulnerability. Include the Holdfast revision, Windows build, what you did and what happened. Do not attach live malware; describe it or give a hash.

You should get a reply within 7 days. Fixes for confirmed issues are released as soon as they are ready, and the report is credited unless you ask otherwise.

## Supported versions

Only the latest commit on `master` is supported. Holdfast is not yet a release-ready primary antivirus: see [docs/release/readiness.md](docs/release/readiness.md).

## Scope

In scope: the Windows app, service, guard, AMSI provider, minifilter driver, vault, quarantine, update path and the shared core. Out of scope: third-party feeds and engines (YARA Forge, ShadowWhisperer lists, ClamAV, WireGuard), which should be reported to their own projects.
