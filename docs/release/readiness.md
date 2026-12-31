# Release readiness ledger

**Verdict: not ready to replace a primary antivirus.** Holdfast is a companion until every gate below shows `pass` with an evidence link for the exact build and Windows configuration being released. A gate with no evidence, stale evidence (older than the build) or a manual step without a sign-off counts as open.

Owner for every gate today: the maintainer (ticoalmeidalee). Gates move to `pass` only by editing this file in the same commit that adds the evidence.

Roadmap and task numbers: [replacement plan](../superpowers/plans/2026-12-31-holdfast-replacement.md).

## Decision A: Windows replacement

| # | Gate | Status | Evidence | Blocked by |
|---|---|---|---|---|
| 1 | Readiness is machine-checkable: `verify-guest.ps1 -Release` exits 0 only on a full pass | pass | `tools/test-readiness.ps1` | |
| 1 | Elevated guest run of all eight Stage 2 checks, `-Release` exit 0 | open | | Disposable elevated Windows 10 22H2 and 11 guests |
| 2 | INF layouts validated with InfVerif | open | | Windows SDK tools on a build host |
| 2 | Signed app, service, AMSI provider, installer and driver | open | | Code-signing certificate, EV certificate, WHQL |
| 2 | Minifilter altitude, ELAM, protected (PPL) service | open | | Company identity, Microsoft altitude assignment, MVI membership |
| 3 | Branded alerts (`Holdfast.Security`), delivery errors logged, service alerts relayed to the signed-in user's guard | built | `notifications::tests`, `holdfast test-alert` on Windows 10 22H2 | Live relay from the installed service; quiet hours, gaming mode, tray icon, alert history page |
| 4 | Signed app updates: Ed25519-signed manifest, newer-only, per-file SHA-256, staged hand-over | built | `release::tests`, `docs/release/publishing.md` | Real key on E: not yet made; first signed release; service self-update; definition feeds are not signed by us |
| 5 | Cache identity: no stale verdict for a same-size, same-time rewrite (NTFS) | pass | `scan::tests::content_key_changes_for_any_rewrite_with_the_same_size_and_times` | FAT/USB drives keep the 4 KiB-ends fallback |
| 5 | Loaded-driver first-open decisions on each Windows branch | open | | Kernel-debugging guest with a test-signed driver |
| 6 | Detection and false-positive rates on a representative set | open | | Independent lab or curated sample corpus |
| 7 | Windows CI with unsigned artifacts and checksums, security policy | built | `.github/workflows/windows.yml`, `SECURITY.md` | First green CI run after push; second builder reproducing the artifacts; dependency inventory and feed license review |
| 7 | Independent security review, 30-day pilot per configuration | open | | Reviewer, pilot machines |
| 8 | Switch and rollback rehearsed in a guest | open | | All gates above |

## Decision B: full Ultimate replacement

The full launch checklist is in [launch.md](launch.md). Tracked feature by feature in [ultimate-matrix.md](ultimate-matrix.md). Open until every row passes on each applicable platform.

## Decision C: demonstrated superiority

Open. Requires A, B and two independent blinded comparisons published in `comparison.md`.
