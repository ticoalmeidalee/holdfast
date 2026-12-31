# Publishing a signed release

Installed copies accept an update only when it is signed with the release key, is a higher version than their own and every file matches its signed hash. The key lives only on the maintainer's offline E: drive, sealed with a passphrase. It is not backed up (owner's decision, 2026-12-31): if the drive is lost, no installed copy can be updated again and users must reinstall by hand.

## Get the build

GitHub builds the release, so nothing is compiled on the maintainer's PC. Push the release commit, wait for both jobs of the Windows build to pass, then in PowerShell in the repo:

```powershell
$run = gh run list --workflow windows.yml --commit (git rev-parse HEAD) --status success --limit 1 --json databaseId --jq '.[0].databaseId'
gh run download $run --name holdfast-windows-unsigned --dir dist\release
```

Use an empty folder each time. If `$run` is empty, the build has not passed: stop. The signature vouches for whatever GitHub built, so sign only a run of your own commit in this repository.

Never run a downloaded build while E: is plugged in, and never type the key's passphrase into one. If GitHub's build were ever tampered with, it could copy the key.

## One time: make the key and the signing copy

This is the only part compiled on the maintainer's PC. Run `cargo build --release --locked`, plug in E: and run, typing the passphrase twice at the hidden prompt:

```powershell
New-Item -ItemType Directory -Force E:\Holdfast | Out-Null
.\target\release\holdfast.exe release-key E:\Holdfast\release-signing.key
```

Copy the printed public key into `RELEASE_KEY` in `src/release.rs` (as 32 bytes) and commit. Build once more, then keep that trusted copy with the key and free the disk space:

```powershell
Copy-Item target\release\holdfast.exe E:\Holdfast\sign.exe
cargo clean
```

Unplug E:. The public key is safe to publish. The key file and passphrase never go in the repo, CI or the vault.

## Each release

1. Raise `version` in `Cargo.toml`, commit and push.
2. Get the build as above. `dist\release` is the `<folder>` below.
3. Plug in E: and sign with the trusted copy: `E:\Holdfast\sign.exe release-sign E:\Holdfast\release-signing.key <folder> <version>`. It reads the new program without running it, and refuses one built as another version or without this key.
4. Unplug E:. Publish all four files: `gh release create v<version> <folder>\holdfast.exe <folder>\holdfast_amsi.dll <folder>\manifest.json <folder>\manifest.sig --title "Holdfast <version>"`.
5. Installed copies find it within a day, alert once, and install when the user presses **Install update** on Home (or runs `holdfast app-update install`).

The system service in Program Files is not updated by this. Update it from an elevated prompt with the new build until the service learns to update itself.
