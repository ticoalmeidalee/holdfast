# Publishing a signed release

Installed copies accept an update only when it is signed with the release key, is a higher version than their own and every file matches its signed hash. The key lives only on the maintainer's offline E: drive, sealed with a passphrase. It is not backed up (owner's decision, 2026-12-31): if the drive is lost, no installed copy can be updated again and users must reinstall by hand.

## One time: make the key

Plug in E:, open PowerShell in the repo and run, typing the passphrase twice at the hidden prompt:

```powershell
New-Item -ItemType Directory -Force E:\Holdfast | Out-Null
.\target\release\holdfast.exe release-key E:\Holdfast\release-signing.key
```

Copy the printed public key into `RELEASE_KEY` in `src/release.rs` (as 32 bytes), commit, and unplug E:. The public key is safe to publish. The key file and passphrase never go in the repo, CI or the vault.

## Each release

1. Raise `version` in `Cargo.toml`, commit, and let the Windows CI run pass.
2. Build locally: `cargo build --release --workspace`, then copy `target\release\holdfast.exe` and `holdfast_amsi.dll` into an empty folder.
3. Plug in E: and sign: `.\target\release\holdfast.exe release-sign E:\Holdfast\release-signing.key <folder> <version>`. It refuses a key other than the trusted one and a version the program was not built as.
4. Unplug E:. Publish all four files: `gh release create v<version> <folder>\holdfast.exe <folder>\holdfast_amsi.dll <folder>\manifest.json <folder>\manifest.sig --title "Holdfast <version>"`.
5. Installed copies find it within a day, alert once, and install when the user presses **Install update** on Home (or runs `holdfast app-update install`).

The system service in Program Files is not updated by this. Update it from an elevated prompt with the new build until the service learns to update itself.
