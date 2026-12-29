# Holdfast

An open source antivirus for Windows 10 and 11 (64-bit) in one .exe. No account, no telemetry. Files never leave the PC.

**Status: MVP. Use it beside Bitdefender or Microsoft Defender, not instead of them.** See [PLAN.md](PLAN.md).

## Use

1. Run `holdfast.exe`. The build is not code-signed, so Windows SmartScreen may warn on other PCs.
2. Press **Turn on**. It downloads the detection rules, copies itself to `%LOCALAPPDATA%\Holdfast` and starts at sign-in.
3. Optional: press **Add ClamAV** for far more signatures. It is a 226 MB download and uses over 1 GB of memory.

Confirmed threats that the guard finds are quarantined automatically. Suspicious files are only reported, as is anything in the
Windows folder or signed by a trusted publisher and matched only by a rule. Scans never remove anything until you choose to.

The guard also checks how PowerShell, Windows Script Host and similar programs are started. A confirmed malicious script is
quarantined. Command lines that only look like an attack are reported and never stopped.

A quick scan covers files that arrived in the last 30 days, startup items and running programs. A full scan covers everything
and can take hours with ClamAV, which needs many seconds for some documents and installers. Later folder and quick scans skip
files that have not changed. Files over 128 MB are only compared with known hashes, and the results say so.

For stronger protection run `holdfast install-service`. It copies Holdfast to `Program Files` and also runs the guard as a
Windows service, so malware without administrator rights cannot stop it. Windows asks for permission first. The service has
its own quarantine and does not use ClamAV, and the window does not show it, so keep **Turn on** active too.
`holdfast uninstall-service` removes it.

Run `holdfast help` for the command line. In PowerShell add `| Out-Host` so it waits for the output.

To check that it works: `holdfast test-file "%USERPROFILE%\Downloads\test.txt"`. The file should vanish into quarantine.

To remove it: press **Turn off**, then delete `%LOCALAPPDATA%\Holdfast`. That also deletes quarantined files.

## Known hashes

abuse.ch offers a large malware hash list with a free account. Download an export, then run `holdfast add-hashes <file>`.

## Build

`cargo build --release` with the Rust MSVC toolchain. The result is `target\release\holdfast.exe`.

## Credits

Detection uses [YARA-X](https://github.com/VirusTotal/yara-x), rules from [YARA Forge](https://github.com/YARAHQ/yara-forge)
and optionally [ClamAV](https://www.clamav.net). Rules and ClamAV are downloaded from their own projects under their own
licenses and are not included here.
