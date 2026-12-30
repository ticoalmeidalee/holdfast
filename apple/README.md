# Holdfast for macOS and iOS

Universal SwiftUI client targeting **macOS 13+** (Apple Silicon and Intel) and **iOS 16+** (iPhone and iPad), backed by the shared `holdfast-core` Rust static library.

## Scope and platform limits

- **On-demand file and link checks:** Scans user-selected files (and folders on macOS) offline against imported SHA-256 hash lists, Malware/Scam domain lists, built-in harmless test markers (assembled at runtime by `test_file_content`, plus EICAR), and nested ZIP archives up to 3 levels / 32 MiB.
- **No background monitoring on iOS:** Apple's App Sandbox prevents third-party iOS apps from scanning other apps' files or intercepting system processes.
- **No background daemon on macOS yet:** Real-time pre-execution blocking on macOS requires an Apple Developer ID + Endpoint Security System Extension (`com.apple.developer.endpoint-security.client` entitlement from Apple).

## Build on macOS

1. Install Xcode 16+ (with iOS SDK) and Rust (`rustup`).
2. From the repo root, build and package the universal static libraries:
   ```sh
   sh apple/build-core.sh
   ```
3. Open `apple/Holdfast.xcodeproj` in Xcode, pick your development signing team, and build the `Holdfast` scheme for **My Mac**, **iOS Simulator**, or a physical iPhone/iPad.
4. For automated CLI verification on macOS:
   ```sh
   xcodebuild -project apple/Holdfast.xcodeproj -scheme Holdfast -destination 'platform=macOS' CODE_SIGNING_ALLOWED=NO build
   xcodebuild -project apple/Holdfast.xcodeproj -scheme Holdfast -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
   ```
