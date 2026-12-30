#!/bin/sh
# Builds universal Rust static libraries for macOS, iOS, and iOS Simulator into apple/Libraries/.
# Run on macOS with Xcode command-line tools and rustup installed.
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/apple/Libraries"
TARGETS="aarch64-apple-darwin x86_64-apple-darwin aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios"

export MACOSX_DEPLOYMENT_TARGET=13.0
export IPHONEOS_DEPLOYMENT_TARGET=16.0

rustup target add $TARGETS

cargo build --manifest-path "$ROOT/Cargo.toml" -p holdfast-core --release --locked \
    --target-dir "$ROOT/target/apple-cross" \
    --target aarch64-apple-darwin \
    --target x86_64-apple-darwin \
    --target aarch64-apple-ios \
    --target aarch64-apple-ios-sim \
    --target x86_64-apple-ios

mkdir -p "$OUT/macosx" "$OUT/iphoneos" "$OUT/iphonesimulator"

lipo -create \
    "$ROOT/target/apple-cross/aarch64-apple-darwin/release/libholdfast_core.a" \
    "$ROOT/target/apple-cross/x86_64-apple-darwin/release/libholdfast_core.a" \
    -output "$OUT/macosx/libholdfast_core.a"

cp "$ROOT/target/apple-cross/aarch64-apple-ios/release/libholdfast_core.a" \
    "$OUT/iphoneos/libholdfast_core.a"

lipo -create \
    "$ROOT/target/apple-cross/aarch64-apple-ios-sim/release/libholdfast_core.a" \
    "$ROOT/target/apple-cross/x86_64-apple-ios/release/libholdfast_core.a" \
    -output "$OUT/iphonesimulator/libholdfast_core.a"

for lib in "$OUT/macosx/libholdfast_core.a" "$OUT/iphoneos/libholdfast_core.a" "$OUT/iphonesimulator/libholdfast_core.a"; do
    nm -g "$lib" | grep -q '_hf_check'
done

echo "Built universal holdfast-core static libraries in $OUT"
