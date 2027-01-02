#!/usr/bin/env bash
# Run after the XCFramework, arm64 CLI code-size report and pinned geodata.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

[[ "$(git rev-parse HEAD)" == "${GITHUB_SHA:?}" ]]
arm_cli="${CARGO_TARGET_DIR:?}/aarch64-apple-darwin/release/xray-rust"
intel_cli="$CARGO_TARGET_DIR/x86_64-apple-darwin/release/xray-rust"
framework=target/mobile/apple/XrayRust.xcframework
test -x "$arm_cli"
test -f "$framework/Info.plist"

# Reuse both the arm64 CLI and the Mac dependencies built for xray-ffi.
cargo build --locked --release -p xray-cli --bin xray-rust --target x86_64-apple-darwin
stage="$(mktemp -d "${RUNNER_TEMP:?}/apple-stage.XXXXXX")"
out="$RUNNER_TEMP/apple-sdk"
archive="albedo-apple-$GITHUB_SHA.tar.gz"
mkdir -p "$stage/target/mobile/apple" "$out"

# Keep Package.swift's relative binaryTarget and the Swift test fixtures.
# Export only tracked files so that signing settings and caches stay local.
git archive "$GITHUB_SHA" -- platform/apple crates/xray-ffi/include \
  scripts/prepare-iphone.sh scripts/fetch-geodata.sh docs/testing-iphone.md \
  docs/mobile-report.md tests/fixtures/profile-import tests/fixtures/vless-encryption/imports.json \
  LICENSE THIRD_PARTY_NOTICES.md | tar -xf - -C "$stage"
test ! -e "$stage/platform/apple/XrayClient/Config/Local.xcconfig"
cp -R "$framework" "$stage/target/mobile/apple/"
cp platform/apple/XrayClient/dat/{geoip,geosite}.dat "$stage/platform/apple/XrayClient/dat/"
printf '%s\n' "$GITHUB_SHA" > "$stage/BUILD.txt"
lipo -create "$arm_cli" "$intel_cli" -output "$stage/xray-rust"
chmod 755 "$stage/xray-rust"
codesign --force --sign - --timestamp=none "$stage/xray-rust"

(
  cd "$stage"
  find . -type f ! -name SHA256SUMS -exec shasum -a 256 {} + > SHA256SUMS
  COPYFILE_DISABLE=1 tar -czf "$out/$archive" .
)
(
  cd "$out"
  shasum -a 256 "$archive" > "$archive.sha256"
  shasum -a 256 -c "$archive.sha256"
)

# Exercise the exact download, including executable mode and both Mach-O
# signatures. Only the host architecture can run on the Intel runner.
check="$(mktemp -d "$RUNNER_TEMP/apple-check.XXXXXX")"
tar -xzf "$out/$archive" -C "$check"
(
  cd "$check"
  shasum -a 256 -c SHA256SUMS
  lipo xray-rust -verify_arch arm64 x86_64
  codesign --verify --strict --all-architectures ./xray-rust
  ./xray-rust version
  bash scripts/prepare-iphone.sh --prebuilt
  swift package --package-path platform/apple describe
)
"$check/xray-rust" run -test -c stdin: < platform/desktop/examples/demo.json
