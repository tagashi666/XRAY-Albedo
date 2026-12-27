#!/usr/bin/env bash
# Prepare the local SwiftPM binary for a physical iPhone. No signing or uploads.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
root="$(pwd -P)"
project="$root/platform/apple/XrayClient"
config="$project/Config/Local.xcconfig"
output="$root/target/mobile/apple"
framework="$output/XrayRust.xcframework"
tools="$root/target/mobile/iphone-tools"
headers="$root/crates/xray-ffi/include"
target=aarch64-apple-ios

fail() { echo "prepare-iphone: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null || fail "Missing $1. See docs/testing-iphone.md"; }

prebuilt=0
setup=0
check=0
configure=0
while (( $# )); do
  case "$1" in
    --prebuilt) prebuilt=1 ;;
    --setup) setup=1 ;;
    --check) check=1 ;;
    --configure)
      (( $# >= 3 )) || fail "Expected --configure TEAM_ID BUNDLE_PREFIX"
      team="$2"
      prefix="$3"
      [[ "$team" =~ ^[A-Z0-9]{10}$ ]] || fail "Invalid Team ID"
      [[ "$prefix" =~ ^[a-zA-Z0-9-]+([.][a-zA-Z0-9-]+)+$ ]] || fail "Invalid bundle prefix"
      [[ "$prefix" != org.example && "$prefix" != com.yourcompany ]] || fail "Use your own bundle prefix"
      configure=1
      shift 2 ;;
    -h|--help)
      echo "Usage: bash scripts/prepare-iphone.sh [--setup | --prebuilt] [--check | --configure TEAM_ID BUNDLE_PREFIX]"
      echo "Default: build arm64 iOS and fetch verified geodata. --prebuilt uses the installed XCFramework."
      echo "--setup installs Rust components and local bindgen. --check only inspects prerequisites."
      exit 0 ;;
    *) fail "Unknown option: $1" ;;
  esac
  shift
done
(( !setup || (!check && !prebuilt) )) || fail "--setup cannot be combined with --check or --prebuilt"
(( !check || !configure )) || fail "--check does not write signing settings"
if (( configure )); then
  [[ ! -e "$config" && ! -L "$config" ]] || fail "Local.xcconfig exists. Edit it or omit --configure."
fi

[[ "$(uname -s)" == Darwin ]] || fail "A Mac with Xcode is required."
for cmd in xcrun xcodebuild python3 lipo shasum; do need "$cmd"; done
xcodebuild -version
sdk="$(xcrun --sdk iphoneos --show-sdk-path)"
[[ -d "$sdk" ]] || fail "Install iOS platform support in Xcode."
[[ -f "$project/XrayClient.xcodeproj/project.pbxproj" ]] || fail "Missing XrayClient project."

# Verify the device library rather than accepting a simulator arm64 archive.
verify_framework() {
  local archive
  archive="$(python3 - "$1" "$headers" <<'PY'
import plistlib
import sys
from pathlib import Path

framework, headers = map(Path, sys.argv[1:])
def require(condition, message):
    if not condition:
        raise SystemExit(message)

info = framework / "Info.plist"
require(info.is_file(), f"Missing {info}. Unpack the XCFramework or omit --prebuilt.")
slices = plistlib.loads(info.read_bytes())["AvailableLibraries"]
device = [item for item in slices if item["SupportedPlatform"] == "ios"
          and not item.get("SupportedPlatformVariant") and "arm64" in item["SupportedArchitectures"]]
require(len(device) == 1, "Expected one arm64 iOS device slice.")
item = device[0]
require(item["LibraryIdentifier"] == "ios-arm64" and item["HeadersPath"] == "Headers"
        and item["LibraryPath"] == "libxray_ffi.a", "Unexpected iOS archive layout.")
base = framework / item["LibraryIdentifier"]
for name in ("module.modulemap", "xray_ffi.h"):
    require((base / "Headers" / name).read_bytes() == (headers / name).read_bytes(),
            f"Wrong revision of {name}. Use artifacts from the same commit.")
print(base / item["LibraryPath"])
PY
)" || return 1
  lipo "$archive" -verify_arch arm64
}

verify_geodata() {
  local asset digest file
  for asset in GEOIP GEOSITE; do
    digest="$(awk -F'"' -v key="${asset}_SHA256=" '$1 == key {print $2}' scripts/fetch-geodata.sh)"
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || fail "No pinned digest for $asset"
    file="$(printf '%s' "$asset" | tr '[:upper:]' '[:lower:]').dat"
    (cd "$project/dat" && printf '%s  %s\n' "$digest" "$file" | shasum -a 256 -c -) ||
      fail "Missing or invalid $file. Run bash scripts/fetch-geodata.sh and try again."
  done
}

if (( prebuilt )); then
  verify_framework "$framework"
  verify_geodata
else
  for cmd in rustup cargo cmake curl; do need "$cmd"; done
  export PATH="$tools/bin:$PATH"
  if (( setup )); then
    rustup show active-toolchain
    rustup target add "$target"
    rustup component add rustfmt
    if [[ "$(bindgen --version 2>/dev/null || true)" != "bindgen 0.72.1" ]]; then
      cargo install --root "$tools" --locked bindgen-cli --version '=0.72.1'
    fi
  fi
  rustup target list --installed | grep -Fx "$target" || fail "Missing Rust iOS target. Use --setup."
  [[ "$(bindgen --version 2>/dev/null || true)" == "bindgen 0.72.1" ]] || fail "Use --setup for bindgen 0.72.1."
  export IPHONEOS_DEPLOYMENT_TARGET=15.0
  CLANG_PATH="$(xcrun --find clang)"
  export CLANG_PATH
  export LIBCLANG_PATH="$(dirname "$CLANG_PATH")/../lib"
  [[ -f "$LIBCLANG_PATH/libclang.dylib" ]] || fail "Select full Xcode with xcode-select."
  export BINDGEN_EXTRA_CLANG_ARGS_aarch64_apple_ios="--target=arm64-apple-ios15.0 -isysroot '$sdk'"
fi

if (( check )); then
  echo "iPhone prerequisites OK. Signing is checked by Xcode when running on the device."
  exit 0
fi

if (( !prebuilt )); then
  mkdir -p "$output"
  if [[ -e "$framework" || -L "$framework" ]]; then
    [[ ! -L "$framework" && -f "$framework/Info.plist" && -d "$framework/ios-arm64" ]] ||
      fail "Move the existing XCFramework aside before rebuilding."
    if /usr/libexec/PlistBuddy -c 'Print :AvailableLibraries:1' "$framework/Info.plist" >/dev/null 2>&1; then
      fail "Full XCFramework present. Use --prebuilt or move it aside."
    fi
  fi
  temp="$(mktemp -d "$output/.iphone.XXXXXX")"
  trap 'rm -rf "$temp"' EXIT
  printf '%s\n' '#include <TargetConditionals.h>' '#include <stdint.h>' > "$temp/iphone.h"
  TARGET="$target" bindgen "$temp/iphone.h" --output "$temp/iphone.rs"
  export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$output/cargo/iphone}"
  cargo build --locked --release -p xray-ffi --target "$target"
  xcodebuild -create-xcframework \
    -library "$CARGO_TARGET_DIR/$target/release/libxray_ffi.a" -headers "$headers" \
    -output "$temp/XrayRust.xcframework"
  verify_framework "$temp/XrayRust.xcframework"
  if [[ -d "$framework" ]]; then mv "$framework" "$temp/previous"; fi
  if ! mv "$temp/XrayRust.xcframework" "$framework"; then
    if [[ -d "$temp/previous" ]]; then
      trap - EXIT
      mv "$temp/previous" "$framework"
    fi
    fail "Could not install XCFramework."
  fi
  bash scripts/fetch-geodata.sh
fi

if (( configure )); then
  (umask 077; set -C; printf 'XRAY_BUNDLE_ID_PREFIX = %s\nDEVELOPMENT_TEAM = %s\n' "$prefix" "$team" > "$config")
fi
if [[ ! -s "$config" ]]; then echo "For device signing, create Config/Local.xcconfig as described in docs/testing-iphone.md."; fi
echo "Ready. Open platform/apple/XrayClient/XrayClient.xcodeproj and choose XrayClient."
