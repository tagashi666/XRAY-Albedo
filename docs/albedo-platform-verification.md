# Albedo platform verification

## Windows x64

Run from the checkout root with the pinned Rust toolchain, the Visual Studio
C++ build tools, CMake and 64-bit Python 3.

```powershell
cargo check --locked -j 1 -p xray-cli -p xray-ffi
cargo build --locked --release -j 1 -p xray-cli -p xray-ffi
python scripts/check-windows-build.py target/release
```

The check runs `xray-rust.exe version`, tests an offline Freedom config from
standard input, loads `xray_ffi.dll`, resolves the function names in the C
header and queries the ABI and capability mask. It does not install a TUN
driver or check traffic on a VPN interface.

The WireGuard adapter builds GotaTun with `device` and `ring`. The Wintun
error downcast is compiled only with GotaTun's optional `tun` feature.
The raw Windows EOF check remains active for both configurations.
See [the patch list](../vendor/gotatun/XRAY-PATCH.md).

The Windows x64 check verified all 53 C exports, ABI 1.20 and capability
mask 0x1ffffffff on the pre-version-bump build. Repeat this check whenever
the CLI or core changes.

## Android ARM64

The Windows host has NDK 29.0.14206865 and the Rust target
`aarch64-linux-android`. The ARM64 FFI metadata check passed with the installed NDK. No Android
shared library or device test was verified here. The [Android build script](../scripts/build-android-libs.sh)
pins NDK 26.3.11579264 and API 24 for all four ABIs.

The ARM64 check used the following PowerShell session settings.
`cargo check` only produces metadata under
`target/aarch64-linux-android/debug`. To compile and link a development
library with the same environment, replace `check` with `build`. The output
would be `target/aarch64-linux-android/debug/libxray_ffi.so`.

```powershell
$ndk='C:\Android\Sdk\ndk\29.0.14206865'
$bin="$ndk\toolchains\llvm\prebuilt\windows-x86_64\bin"
$env:PATH="$bin;$env:PATH"
$env:ANDROID_NDK_HOME=$ndk
$env:CC_aarch64_linux_android="$bin\aarch64-linux-android24-clang.cmd"
$env:CXX_aarch64_linux_android="$bin\aarch64-linux-android24-clang++.cmd"
$env:AR_aarch64_linux_android="$bin\llvm-ar.exe"
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$env:CC_aarch64_linux_android
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS='-Dwarnings -C link-arg=-Wl,-z,max-page-size=16384'
cargo check --target aarch64-linux-android --locked -p xray-ffi -j 1
```
