# Ordonnanz Android app

Kotlin + Jetpack Compose shell over the generated UniFFI bindings in `../generated/kotlin`.

- `service/OrdonnanzVpnService.kt` is the `VpnService`; it builds a fail-closed full-tunnel
  interface, detaches the TUN fd once and hands it to Rust through `attach_tun_fd`.
- `model/VpnPlan.kt` excludes built-in non-loopback private IPv4/IPv6 ranges so local devices
  stay reachable: Android 13+ uses `VpnService.Builder.excludeRoute`, while older supported
  releases install the equivalent public CIDR complement routes.
- `service/TunnelController.kt` owns the single `Core` instance and exposes
  `StateFlow<TunnelUiState>` to the Activity, notification and Quick Settings tile.
- `MainActivity.kt` requests VPN permission with `VpnService.prepare`, imports share links
  through the Rust importer, connects/disconnects, runs the leak probe and shows logs.

## Build

```bash
export ANDROID_HOME="$HOME/Library/Android/sdk"
export JAVA_HOME="/opt/homebrew/opt/openjdk@17"
./gradlew :app:testDebugUnitTest :app:assembleDebug
```

The debug APK contains the generated bindings; the native `libordonnanz_mobile.so` for each
ABI is produced with `cargo ndk` from `crates/ordonnanz-mobile` and copied into
`app/src/main/jniLibs/<abi>/` (see `docs/book/src/mobile.md`). Device/emulator permission and
tunnel tests require an Android device or AVD with a built native library and were not run
on this host.