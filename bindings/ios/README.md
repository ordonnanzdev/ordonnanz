# Ordonnanz iOS app

SwiftUI shell plus a `NEPacketTunnelProvider` extension over the generated UniFFI bindings in
`../generated/swift`.

- `App/` — `OrdonnanzApp`, `HomeView`, `NETunnelController` (`NEVPNManager` permission and
  connect/disconnect flow), `TunnelViewModel`, and the coalesced `CoreEventBridge`.
- `Tunnel/` — `PacketTunnelProvider` owns `Core`, applies `NEPacketTunnelNetworkSettings`,
  and `PacketPump` moves Apple packet batches through `ingest`/`drain` with `BatchCodec`.
- `Shared/` — App Group `ProfileStore` and share-link import, mapped `RuleSetCache`, bounded
  `LogRing`, `BatchCodec`, and `TunnelModels`.
- `Tests/BindingContractTests.swift` — calls the generated Swift bindings against the host
  Rust library.

## Checks

```bash
# Typecheck every Swift source against the iPhone Simulator SDK and generated FFI module map
xcrun --sdk iphonesimulator swiftc -typecheck -module-name Ordonnanz \
  -target arm64-apple-ios17.0-simulator -I bindings/ios/FFI \
  bindings/generated/swift/ordonnanz_mobile.swift \
  bindings/ios/App/*.swift bindings/ios/App/Shims/*.swift \
  bindings/ios/Shared/*.swift bindings/ios/Tunnel/*.swift

# Run the Swift binding contract against the host library
cargo build -p ordonnanz-mobile
xcrun --sdk macosx swiftc -parse-as-library -module-name BindingContract \
  -target arm64-apple-macosx14.0 -I bindings/ios/FFI \
  bindings/generated/swift/ordonnanz_mobile.swift \
  bindings/ios/Tests/BindingContractTests.swift \
  -L target/debug -lordonnanz_mobile -Xlinker -rpath -Xlinker "$PWD/target/debug" \
  -o target/ios-swift-test/binding-contract
./target/ios-swift-test/binding-contract
```

## Xcode build

`project.yml` is the XcodeGen specification for the app and tunnel extension. A full device
build needs the Rust static library slices (`aarch64-apple-ios`, `aarch64-apple-ios-sim`),
provisioning profiles with the Network Extension entitlement and the App Group, and a signed
device/simulator run. Those signing assets and an on-device tunnel run are not available on
this host; the source tree is typechecked against the iOS SDK and the Swift bindings are
contract-tested against the real Rust library.