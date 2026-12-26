# webauthn-client-swift-bridge

This internal Kotlin/Native module adapts the iOS passkey client for a Swift facade. Its static
`WebAuthnBridge.xcframework` supports iOS 16 and later on arm64 devices and Apple Silicon simulators.
Treat its exported types as internal implementation details.

Set the presentation window on the main thread before a ceremony. Each bridge runs one ceremony at
a time and clears its window on completion or cancellation. SKIE propagates Swift task cancellation.
The bridge reports malformed requests as `invalidOptions` before prompting.

The general registration and authentication methods return raw WebAuthn JSON. Review extension
outputs before sharing that JSON. For local key derivation, use `authenticateWithPrf`. It checks
the supplied salts against any PRF options and keeps the 32-byte results separate from the assertion
sent to the relying party. Keep those results local.

## Local verification

<!-- doc-example: id=client-webauthn-client-swift-bridge-readme-bash-1; owner=markdown; verify=syntax; audience=contributor -->
```bash
./gradlew :client:webauthn-client-swift-bridge:assembleWebAuthnBridgeReleaseXCFramework --stacktrace
```

Run `tools/swift/check-xcframework.sh` after assembly to check both slices, the privacy manifest,
license, notices, deployment target, and Swift import and linking. The bridge uses SKIE 0.10.17
with Kotlin 2.5.0.
