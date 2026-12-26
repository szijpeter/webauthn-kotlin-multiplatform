# WebAuthn for native Swift

`WebAuthn` is the native Swift facade for the shared passkey client. It presents Swift-owned values,
structured concurrency, typed errors, late-bound presentation anchors, capability reporting, and an
optional PRF-derived crypto session without exposing generated Kotlin types to application code.

## Requirements

- iOS 16 or newer
- Xcode with Swift 6 package support. CI checks the latest stable version on the runner.
- arm64 iOS devices or arm64 iOS simulators
- a correctly signed `webcredentials` Associated Domains entitlement and matching relying-party association

Intel simulators are unsupported. For a local build on a Mac, run
`./gradlew :client:webauthn-client-swift-bridge:assembleWebAuthnBridgeReleaseXCFramework` from the
repository root. Add that directory as a local package in Xcode and select the `WebAuthn` product.
The [bridge build instructions](../client/webauthn-client-swift-bridge/README.md) cover local verification.

<!-- public-site:swift-release:start -->
## Release status

Use the [published Swift guide](https://szijpeter.github.io/webauthn-kotlin-multiplatform/mobile/swift/)
to find a verified install version. A Kotlin tag alone cannot resolve the Swift binary. The manifest on
`main` points to a local build.
<!-- public-site:swift-release:end -->

## Create the client

Pass the scene that initiated the request to `makeClient(for:)`. Resolve its key window just before
each ceremony so a second scene cannot receive the prompt.

<!-- doc-example: id=swift-readme-swift-1; owner=illustrative; verify=illustrative; audience=consumer; reason=Host window lookup depends on application scene ownership -->
```swift
import UIKit
import WebAuthn

@MainActor
func makeClient(for scene: UIWindowScene) -> PasskeyClient {
    PasskeyClient { [weak scene] in
        guard let scene, scene.activationState == .foregroundActive else { return nil }
        return scene.windows.first(where: \.isKeyWindow)
    }
}
```

Use the convenience `PasskeyClient(presentationAnchor:)` initializer only when the window identity is truly
stable for the client's lifetime.

## Testing application code

Use `any PasskeyClientProtocol` for registration, sign-in and capability checks. The protocol is
`Sendable` and runs on the main actor. Pass a `PasskeyClient` in production and a
[deterministic fake](Tests/WebAuthnTests/PasskeyClientProtocolTests.swift) in tests.

<!-- doc-example: id=swift-readme-swift-5; owner=illustrative; verify=illustrative; audience=consumer; reason=The surrounding application chooses its own dependency-injection and fake strategy -->
```swift
@MainActor
func register(
    using client: any PasskeyClientProtocol,
    optionsJSON: Data
) async throws -> Data {
    try await client.createCredential(optionsJSON: optionsJSON)
}
```

`PrfCryptoClient` takes the concrete `PasskeyClient`. For PRF tests, the
[demo service](../sample/swift-passkey/WebAuthnSwiftDemo/Services/PasskeyService.swift)
extends the basic protocol with a separate operation that returns a session the app can fake.

## Registration and authentication

Call the client on the main actor. Here `backend` starts each ceremony with fresh UTF-8 WebAuthn
options JSON as `Data`. Its finish methods must throw if verification fails. These examples use
options without PRF evaluation. The general methods return raw JSON including extension outputs.
Keep local PRF results off the wire by using `PrfCryptoClient` for key derivation.

<!-- doc-example: id=swift-readme-swift-2; owner=illustrative; verify=illustrative; audience=consumer; reason=Backend methods are application-owned integration points -->
```swift
let passkeys = makeClient(for: scene)
let creationOptions = try await backend.startRegistration()
let credentialResponse = try await passkeys.createCredential(optionsJSON: creationOptions)
try await backend.finishRegistration(responseJSON: credentialResponse)

let requestOptions = try await backend.startAuthentication()
let assertionResponse = try await passkeys.getAssertion(optionsJSON: requestOptions)
try await backend.finishAuthentication(responseJSON: assertionResponse)
```

The relying-party backend must validate challenge, origin, ceremony type, authenticator data, signature,
counter, and policy. A successful platform prompt alone is not an authenticated application session.

`PasskeyClientError` preserves cancellation, missing-credential, invalid-options, platform, codec, concurrency,
presentation, bridge-contract, and PRF-session failures as distinct Swift cases. Let `CancellationError` propagate to the calling task.

## Optional ceremony flow

Add [`WebAuthnFlow`](FLOW.md) for registration and sign-in with your own backend.
It forwards the state returned by start to finish and rejects overlapping calls on the same
`PasskeyFlow` instance. A successful flow returns the backend output, which can include a rejection.
Check that output before opening a session.

## Capabilities

Missing identifiers resolve to `.unknown`. Use the fallback for both unknown and unsupported capabilities.

<!-- doc-example: id=swift-readme-swift-3; owner=illustrative; verify=illustrative; audience=consumer; reason=Capability branch omits application-specific fallback UI -->
```swift
let capabilities = try await passkeys.capabilities()
if capabilities.supports(.prf) {
    // Offer PRF-backed application encryption.
}
```

## PRF-derived application crypto

PRF requires iOS 18 or newer. Check the runtime capability and keep a fallback for credentials or
providers without PRF support. Start a fresh ceremony. Generate a random salt with a secure random
source and save it alongside the ciphertext. To recover the same key, reuse the credential, salt,
context and output selection. Selecting `.second` requires a `secondSalt`. Options may omit PRF
evaluation or specify the same salts. This helper rejects `evalByCredential` and conflicting salts.

The client uses CryptoKit for HKDF-SHA-256 and AES-256-GCM. It removes PRF results from
`responseJSON` and returns them separately in `results`. Only send `responseJSON` to the backend.
The example clears the session after a single round trip.

<!-- doc-example: id=swift-readme-swift-4; owner=illustrative; verify=illustrative; audience=consumer; reason=Backend and secret values are application-owned integration points -->
```swift
guard capabilities.supports(.prf) else {
    // Offer the application's fallback.
    return
}
let prfOptions = try await backend.startAuthentication()
let prf = PrfCryptoClient(passkeyClient: passkeys)
let result = try await prf.authenticate(
    optionsJSON: prfOptions,
    firstSalt: callerOwnedRandomSalt,
    context: "com.example.account-vault"
)

do {
    try await backend.finishAuthentication(responseJSON: result.responseJSON)
    let sealed = try await result.session.encrypt(secret, associatedData: accountID)
    _ = try await result.session.decrypt(sealed)
    await result.session.clear()
} catch {
    await result.session.clear()
    throw error
}
```

Wait for backend verification before using a session. Clear it on rejection, sign-out and completion.
Clearing the session drops its key, but caller-owned `results` may remain in memory. Avoid logging or
persisting them. Store the complete ciphertext payload and check its associated data against the
intended account before opening a stored payload.

## Privacy and distribution

The bridge privacy manifest declares no tracking, data collection, tracking domains or required-reason
API use. The automated check covers selected symbols. Review the complete app and dependency privacy
report in Xcode before distribution.

Every framework slice also carries the project license and the complete
[`THIRD_PARTY_NOTICES.txt`](THIRD_PARTY_NOTICES.txt) for code linked into the static binary. Artifact checks
fail if either legal file is missing or stale.

Coordinated Swift and Kotlin releases use the same version. `publish-and-release` requires an HTTPS
evidence link for physical iPhone qualification of the source commit. It publishes the archive and
checksum and tags a manifest that pins the binary. `publish-only` publishes Maven artifacts alone.
`finalize-release` resumes GitHub finalization from retained inputs after Maven publication.

## Compatibility controls

Swift CI type-checks this guide against the Release module, runs unit and UI tests in Swift 6 mode,
and checks both public interfaces, semantic parity, error mapping, library evolution and archive contents.
A UIKit consumer builds with only `WebAuthn`. A separate SwiftUI consumer adds `WebAuthnFlow`.
CI checks the dependency direction and builds both consumers against the development package and
the prepared release ZIP. The release workflow repeats these builds against the exact public version.

See [Swift API parity](API_PARITY.md) for the maintainer workflow and
[the native Swift sample](../sample/swift-passkey/README.md) for a runnable end-to-end host.
