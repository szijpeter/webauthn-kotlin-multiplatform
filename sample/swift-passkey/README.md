# Native Swift passkey sample

This SwiftUI app exercises the public `WebAuthn` and `WebAuthnFlow` Swift products against the repository's
default four-route backend contract. It demonstrates registration, authentication, capability reporting,
typed UI states, and a PRF-derived AES-GCM session without importing generated Kotlin types in application code.

## What it proves

- start → platform prompt → finish sequencing for registration and authentication;
- application-owned backend adapters and opaque state through the source-only `PasskeyFlow`;
- backend verification before opening an authenticated route;
- late resolution of the foreground presentation window;
- typed cancellation, rejection, platform, codec, concurrency, and internal failures;
- a demo service that extends `PasskeyClientProtocol` with PRF support and accepts test fakes;
- capability-gated PRF authentication with caller-owned random input;
- clear-on-rejection, clear-on-sign-out, and explicit crypto-session lifecycle;
- safe diagnostics that log phases and metadata rather than credential response bodies.

A simulator run proves compilation, routing, and deterministic tests. It does not prove a signed entitlement,
live association response, iCloud Keychain state, or physical-device ceremony.

## Generate and open

Use macOS with the latest stable Xcode, the repository JDK and XcodeGen 2.45.3.
The app and Swift products support iOS 16. The unit and UI test bundles target iOS 17 to match XCTest.

<!-- doc-example: id=sample-swift-passkey-bash-1; owner=markdown; verify=syntax; audience=contributor -->
```bash
./gradlew :client:webauthn-client-swift-bridge:assembleWebAuthnBridgeReleaseXCFramework --stacktrace
cd sample/swift-passkey
xcodegen generate
open WebAuthnSwiftDemo.xcodeproj
```

The committed project opens directly. Edit project settings in `project.yml`. The pinned generator version is recorded in `.xcodegen-version`. Regenerate after changing
targets, sources, or build settings and run `tools/swift/check-xcodegen.sh` to prove that the committed
project is current.

## Backend configuration

The committed Info.plist expands these build settings into runtime configuration:

| Key | Default | Purpose |
| --- | --- | --- |
| `WEBAUTHN_DEMO_ENDPOINT` | `http://127.0.0.1:8080` | Default-contract backend base URL |
| `WEBAUTHN_DEMO_RP_ID` | `localhost` | Relying-party identifier |
| `WEBAUTHN_DEMO_ORIGIN` | `https://localhost` | Expected WebAuthn origin |
| `WEBAUTHN_DEMO_USER_ID` | `42` | Raw UTF-8 stable sample identifier; encoded to unpadded base64url for `userHandle` |
| `WEBAUTHN_DEMO_USER_NAME` | `Zaphod Beeblebrox` | Display name used by registration |

Start the repository backend separately, or replace the values with a reachable HTTPS environment. A
physical iPhone cannot reach a Mac service through the phone's own `127.0.0.1`; use an approved reachable
host and keep its RP ID, origin, TLS, and association configuration aligned.

Treat `WEBAUTHN_DEMO_USER_ID` as raw text, not pre-encoded base64url. The sample performs the required
RFC 4648 URL-safe encoding exactly once before calling the backend.

The base passkey flow supports iOS 16+. The optional PRF screen requires iOS 18+ and stays disabled unless
the runtime reports PRF support.

The sample uses the configured name for sign-in and for PRF so Ktor checks that the credential
belongs to the displayed account. Use separate user names for independent test accounts. Configure
a direct HTTPS base URL without credentials, query or fragment. HTTP works only on loopback.
Redirects are rejected.

## Check the round trip

1. Start the [sample server](../backend-ktor/README.md) and open Passkey Lab.
2. Register the configured account. The app stays on the sign-in screen until Ktor verifies an assertion.
3. Sign in. When PRF is available, choose **Sign In + PRF**, then **Encrypt** and **Decrypt**.
   Check that the displayed plaintext matches your input. Clear the key and sign out.
4. To test rejection, start with a fresh dedicated server and set the [rejection attempt](../backend-ktor/README.md#controlled-authentication-rejection)
   to 3 for this sequence. The next sign-in must stay on the sign-in screen. A fresh sign-in should
   succeed. Without PRF, use attempt 2 instead.

The salt lives in memory per account. A new PRF attempt invalidates the old session. The demo
discards pending keys on rejection or sign-out. Debug logs record phases and failure categories,
excluding credential JSON, raw server errors, salts and output bytes.

## Associated Domains

For a real ceremony, change the sample bundle identifier, select a development team, and add the
`webcredentials:<rp-domain>` Associated Domains capability. The RP domain must serve a matching
`/.well-known/apple-app-site-association` file for the exact signed application identifier. Verify the
entitlement in the built app and the live HTTPS response before treating device behavior as library evidence.

## Tests

The repository check selects an available iPhone simulator and runs bridge tests, package tests (including a
consumer-style fake of `PasskeyClientProtocol`), sample unit tests, a launch UI test, built-app configuration
inspection, Release-mode library evolution, public API compatibility, semantic parity, and binary artifact
inspection:

<!-- doc-example: id=sample-swift-passkey-bash-2; owner=markdown; verify=syntax; audience=contributor -->
```bash
tools/swift/ci-check.sh
```

The same check is blocking in pull-request CI. Physical-device registration and authentication remain a
separate release-evidence step because CI cannot validate signing, association caching, account state, or the
actual system prompt on a user's device.

## Appearance and deterministic gallery

See the [three-app screenshot gallery](../UI_GALLERY.md) for light/dark, status, PRF, logs, and large layouts.

The native SwiftUI app shares the Compose samples' information hierarchy while retaining native
navigation, buttons, disclosure, text input, and system appearance. Semantic foreground and accent
colors adapt to light and dark mode, including disabled PRF controls. Wide screens use two columns;
Dynamic Type accessibility sizes keep a single scrollable column. PRF input, encryption, decryption,
and session clearing reflect the available session and ciphertext, and diagnostics remain accessible
while a ceremony is busy. Intro headings use the scalable 28-point title style; Encrypt/Decrypt
remain compact text-only controls centered within the PRF card, with a vertical fallback when needed.

Debug builds accept `--sample-gallery` followed by `auth`, `busy`, `success`, `cancelled`, `rejected`,
`error`, `session`, `encrypted`, `unsupported`, `prf-busy`, `logs`, `large-text`, `long-text`, or `rtl`. These deterministic fixtures render
`AuthenticationContent` and `SessionContent` directly without constructing a client, backend, or crypto
session. They demonstrate presentation only. The entry point is compiled out of Release builds.

The UI tests cover live-app launch/log dismissal, busy and terminal action availability, PRF session
controls, reaching configuration at the largest Dynamic Type size, and long/bidirectional account data.
The `large-text` fixture sets an accessibility Dynamic Type size; `rtl` reverses layout direction.
Fixtures check layout resilience and do not claim translated product copy. Both iOS hosts share the
UI-test source in `sample/mobile-ui-tests`; [mobile UI checks](../mobile-ui-tests/README.md) describes
failure artifacts and coverage boundaries.

Clear encryption session and Sign Out stay available during a PRF request. Both actions, backgrounding
and host disappearance invalidate pending encryption operations,
detach the session, and remove visible plaintext before awaiting key cleanup. Temporary inactivity while
the OS presents authentication does not trigger the actual-background handler. A late start cannot open
a new PRF prompt after clear, and a late finish cannot activate a session or overwrite cleared state.
While the app is in the background, queued actions cannot start a ceremony or restore plaintext.
Registration and ordinary sign-in check the current session before opening a prompt and before
submitting its response. Invalidation stops the next step. A request already sent can still complete.
Owned key buffers are cleared best effort; immutable strings and platform/provider copies are outside
that guarantee. Salts and ciphertext remain ephemeral, so restarting loses the encrypted sample data.
