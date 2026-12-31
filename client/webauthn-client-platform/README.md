# webauthn-client-platform

Kotlin Multiplatform platform bridge for passkey operations. Its Android source set uses Credential
Manager; its iOS source set uses Authentication Services.

## What it provides

- `AndroidPasskeyClient`
- `AndroidCredentialSignalClient`
- `AndroidRestoreCredentialClient`
- `IosPasskeyClient`
- Android and iOS `PasskeyClient` implementations that return byte-preserving raw registration and authentication responses
- A platform adapter designed to be orchestrated by `webauthn-client-core`
- Typed capability reporting via `PasskeyCapabilities.supportOf(...)` and `CapabilitySupport`
- Conditional passkey creation on Android and iOS 18+ through the shared
  `PasskeyCreateOptions.Conditional` contract
- Android Restore Credentials create/get/clear operations with raw WebAuthn responses
- Android credential-state signals for server/provider reconciliation

## When to use

Use this in Android or iOS apps that need real platform passkey prompts and credentials.

## How to use

### Android

<!-- doc-example: id=client-webauthn-client-platform-readme-kotlin-1; owner=source; verify=platform-compile; audience=consumer; source=documentation/examples/src/androidMain/kotlin/dev/webauthn/documentation/examples/AndroidClientExample.kt#android-client -->
```kotlin
import android.app.Activity
import dev.webauthn.client.PasskeyClient
import dev.webauthn.client.android.AndroidPasskeyClient
import dev.webauthn.serialization.KotlinxWebAuthnJsonCodec

fun androidPasskeyClient(activity: Activity): PasskeyClient {
    return AndroidPasskeyClient.forActivity(activity, KotlinxWebAuthnJsonCodec())
}
```

Real-world scenario: your shared app logic receives the raw response and sends it to its server trust boundary, while `AndroidPasskeyClient` performs the platform call into Credential Manager.

Use the same explicit codec for Android restore keys at three separate events.

<!-- doc-example: id=client-webauthn-client-platform-readme-kotlin-3; owner=source; verify=platform-compile; audience=consumer; source=documentation/examples/src/androidMain/kotlin/dev/webauthn/documentation/examples/AndroidRestoreCredentialExample.kt#android-restore-client -->
```kotlin
import android.app.Activity
import dev.webauthn.client.PasskeyResult
import dev.webauthn.client.android.AndroidRestoreCredentialClient
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.PublicKeyCredentialRequestOptions
import dev.webauthn.model.RawAuthenticationResponse
import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.serialization.KotlinxWebAuthnJsonCodec

/** Handle creation, restored launch and logout as separate events for the signed-in account. */
class RestoreEvents(activity: Activity) {
    private val keys = AndroidRestoreCredentialClient(activity.applicationContext, KotlinxWebAuthnJsonCodec())

    // Request options from the authenticated restore endpoint and verify the response there.
    suspend fun afterSignIn(
        options: PublicKeyCredentialCreationOptions,
        cloudBackup: Boolean,
    ): PasskeyResult<RawRegistrationResponse> = keys.createRestoreCredential(options, cloudBackup)

    // Only a successful server verification of this assertion can establish a new session.
    suspend fun onRestoredLaunch(
        options: PublicKeyCredentialRequestOptions,
    ): PasskeyResult<RawAuthenticationResponse> = keys.getRestoreCredential(options)

    suspend fun onSignOut(): PasskeyResult<Unit> = keys.clearRestoreCredential()
}
```

Run these handlers at separate lifecycle events. The server should bind restore registration to
the authenticated user and a fresh challenge. Omit ordinary passkey exclusions, request discouraged
user verification and use a discoverable assertion. Verify the signed response before issuing a
session. Reserve restore IDs for recovery and keep them out of passkey management and provider signals.

On creation, `PasskeyClientError.NoCredential` identifies unavailable encrypted backup. Offer a
device-transfer-only retry with `isCloudBackupEnabled = false` if your policy allows it.
Serialize app-wide mutations so cleanup after a malformed creation response cannot delete a newer
key. At logout, this client clears only the local restore key. End the app session independently,
clear any active provider session separately and define server-side expiration and revocation.
See [Android's lifecycle guidance](https://developer.android.com/identity/sign-in/restore-credentials-implementation).

#### Credential signals

[Android's Signal API](https://developer.android.com/identity/credential-manager/signal-api-rp)
requires Android 15+, AndroidX Credentials 1.6.0-beta03 or newer and a compatible provider.
The demo uses the 1.6.0 Play services adapter, which checks for Google Play services 254625000
or newer. Construct `AndroidCredentialSignalClient(context)` once and choose **one** callback
for the server event. Providers may hide or delete omitted or unknown credentials.

- Prefer the authenticated account's **complete** server inventory of accepted passkey IDs.
  An empty list means zero valid passkeys. Skip the call if inventory is unavailable or partial.
  Exclude restore keys. Never use a page of results or a ceremony's allow-list as inventory.
- Report an unknown ID only when the server explicitly confirms it does not recognize that ID.
  Cancellation, timeouts, expired challenges and failed verification do not establish this.
- Report names only for the server-confirmed user handle and RP.

<!-- doc-example: id=client-webauthn-client-platform-readme-kotlin-4; owner=source; verify=platform-compile; audience=consumer; source=documentation/examples/src/androidMain/kotlin/dev/webauthn/documentation/examples/AndroidCredentialSignalExample.kt#android-credential-signals -->
```kotlin
import dev.webauthn.client.PasskeyResult
import dev.webauthn.client.android.AndroidCredentialSignalClient
import dev.webauthn.model.CredentialId
import dev.webauthn.model.RpId
import dev.webauthn.model.UserHandle

// Use independently, only after the server confirms the corresponding event.
suspend fun onAuthenticatedPasskeyInventory(
    signals: AndroidCredentialSignalClient,
    rpId: RpId,
    user: UserHandle,
    allAcceptedPasskeyIds: List<CredentialId>,
): PasskeyResult<Unit> = signals.signalAllAcceptedCredentialIds(rpId, user, allAcceptedPasskeyIds)

suspend fun onConfirmedUnknownCredential(
    signals: AndroidCredentialSignalClient,
    rpId: RpId,
    unknownId: CredentialId,
): PasskeyResult<Unit> = signals.signalUnknownCredential(rpId, unknownId)

suspend fun onConfirmedProfileChange(
    signals: AndroidCredentialSignalClient,
    rpId: RpId,
    user: UserHandle,
    name: String,
    displayName: String,
): PasskeyResult<Unit> = signals.signalCurrentUserDetails(rpId, user, name, displayName)
```

A successful result means Credential Manager accepted the hint. Providers may ignore it.
Keep enforcement on the server and preserve a verified registration if the report fails.
See the [WebAuthn signal methods](https://www.w3.org/TR/webauthn-3/#sctn-signal-methods).

### iOS

<!-- doc-example: id=client-webauthn-client-platform-readme-kotlin-2; owner=source; verify=platform-compile; audience=consumer; source=documentation/examples/src/iosMain/kotlin/dev/webauthn/documentation/examples/IosClientExample.kt#ios-client -->
```kotlin
import dev.webauthn.client.PasskeyClient
import dev.webauthn.client.ios.IosPasskeyClient
import dev.webauthn.client.ios.PasskeyPresentationAnchorProvider

fun iosPasskeyClient(anchorProvider: PasskeyPresentationAnchorProvider): PasskeyClient {
    return IosPasskeyClient(anchorProvider)
}
```

## How it fits

<!-- diagram: client-webauthn-client-platform-readme-1 -->
<a href="../../docs/diagrams/assets/client-webauthn-client-platform-readme-1-desktop-light.svg">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../docs/diagrams/assets/client-webauthn-client-platform-readme-1-desktop-dark.svg">
  <img alt="client-platform · How it fits. The app calls the Android restore and signal clients directly. The iOS demo sends signals through its Swift host." src="../../docs/diagrams/assets/client-webauthn-client-platform-readme-1-desktop-light.svg" width="640" loading="lazy">
</picture>
</a>
<details>
<summary>Diagram text: client-platform · How it fits</summary>
<p>Phone view: <a href="../../docs/diagrams/assets/client-webauthn-client-platform-readme-1-mobile-light.svg">light</a> · <a href="../../docs/diagrams/assets/client-webauthn-client-platform-readme-1-mobile-dark.svg">dark</a>.</p>
<p>The app calls the Android restore and signal clients directly. The iOS demo sends signals through its Swift host.</p>
<p>Nodes: Android or iOS UI; webauthn-client-core raw client; AndroidPasskeyClient; IosPasskeyClient; Credential Manager; Authentication Services; AndroidCredentialSignalClient; AndroidRestoreCredentialClient.</p>
<p>1. Android or iOS UI → webauthn-client-core raw client.</p>
<p>2. webauthn-client-core raw client → AndroidPasskeyClient.</p>
<p>3. webauthn-client-core raw client → IosPasskeyClient.</p>
<p>4. AndroidPasskeyClient → Credential Manager.</p>
<p>5. IosPasskeyClient → Authentication Services.</p>
<p>6. Android or iOS UI → AndroidCredentialSignalClient.</p>
<p>7. Android or iOS UI → AndroidRestoreCredentialClient.</p>
<p>8. AndroidCredentialSignalClient → Credential Manager.</p>
<p>9. AndroidRestoreCredentialClient → Credential Manager.</p>
</details>
<!-- /diagram -->

## Pitfalls and limits

- This module contains the platform adapters; network and orchestration are separate concerns.
- The Android artifact exposes `androidx.credentials:credentials` because its public constructors
  accept `CredentialManager`. Add a provider such as
  `androidx.credentials:credentials-play-services-auth` to the host application.
- Android requires an explicit `WebAuthnJsonCodec` and offers `forActivity(activity, codec)` for explicit UI ownership; the `Context` constructor retains
  automatic foreground-activity tracking for clients that outlive a screen.
- iOS accepts a `PasskeyPresentationAnchorProvider`, including a mutable provider for apps whose
  foreground window changes.
- Reported capabilities use the shared two-type model:
  - `PasskeyCapability.Extension(WebAuthnExtension.Prf)` when PRF is supported.
  - `PasskeyCapability.Extension(WebAuthnExtension.LargeBlob)` when largeBlob is supported.
  - `PasskeyCapability.Platform(PlatformCapability.SecurityKey)` when cross-platform security keys are supported.
  - `PasskeyCapability.Platform(PlatformCapability.ConditionalCreate)` when conditional creation is supported.
- Conditional creation is intended for automatic passkey upgrades after a successful non-passkey
  sign-in or sign-up. Keep explicit user-initiated registration on `createCredential(options)`.
- Restore Credentials are Android-only and system-managed. Keep them separate from user-managed
  passkeys in product UI, prefer cloud backup unless local-only recovery is intentional, and do not
  claim device-transfer coverage without exercising Android backup/restore or restored first launch.
- Restore Credentials require Android 9+, Google Play services core 242200000+ (24.22), and
  `androidx.credentials` 1.5+ (this repository uses 1.6). The platform supports one restore account
  per application, so multi-account products must select a single primary or most-recent account.
- Restore keys can use the same WebAuthn verification path as passkeys, but the application server
  should record their restore purpose separately from user-managed passkeys so lifecycle and UI
  policy cannot confuse the two credential types.
- Credential signals are best-effort provider hints. Rate-limit application orchestration: Android
  documents a maximum of 10 relying-party signal calls in a 120-second window.
- Credential-signal `origin` values are only for browsers or privileged apps acting on behalf of
  another application. Ordinary apps should leave `origin` null. On Android 14+, a non-null origin
  also requires `android.permission.CREDENTIAL_MANAGER_SET_ORIGIN`; otherwise the request fails.
- Apple exposes analogous reports through Swift `ASCredentialDataManager`, but the type is not
  available in the current Kotlin/Native AuthenticationServices bindings. The Compose iOS host
  demonstrates a sample-owned Swift bridge rather than adding an uncallable shared library API.
- Android maps conditional creation to Credential Manager's `isConditional` and
  `preferImmediatelyAvailableCredentials` flags. A provider reporting no eligible create option
  returns `PasskeyClientError.NoCredential`. Keep the login and skip the upgrade in that case.
  Android reporting this capability as `SUPPORTED` means the bridge can issue that conditional
  request; it is not a runtime probe that every installed credential provider will accept it.
- iOS maps conditional creation to AuthenticationServices' conditional registration request style
  on iOS 18+. The platform request includes the RP's excluded credential IDs where supported
  (iOS 17.4+). Conditional requests reject security-key-only attachment. A generic authorization
  error cannot establish why a provider declined.
- Keep the backend contract aligned with your chosen client and server implementations.
- If the platform reports `RP ID cannot be validated`, verify:
  - RP ID and HTTPS origin/domain alignment.
  - `/.well-known/assetlinks.json` availability.
  - Android package name and signing SHA-256 fingerprint entries in that file.
- iOS supports `iosArm64` and `iosSimulatorArm64`; `iosX64` is not published.

## Status

Beta, thin Android/iOS bridge on top of shared raw-response client orchestration.
