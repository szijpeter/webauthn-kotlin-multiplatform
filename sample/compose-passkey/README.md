# Compose Multiplatform passkey sample

A Compose Multiplatform app for an end-to-end passkey flow against `sample/backend-ktor`.

## What this demonstrates

1. Runtime capability probing via `PasskeyCapabilities.supports(...)` (PRF extension, Large Blob extension, security key support, conditional create support).
2. End-to-end passkey registration against `POST /webauthn/registration/start` + `/webauthn/registration/finish`.
   For password upgrades, use [Sign in with saved password](#sign-in-with-saved-password) below.
3. End-to-end passkey sign-in against `POST /webauthn/authentication/start` + `/webauthn/authentication/finish`.
4. Two-screen auth/session flow: `Auth` screen (`Register`, `Sign In`) and signed-in extension demo screen with local logout transition back to `Auth`.
5. Compose-first authentication wiring via `rememberPasskeyFlow(...)`, with sample-owned state and errors driving UI status and action availability.
6. Direct sample wiring to `KotlinxKtorPasskeyBackend` against the default backend contract.
7. PRF crypto demo flow: caller-owned salt loading or generation, `Sign In + PRF`, session-key derivation, AES-GCM encryption and decryption, and explicit session clearing.
8. Explicit `Debug logs` action in the shared header opening an in-app debug log sheet (wall-clock timestamps, level, source, message).
9. Structured ceremony + network logs emitted with tag `PasskeyDemo`.
10. [Android Restore Credentials](#android-restore-credentials-showcase) for the account verified at sign-in.
11. A [credential signal](#credential-signal-showcase) after verified, explicit registration on supported hosts.

These values are baked into the shared app during build:

- `WEBAUTHN_DEMO_ENDPOINT` (default: `http://127.0.0.1:8080`)
- `WEBAUTHN_DEMO_RP_ID` (default: `localhost`)
- `WEBAUTHN_DEMO_ORIGIN` (iOS/web origin; default: `https://localhost`)
- `WEBAUTHN_DEMO_USER_ID` (default: `demo-user-1`)
- `WEBAUTHN_DEMO_USER_NAME` (default: `demo@local`)
- `WEBAUTHN_DEMO_UNSAFE_HTTP_BODY_LOGGING` (default: `false`)
- Android host only: `WEBAUTHN_DEMO_REQUEST_LOCAL_NETWORK_PERMISSION` (default: `false`)

The Android host does not use `WEBAUTHN_DEMO_ORIGIN`. Credential Manager sets an
Android app origin from the SHA-256 fingerprint of the installed app's signing
certificate, so the host derives the matching `android:apk-key-hash:...` value at
runtime and injects it into the shared sample.

Examples:

- Android Emulator host alias: `WEBAUTHN_DEMO_ENDPOINT=http://10.0.2.2:8080`
- Physical phone on LAN: `WEBAUTHN_DEMO_ENDPOINT=http://<laptop-lan-ip>:8080`
- ngrok tunnel: `WEBAUTHN_DEMO_ENDPOINT=https://<domain>` and set `WEBAUTHN_DEMO_RP_ID/WEBAUTHN_DEMO_ORIGIN` to the same HTTPS domain for the iOS/web association; Android derives its app origin from its signing certificate

## Sign in with saved password

This optional demo requires a disposable saved password and the [upgrade routes](../backend-ktor/README.md#password-upgrade)
on the same HTTPS domain. Ordinary **Register** and **Sign In** work independently. The app checks
conditional creation support on launch. The capabilities card is on the signed-in screen.

1. Configure the backend and build the app with the same `WEBAUTHN_DEMO_USER_NAME` and
   `WEBAUTHN_DEMO_RP_ID`. Set `WEBAUTHN_DEMO_ENDPOINT` to `https://<rp-id>`. For iOS also set
   `WEBAUTHN_DEMO_ORIGIN` to this HTTPS origin. Keep the password on the server and in your
   test password manager only. Never put it in a build setting.
2. On Android, verify Digital Asset Links with the signing fingerprint. On iOS 18+, verify the signed
   app's `webcredentials:` entitlement and Apple association file. Save a demo password for this
   account and domain in the device's password manager. Use a dedicated test account.
3. Tap **Sign in with saved password**. Select the saved account. If the server accepts it, the
   app asks the same platform for conditional creation via `PasskeyFlow.register`. If the picker
   closes without a credential or the password is rejected, the app stays signed out.
4. Check the signed-in screen. **Passkey added** means the server verified registration. Tap
   **Sign Out**, then **Sign In** and select the new credential. A provider can skip the upgrade.
   A skip or an unconfirmed registration preserves the password login. The app never opens an
   explicit registration prompt as a fallback.

For isolated local tests, the app also permits `http://127.0.0.1:8080` with RP ID `localhost`
(use `adb reverse tcp:8080 tcp:8080` on Android). LAN HTTP and the emulator host alias above
are unsuitable for passwords. Simulated credentials can exercise the app and server. They cannot
establish real provider eligibility. See the [Android guidance](https://developer.android.com/identity/passkeys/create-passkeys#automatically-create)
and [Apple's password upgrade example](https://developer.apple.com/videos/play/wwdc2025/279/).

## Run (Android)

Android requirement: API level 30+ (`minSdk 30`) for the PRF crypto sample flow.

1. Start sample backend:

<!-- doc-example: id=sample-compose-passkey-readme-bash-1; owner=markdown; verify=syntax; audience=consumer -->
```bash
./gradlew :sample:backend-ktor:run
```

For physical devices, prefer tunnel mode:

<!-- doc-example: id=sample-compose-passkey-readme-bash-2; owner=markdown; verify=syntax; audience=consumer -->
```bash
./sample/backend-ktor/start-server.sh
```

This updates root `local.properties` (`WEBAUTHN_DEMO_ENDPOINT`,
`WEBAUTHN_DEMO_RP_ID`, `WEBAUTHN_DEMO_ORIGIN`) to match the active ngrok domain.
It also synchronizes the Android signing fingerprint used by Digital Asset Links;
the Android app derives its ceremony origin from the installed signing certificate.

Android 17 note: the Android host targets SDK 37, so direct private-network endpoints
such as `10.0.2.2`, `192.168.x.x`, or `172.16-31.x.x` require the platform
`ACCESS_LOCAL_NETWORK` runtime permission. Set
`WEBAUTHN_DEMO_REQUEST_LOCAL_NETWORK_PERMISSION=true` when building the sample
against one of those direct local endpoints. Public HTTPS endpoints and loopback
defaults do not need the prompt.

2. Build and run sample host app:

<!-- doc-example: id=sample-compose-passkey-readme-bash-3; owner=markdown; verify=syntax; audience=consumer -->
```bash
WEBAUTHN_DEMO_ENDPOINT=http://10.0.2.2:8080 \
WEBAUTHN_DEMO_REQUEST_LOCAL_NETWORK_PERMISSION=true \
./gradlew :sample:compose-passkey-android:installDebug
```

3. Optional UI smoke test (emulator/device connected):

<!-- doc-example: id=sample-compose-passkey-readme-bash-4; owner=markdown; verify=syntax; audience=consumer -->
```bash
./gradlew :sample:compose-passkey-android:connectedDebugAndroidTest
```

## Run (iOS host app)

Use the committed iOS host project:

- [`sample/compose-passkey-ios`](../compose-passkey-ios/README.md)

Quick start:

1. Open `sample/compose-passkey-ios/ComposePasskeyIos.xcodeproj` in Xcode.
2. Set your signing team and a unique bundle ID.
3. Connect your iPhone and run the app.

This shared module still exports the Compose entrypoint used by the host app:

- `dev.webauthn.samples.composepasskey.MainViewController()`

Free-account expectation:

- App install/launch is supported.
- Passkey registration and sign-in may fail when the Associated Domains entitlement or domain association is unavailable.

Full E2E expectation:

- Use an HTTPS domain, Associated Domains, and a matching `IOS_APP_ID` and bundle identity.
- `sample/backend-ktor/start-server.sh` (ngrok helper) remains the default physical-device setup path.

## Debug logging

The sample emits structured logs with tag `PasskeyDemo` and uses the same entries for the in-app debug sheet:

- `app`: startup and configuration
- `capabilities`: probe start/success/failure
- `action`: register/auto-create/sign-in taps
- `prf`: PRF sign-in/session/encrypt/decrypt outcomes
- `signals`: platform credential-manager signal outcomes
- `flow`: state transitions (`STARTING`, `PLATFORM_PROMPT`, `FINISHING`, terminal outcomes)
- `http`: Ktor request/response metadata (method, host and status)

HTTP bodies are excluded by default because WebAuthn responses and PRF extension
values contain sensitive material. For an explicit local debugging session, build
with `WEBAUTHN_DEMO_UNSAFE_HTTP_BODY_LOGGING=true` to switch the Ktor logger to
`LogLevel.BODY`. The client still skips body logging for authorized calls and
restore-session creation. Other calls can expose private data. Keep this setting
off in distributed builds and shared logs. Both clients reject redirects.

To inspect logs:

- Android: `adb logcat | grep PasskeyDemo`
- iOS: Xcode/device console output (`NSLog`)
- In-app: tap `Debug logs` in the header on either screen to open the debug sheet.

## Auth route showcase

The auth screen is intentionally the cleanest API example in the repo:

<!-- doc-example: id=sample-compose-passkey-readme-kotlin-1; owner=sample; verify=sample-build; audience=consumer; source=sample/compose-passkey/src/commonMain/kotlin/dev/webauthn/samples/composepasskey/ui/screens/auth/AuthRoute.kt#compose-sample-auth-route -->
```kotlin
    val flow = rememberPasskeyFlow(passkeyClient)
    val scope = rememberCoroutineScope()
    val coordinator = remember(config, debugLogs, sessionStore, credentialSignalClient) {
        AuthDemoCoordinator(
            config = config,
            debugLogs = debugLogs,
            sessionStore = sessionStore,
            credentialSignalClient = credentialSignalClient,
        )
    }
    var state by remember { mutableStateOf<DemoCeremonyState>(DemoCeremonyState.Idle) }
    val canRegister by coordinator.canRegister.collectAsState()
    val actionsEnabled = areCeremonyActionsEnabled(state)
```

Sample-only side effects stay outside the library API surface:

- `AuthDemoCoordinator` logs taps/state transitions.
- `AuthDemoCoordinator` sends the platform current-user-details signal after verified explicit registration on a supported host.
- `AppSessionStore` handles local signed-in navigation state.

## Android Restore Credentials showcase

The [Android API](https://developer.android.com/identity/sign-in/restore-credentials-implementation)
requires Android 9+, Google Play services 242200000+ (24.22) and AndroidX Credentials 1.5+.
The demo app requires API 30+. The card is disabled on iOS and when Android prerequisites are missing.

1. Set `ANDROID_SHA256` on the sample server to the app's signing fingerprint. Set the same RP ID
   on the app and server. Use the associated HTTPS host or loopback with `adb reverse`.
2. Sign in with a passkey or the saved demo password. The [backend](../backend-ktor/README.md#android-restore-keys)
   derives the account from the verified login. Without a restore session, Create and Test stay disabled.
3. Choose **Create with backup** for encrypted cloud backup. Enable backup and a secure screen lock.
   If unavailable, choose **Device transfer only** explicitly. Either action replaces the one
   system-managed restore key for this app.
4. **Test restore key** requests a fresh challenge and verifies the assertion for this account.
   **Clear Restore Key** removes the local key. **Sign Out** ends the app session immediately
   and queues key removal and server logout with a five-second timeout. Check Logs for unconfirmed cleanup.

This signed-in card tests create, retrieve, verify and clear. A real migration requires a device
transfer or backup restore and verification on the destination before issuing a new session.
Apple's synchronized passkeys have a different lifecycle. The demo exposes no iOS restore-key API.

## Credential signal showcase

Tap **Register**, then open **Logs**. After Ktor verifies the credential, the demo reports the RP ID,
user handle and name from that ceremony's server options. A `signals` entry shows whether the
platform accepted the report. A failed or skipped report leaves registration intact. Acceptance
does not confirm a change in a password manager.

- Android 15+ uses `AndroidCredentialSignalClient`. The demo checks for enabled Google Play
  services version 254625000 or newer, as required by its AndroidX Credentials 1.6.0 adapter.
  The provider may still decline. Android receives both the name and display name.
- On iOS 26.2+ the [Swift host](../compose-passkey-ios/README.md#ios-credential-signal-bridge)
  injects `IosCredentialSignalBridge`. Apple's update accepts only the name.
- Older or unsupported hosts skip the call. So do rejected registrations, password upgrades and
  discoverable sign-ins. The last can select a different account and return no profile.

The demo has no authoritative passkey inventory or definitive unknown-ID result. It never sends
either signal. See [when to use each signal](../../client/webauthn-client-platform/README.md#credential-signals).

## Compose previews

Preview catalog composables live in common source:

- `src/commonMain/kotlin/dev/webauthn/samples/composepasskey/ui/previews/ScreenPreviewCatalog.kt`
- `src/commonMain/kotlin/dev/webauthn/samples/composepasskey/ui/previews/ComponentPreviewCatalog.kt`

Preview limitations and constraints:

1. Previews are static and fake-state only; they must stay free of DI (`koin*`), network clients, and platform runtime calls.
2. Interactive runtime flows (Navigation 3 back stack, passkey platform prompts, live bottom-sheet gestures) are not fully represented in preview mode.
3. Android Studio rendering still relies on Android target preview tooling, so `androidMain` includes `compose.ui.tooling` for this module.
4. Treat previews as UI contract checks, not behavioral verification; lifecycle/interop behavior must still be validated via tests and host-app runs.

## Test layering (fake vs real client)

- Generic flow behavior is covered in `webauthn-client-flow`; the sample owns its presentation/error union.
- Runtime client wiring uses `webauthn-client-compose` (`rememberPasskeyClient()` + `rememberPasskeyFlow()`).
- Runtime server wiring uses `webauthn-client-ktor-kotlinx` (`KotlinxKtorPasskeyBackend`).
- Final readiness still requires the live registration and sign-in checklist on a physical Android device or emulator with provider dependencies present.

## Android provider prerequisite

The Android host includes `androidx.credentials:credentials-play-services-auth`, but real passkey prompts still require:

1. Google Play-enabled emulator/device.
2. Screen lock configured.
3. A passkey-capable account/provider on the device.

If provider wiring is missing at runtime, the sample surfaces an actionable hint in the status UI and debug log.

## Practical passkey note

For realistic device passkey prompts, use HTTPS plus associated-domain configuration:

- Android: `/.well-known/assetlinks.json`
- iOS: `/.well-known/apple-app-site-association`

`sample/backend-ktor` serves both endpoints.

## PRF crypto safety note

The demo removes `prf.results` from every registration and sign-in response before sending it to the server. The signed data and other extension outputs remain intact. Keep the original response local.

- Salt persistence is intentionally caller-owned and sample-local (`InMemoryPrfSaltStore`) to keep library storage-independent.
- Encrypted payloads are tied to passkey PRF output. If the passkey credential is removed, previously encrypted data cannot be recovered.

## Appearance, accessibility, and screenshot fixtures

See the [three-app screenshot gallery](../UI_GALLERY.md) for light/dark, status, PRF, logs, and large layouts.

The Android and iOS hosts share a theme with neutral light/dark surfaces, scalable typography,
48 dp touch targets, wrapping status cards, and a keyboard-aware scrolling layout. Large windows use two
columns; increased font scale falls back to one column. Configuration is a selectable, collapsible
panel, and debug logs have an accessible toolbar icon, an explicit dismiss action, and a compact
newest-first list that scrolls independently of the page. Action and status icons are Material vectors;
secondary actions use light tints, and signing out uses the destructive color. Encrypt/Decrypt use
compact, centered text-only buttons with retained touch targets. Intro headings use 28 sp and still
wrap at larger accessibility sizes. The log sheet has a large heading below its Done action.
Capability rows distinguish supported, unavailable, and unreported values.

[Calf 0.13.0](https://github.com/MohamedRejeb/Calf/tree/v0.13.0) supplies adaptive buttons, toolbar
icon buttons, progress indicators, and the debug sheet. Android retains Material controls; iOS uses
Cupertino button rendering before iOS 26, Compose-rendered glass buttons on iOS 26+, and a UIKit page
sheet. Calf is a sample dependency, exported only by `ComposePasskeyShared`; the published Kotlin SDK
and native Swift package do not depend on it. The sample's iOS 16 deployment target is unchanged.
Calf does not provide a complete iOS theme: cards, fields, typography, and page layout remain
sample-owned. Its native navigation-bar variant was evaluated but is not used: the tested iOS
simulator exposed an empty navigation-bar accessibility group instead of its title and controls.
The shared toolbar retains its accessible heading and labelled log action. Compact crypto actions
use Material text buttons on both Compose hosts because Calf's iOS button does not forward custom
content padding and uses a fixed 48 dp glass control.

The message input uses Foundation's text field with sample-owned styling. This avoids the
`CustomStyle.applyStyle` binary mismatch between the current Material 3 alpha's outlined field and
Foundation, while retaining labelled input, focus feedback, multiline editing, and an IME Done action.

`ui/previews/SampleGallery.kt` renders deterministic states using the same screens and components as
the live app. It never creates Koin, network clients, passkeys, or crypto sessions. In a Debug host,
use the Android intent string extra `sample-gallery` or the iOS launch argument `--sample-gallery`
followed by one of `auth`, `busy`, `success`, `cancelled`, `rejected`, `error`, `session`, `encrypted`,
`unsupported`, `prf-busy`, `logs`, `large-text`, `long-text`, or `rtl`. Use `upgrade` to check the password sign-in result without a verified
restore session and `restoring` to check that Sign Out remains available during restore.
Both hosts ignore this entry point in Release builds. Appearance
and font size follow the operating system. The `large-text` fixture uses a 2× font scale; `long-text`
uses pseudolocalized account data, and `rtl` also reverses the layout direction. These fixtures check
layout resilience without claiming translated product copy.

Gallery credentials, successful messages, and capabilities are rendering fixtures. They are not evidence
of a live registration, authentication, PRF key derivation, or backend verification. The existing flow,
request, and PRF lifecycle tests cover those contracts independently; device validation still follows
[the readiness checklist](READINESS_CHECKLIST.md).

The Android UI smoke covers disabled/busy states, retry availability, session-dependent crypto controls,
log dismissal, configuration expansion, and message editing across recreation. It pins Espresso 3.7
because Compose's transitive Espresso 3.5 cannot inject events on recent Android runtimes.

## Session lifetime

Clear encryption session and Sign Out stay available during a PRF request. Both actions, backgrounding and host disposal remove the active crypto session and
visible plaintext. Obsolete start, prompt, finish, encryption, and decryption completions cannot restore
cleared state. Android preserves the view model across configuration recreation. A known platform prompt
may temporarily stop the Android host; clearing the previous key does not cancel that prompt, and a new
session is accepted only after the host is foreground and the backend verifies the response. iOS listens
to actual background notifications, rather than temporary inactivity during system authentication.
Clearing is best effort for owned buffers; immutable strings and platform/provider copies are outside
that guarantee. Restarting loses the sample salt, key, and ciphertext on every showcase.

## Automated UI checks

Android instrumentation and the Compose iOS UI suite execute in CI. Both iOS hosts use the same test
source in `sample/mobile-ui-tests`. Failure capture runs while the app is open and preserves the original
test failure. Android uses Gradle’s additional test output directory. iOS exports only the named app screenshots from the local result bundle. Per-run metadata records the revision, destination, OS/toolchain, result, duration, and fixture
boundary. Artifacts expire after seven days. See [mobile UI checks](../mobile-ui-tests/README.md) for commands,
coverage, budgets, and the distinction between fixtures and attended provider checks.
