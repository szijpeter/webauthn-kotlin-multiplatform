# iOS host sample

A ready-to-run iOS host app for the shared `sample:compose-passkey` Compose UI.

The Debug scheme runs the [shared mobile UI tests](../mobile-ui-tests/README.md). Use an iOS 17+
simulator for the test bundle. The app still targets iOS 16.

Use this sample when you want to run the passkey demo on a connected iPhone from Xcode with minimal setup.

## What is included

- A committed Xcode app project (`ComposePasskeyIos.xcodeproj`).
- UIKit scene delegate that sets Kotlin `MainViewController()` as the window’s root view controller.
- Build phase script that runs `:sample:compose-passkey:embedAndSignAppleFrameworkForXcode`.
- Swift bridge for iOS credential signals using `ASCredentialDataManager` when running on iOS 26.2+.

## Quick run on a device with a free Apple account

This path verifies the app is runnable on a real phone without a paid Apple Developer Program membership.

1. Open Xcode project:

<!-- doc-example: id=sample-compose-passkey-ios-readme-bash-1; owner=markdown; verify=syntax; audience=consumer -->
```bash
open sample/compose-passkey-ios/ComposePasskeyIos.xcodeproj
```

2. In Xcode target settings (`ComposePasskeyIos`):
- Set a unique bundle ID (for example `dev.webauthn.samples.composepasskey.ios.<yourname>`).
- Set `Signing & Capabilities` to your personal team.
- Keep automatic signing enabled.

3. Select your connected iPhone and run.

Expected result:
- App installs and launches.
- Compose UI renders with the `Auth` screen first (`Register` / `Sign In`).
- The `Debug logs` action opens a scrollable diagnostic sheet.

Note:
- Passkey registration and sign-in may fail with a free account when the Associated Domains entitlement or domain association is unavailable.

## Complete passkey path with Associated Domains

Use this path when your signing setup supports Associated Domains and you want successful registration and sign-in.

1. Start backend with tunnel helper:

<!-- doc-example: id=sample-compose-passkey-ios-readme-bash-2; owner=markdown; verify=syntax; audience=consumer -->
```bash
IOS_TEAM_ID=<TEAM_ID> \
IOS_BUNDLE_ID=<BUNDLE_ID> \
./sample/backend-ktor/start-server.sh
```

2. Ensure app identity matches backend AASA config:
- Canonical value is `IOS_APP_ID`.
- If `IOS_APP_ID` is unset, backend derives it from `IOS_TEAM_ID.IOS_BUNDLE_ID`.
- `IOS_APP_ID` must match your signed app ID (`<TEAM_ID>.<BUNDLE_ID>`).

3. In Xcode, add capability:
- `Signing & Capabilities` -> `Associated Domains`
- Add `webcredentials:<your-https-domain>` (the ngrok host from helper output).

4. Rebuild and run the iOS app.

Expected result:
- `Register` completes.
- `Sign In` completes.
- Signed-in extension demo screen is shown after successful sign-in.
- `PasskeyDemo` logs appear in Xcode console and in the in-app diagnostic sheet (`Debug logs`).

- On iOS 26.2+, the app reports the registered user name to AuthenticationServices through the Swift credential-signal bridge.

## iOS credential signal bridge

The shared Kotlin module exports `IosCredentialSignalBridge` because Kotlin/Native does not currently
expose Swift-only `ASCredentialDataManager` bindings under `platform.AuthenticationServices`.
`AuthenticationServicesCredentialSignalBridge` implements that protocol in Swift and is passed into
`MainViewController(...)` by the host app.

After Ktor verifies an explicit registration, the bridge calls `reportPublicKeyCredentialUpdate(...)`
on iOS 26.2+ with the server's RP ID, user handle and name. Apple has no separate display-name
parameter. Older releases skip the report. Check **Logs** for the result and inspect the password
manager separately to confirm a change. A failed report leaves registration successful.

## Environment variables used by the shared sample

Build-time values come from Gradle properties / env vars / `local.properties`:

- `WEBAUTHN_DEMO_ENDPOINT`
- `WEBAUTHN_DEMO_RP_ID`
- `WEBAUTHN_DEMO_ORIGIN`
- `WEBAUTHN_DEMO_USER_ID`
- `WEBAUTHN_DEMO_USER_NAME`

Backend iOS association identity:

- `IOS_APP_ID` (canonical)
- `IOS_TEAM_ID` (optional helper input)
- `IOS_BUNDLE_ID` (optional helper input)

## Troubleshooting

- Signing error about provisioning or the profile:
  - Re-select your personal or team signing identity and unique bundle ID.
- Build phase cannot find Gradle task:
  - Run from repo root and ensure `sample:compose-passkey` iOS framework targets are configured.
- Registration or sign-in fails with domain or association errors:
  - Check `IOS_APP_ID` alignment and `webcredentials:<domain>` entry.
  - Verify backend serves `/.well-known/apple-app-site-association` for the exact HTTPS domain.
- Simulator works but device passkey flow fails:
  - This is usually signing/entitlement/domain mismatch rather than Compose wiring.

## Maintaining this project

If `project.yml` changes, regenerate the Xcode project:

<!-- doc-example: id=sample-compose-passkey-ios-readme-bash-3; owner=markdown; verify=syntax; audience=contributor -->
```bash
xcodegen generate --spec sample/compose-passkey-ios/project.yml
```
