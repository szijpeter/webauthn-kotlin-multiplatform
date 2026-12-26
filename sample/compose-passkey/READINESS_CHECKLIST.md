# Compose Passkey Readiness Checklist

Use this checklist before declaring the sample ready.

## 1. Build and automated checks

Run:

<!-- doc-example: id=sample-compose-passkey-readiness-checklist-bash-1; owner=markdown; verify=syntax; audience=consumer -->
```bash
./gradlew :sample:compose-passkey:allTests \
  :sample:compose-passkey:compileAndroidMain \
  :sample:compose-passkey:compileKotlinIosSimulatorArm64 \
  :sample:compose-passkey-android:compileDebugAndroidTestKotlin \
  :sample:compose-passkey-android:lintDebug \
  :sample:compose-passkey-android:assembleDebug --stacktrace
```

Pass condition:

- all commands succeed without test failures.
- shared sample tests cover sealed-state lifecycle outcomes for register/sign-in plus debug-log transition behavior.
- runtime platform client wiring is provided by `webauthn-client-compose` (`rememberPasskeyClient()` + `rememberPasskeyFlow()`), and the auth route remains the clearest reference usage.
- Android and Compose iOS UI smoke tests execute in CI and retain failures; both iOS hosts share `sample/mobile-ui-tests` source.

## 2. Local sample backend

Run:

<!-- doc-example: id=sample-compose-passkey-readiness-checklist-bash-2; owner=markdown; verify=syntax; audience=consumer -->
```bash
./gradlew :sample:backend-ktor:run
```

or for ngrok-based physical-device runs:

<!-- doc-example: id=sample-compose-passkey-readiness-checklist-bash-3; owner=markdown; verify=syntax; audience=consumer -->
```bash
./sample/backend-ktor/start-server.sh
```

Pass condition:

- server starts on `http://127.0.0.1:8080`.
- `GET /health` returns `{ "status": "ok" }`.

## 3. Android manual flow (required)

Prerequisites:

- Google Play-enabled emulator/device
- screen lock configured
- internet access to sample backend host
- build-time endpoint configured via `WEBAUTHN_DEMO_ENDPOINT` for your target
  - emulator: `http://10.0.2.2:8080`
  - physical device: `http://<laptop-lan-ip>:8080`
- backend `ANDROID_SHA256` association matches the certificate that signs the
  installed app; the Android host derives the matching ceremony origin at runtime
- Android 17 / target SDK 37 local-network permission granted when using a
  private-network endpoint from an emulator or physical device; build with
  `WEBAUTHN_DEMO_REQUEST_LOCAL_NETWORK_PERMISSION=true`

Run:

<!-- doc-example: id=sample-compose-passkey-readiness-checklist-bash-4; owner=markdown; verify=syntax; audience=consumer -->
```bash
./gradlew :sample:compose-passkey-android:installDebug
adb shell am start -n dev.webauthn.samples.composepasskey.android/.MainActivity
```

Pass criteria:

1. App launch succeeds.
2. The authentication screen is shown first with both `Register` and `Sign In` actions.
3. `Register` succeeds and debug log records registration success.
4. `Sign In` succeeds, transitions to the signed-in demo screen, and debug log records authentication success.
5. `Sign Out` returns to authentication and clears active local session state.
6. No fatal crash in logcat while running the flow.

Suggested crash check:

<!-- doc-example: id=sample-compose-passkey-readiness-checklist-bash-5; owner=markdown; verify=syntax; audience=consumer -->
```bash
adb logcat -d | rg "FATAL EXCEPTION|AndroidRuntime"
```

## 4. Android restore credential manual flow (required when restore card changes)

Use an Android API 30+ demo device with Google Play services 242200000+ (24.22) and AndroidX
Credentials 1.5+. The API itself supports Android 9+. Match the server's signing hash and RP
to the app. See the [restore setup](README.md#android-restore-credentials-showcase).

1. Sign in and verify the restore card is enabled only for a server-bound session.
2. Check **Create with backup** with encrypted backup and screen lock enabled. When unavailable,
   verify the explanation and explicitly select **Device transfer only**. Verify server acceptance.
3. **Test restore key** must verify a fresh assertion for this account.
4. Clear and repeat Test. Expect a missing key. Recreate, then use **Local Logout**. Confirm
   the app returns to Auth even if cleanup fails. After successful cleanup, sign in and test again.
5. Check cloud restore and device transfer separately on a destination device before claiming migration.

## 5. Debug trace verification

Run:

<!-- doc-example: id=sample-compose-passkey-readiness-checklist-bash-6; owner=markdown; verify=syntax; audience=consumer -->
```bash
adb logcat | rg "PasskeyDemo"
```

Pass condition:

- app/action/flow/http events are present and readable.
- HTTP entries contain request/response metadata without bodies under the default
  configuration.
- on supported Android 15+ and iOS 26.2+ hosts, explicit registration shows `Register complete`
  and logs a `signals` result. A provider error leaves registration successful.
- on an unsupported host, after a rejected registration or after sign-in, no new signal is sent.
- to verify an applied change, use a signed app and associated test domain. Check the matching
  account name in the password manager independently of the app's acceptance log.
- in-app debug sheet opens from the explicit `Debug logs` header action on both screens.

For an isolated debugging session, build with
`WEBAUTHN_DEMO_UNSAFE_HTTP_BODY_LOGGING=true` to include raw HTTP bodies. This
explicit escape hatch does not redact WebAuthn or PRF material; never use its logs
as shareable test evidence.

## 6. Executed emulator smoke run

Run with exactly one emulator selected:

<!-- doc-example: id=sample-compose-passkey-readiness-checklist-bash-7; owner=markdown; verify=syntax; audience=consumer -->
```bash
tools/mobile/check-android-showcase.sh
```

Pass condition:

- `MainActivitySmokeTest` passes all selected fixture scenarios.
- Each run records allowlisted metadata under `build/mobile-ui/android/`.
- A deliberately failing capture drill produces a screenshot and retains a nonzero test exit status.
- Large text, long/bidirectional account data, and recreation keep primary actions reachable.

See [mobile UI checks](../mobile-ui-tests/README.md) for Compose iOS execution and evidence boundaries.
