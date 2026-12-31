# Ktor backend sample

A Ktor backend for local and mobile end-to-end passkey flows.

## Routes

- `POST /webauthn/registration/start`
- `POST /webauthn/registration/finish`
- `POST /webauthn/authentication/start`
- `POST /webauthn/authentication/finish`
- `POST /attestation/options` (when the registration compatibility adapter is enabled)
- `POST /attestation/result` (when the registration compatibility adapter is enabled)
- `GET /health`
- `GET /.well-known/assetlinks.json`
- `GET /.well-known/apple-app-site-association`
- `GET /apple-app-site-association`
- `GET /webauthn/cli/browser`

## Run

<!-- doc-example: id=sample-backend-ktor-readme-bash-1; owner=markdown; verify=syntax; audience=consumer -->
```bash
./gradlew :sample:backend-ktor:run
```

Environment variables:

- `PORT` (default `8080`)
- `WEBAUTHN_SAMPLE_ATTESTATION` (`STRICT` default, set `NONE` to explicitly disable strict attestation verification for local bring-up)
- `ANDROID_PACKAGE_NAME` (default `dev.webauthn.samples.composepasskey.android`)
- `ANDROID_SHA256` (default placeholder; set for real-device app-link verification)
- `IOS_APP_ID` (canonical iOS app ID for AASA `webcredentials.apps`, default placeholder)
- `IOS_TEAM_ID` (optional helper input, used to derive `IOS_APP_ID` when `IOS_APP_ID` is unset)
- `IOS_BUNDLE_ID` (optional helper input, used to derive `IOS_APP_ID` when `IOS_APP_ID` is unset)
- `WEBAUTHN_CONFORMANCE_ENABLED` (`false` by default; set `true` only for the registration compatibility adapter)
- `WEBAUTHN_CONFORMANCE_RP_ID` (server-controlled RP ID, default `localhost`)
- `WEBAUTHN_CONFORMANCE_RP_NAME` (server-controlled RP display name)
- `WEBAUTHN_CONFORMANCE_ORIGIN` (server-controlled expected origin, default `https://localhost:${PORT}`)
- `WEBAUTHN_SAMPLE_QUALIFICATION_REJECT_AUTHENTICATION_FINISH_ATTEMPT` (optional positive integer; forces
  only the selected authentication-finish attempt to return a controlled `400` rejection)

`IOS_APP_ID` resolution:

1. If `IOS_APP_ID` is set, it is used as-is.
2. Else if both `IOS_TEAM_ID` and `IOS_BUNDLE_ID` are set, backend derives `IOS_APP_ID=${IOS_TEAM_ID}.${IOS_BUNDLE_ID}`.
3. Else backend uses placeholder `TEAMID.com.example.app` and logs a warning.

## Password upgrade

The [Compose demo](../compose-passkey/README.md#sign-in-with-saved-password) can sign in one
test account and try conditional registration. Both upgrade routes are absent by default.

- Set `WEBAUTHN_DEMO_PASSWORD` in the server process only, using a unique disposable password.
  Set `WEBAUTHN_DEMO_USER_NAME` (default `Zaphod Beeblebrox`) and `WEBAUTHN_DEMO_RP_ID`
  (default `localhost`) to match the app. The server creates an opaque account handle in memory.
- With the password set, the server binds to `127.0.0.1`. For device testing, use HTTPS on the
  associated RP domain and configure the Android signing certificate or iOS app ID above.
  Disable request capture on the tunnel or proxy. Keep authorization and session headers out of logs.
- `POST /webauthn/upgrade/start` verifies the account using HTTP Basic and checks
  `X-WebAuthn-Origin` against the configured HTTPS origin or Android signing hash. It returns
  creation options and a single-use `X-Upgrade-Session`. A new login replaces the previous grant.
- `POST /webauthn/upgrade/finish` accepts that session as a bearer token and the usual registration
  response. It checks the challenge, expiry and account before enrolling a credential. Explicit
  registration and assertion endpoints always require user presence.

This is an in-memory demo. Restarting it clears accounts, challenges and keys. Production RPs
should use their existing authenticated session, password policies, rate limits and durable storage.
Do not deploy the sample's open registration routes as account management.

## Android restore keys

Set `ANDROID_SHA256` and `WEBAUTHN_DEMO_RP_ID` to match the Android app. The
[restore card](../compose-passkey/README.md#android-restore-credentials-showcase) uses a ten-minute
in-memory session issued after password verification or `POST /webauthn/restore/session`.
The latter verifies the normal passkey assertion and looks up its owner by credential ID.
Only the configured RP and Android signing origin qualify.

The restore registration and authentication routes under `/webauthn/restore` use a bearer session.
They take no account input, isolate challenges per login and keep restore keys in a separate store
per verified account. Only the signed-in test flow is implemented. Clearing the device key leaves
the server record intact. Logout invalidates the session and server restart clears all demo records.
Production services need durable storage and explicit revocation and migration policies.

## Controlled authentication rejection

The qualification rejection setting exists only to exercise a client's backend-rejection state during a
physical-device release check. It is disabled by default, rejects exactly one numbered authentication-finish
attempt, and must never be enabled in production. A normal qualification sequence can set it to `3` so the
first sign-in and PRF verification succeed before the final controlled rejection check.

Enabling it binds the sample to loopback. Run a dedicated instance for this test. It counts
all POSTs to the normal authentication finish path, including malformed requests, since startup.
The selected request stops before verification. Discard its response and start a fresh ceremony.
Other attempts still use the standard verifier. Restart without the setting when done.

## FIDO server registration compatibility canary

The optional routes exercise the registration part of the FIDO server testing API. Enable them
with `WEBAUTHN_CONFORMANCE_ENABLED=true` before starting the server. This binds the sample to
loopback. The expected origin identifies the registering client, independently of the local HTTP
address. Use only test accounts.

1. Send `POST /attestation/options` with JSON such as `{"username":"alice","displayName":"Alice"}`.
   The server supplies the RP, expected origin, a fresh challenge and a random user handle.
   That handle stays stable for the username until the server restarts. Client-supplied RP,
   origin, handle and unsupported extensions are ignored.
2. Use the returned options for explicit creation. The adapter accepts `authenticatorSelection`
   and the Ktor client's `residentKey` field. It translates legacy `requireResidentKey` to
   [modern selection criteria](https://www.w3.org/TR/webauthn-3/#dictdef-authenticatorselectioncriteria).
   Contradictory values fail before registration.
3. Send `POST /attestation/result` with the public-key credential, directly or inside the Ktor
   `response` envelope. Only this adapter can fill in a missing `rawId` from `id`. Success returns
   `status=ok` and the credential ID. Invalid JSON, conflicting or registered IDs, wrong origins
   and reused challenges return HTTP 400 with `status=failed` and `errorMessage`.

Both routes use strict verification and separate in-memory users, challenges and keys. They cannot
finish ordinary demo requests or enroll a passkey for demo sign-in. Android and iOS normally use
`/webauthn/registration/start` and `/webauthn/registration/finish`. To test the adapter from a client,
override only `KtorPasskeyRoutes.registerOptionsPath` and `registerFinishPath` for a test registration.

The automated check runs in process with a fixture authenticator and needs no environment changes.
Its scope ends at registration. Assertions, native prompts and FIDO certification require separate checks.

<!-- doc-example: id=sample-backend-ktor-readme-bash-3; owner=markdown; verify=syntax; audience=contributor -->
```bash
./gradlew :sample:backend-ktor:communityConformanceE2eTest
```

## ngrok helper

For physical-device flows with associated domains:

<!-- doc-example: id=sample-backend-ktor-readme-bash-2; owner=markdown; verify=syntax; audience=consumer -->
```bash
./sample/backend-ktor/start-server.sh
```

This helper updates root `local.properties` with `WEBAUTHN_DEMO_ENDPOINT`,
`WEBAUTHN_DEMO_RP_ID`, and the iOS/web `WEBAUTHN_DEMO_ORIGIN`, then starts the
backend with matching association values. When the demo password is set, the helper
disables tunnel inspection and keeps the password out of the ngrok environment. The Android host derives its
`android:apk-key-hash:...` ceremony origin from the installed app's signing
certificate; `ANDROID_SHA256` must describe that same certificate for the served
Digital Asset Links statement.
