# webauthn-client-core

Platform-neutral passkey operations and result and error contracts at the raw platform boundary.

## What it provides

- `PasskeyClient` for byte-preserving `RawRegistrationResponse` and `RawAuthenticationResponse` platform ceremonies.
- `DefaultPasskeyClient` for shared option checks, cancellation handling, and platform-error mapping.
- `PasskeyResult`, `PasskeyClientError`, and capability contracts.
- `PasskeyCreateOptions` for default or conditional creation mediation in the shared multiplatform API.

`PasskeyPlatformBridge` is the public SPI for custom target-specific integrations. Application code should normally depend on `PasskeyClient` or the platform/defaults modules instead.

Use `PasskeyCreateOptions.Conditional` only for an opportunistic passkey upgrade after a successful
password sign-in. Check `PasskeyCapability.Platform(PlatformCapability.ConditionalCreate)` first.
Keep the login on a skipped upgrade and reserve `PasskeyCreateOptions.Default` for explicit registration.
The [server must authorize the upgrade](../../server/webauthn-server-core-jvm/README.md#conditional-registration).

## Status

Beta, with no transport, protocol parser, UI-state, or backend dependency. Callers pass raw responses to
their backend; server-side protocol interpretation and validation remain the trust boundary.
