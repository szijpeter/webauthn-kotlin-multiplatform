# Dependency Decisions

## Renovate lookups

[Renovate](../.github/renovate.json) can open PRs on any hosted run, up to two per
hour and eight concurrently. It can also propose configuration migrations by PR.
These migrations update obsolete settings. Mend manages its [Maven Central proxy
rollout](https://github.com/renovatebot/renovate/discussions/48599) separately.

One failed Central lookup can [block unrelated grouped updates](https://github.com/renovatebot/renovate/pull/47640),
including updates that share a Gradle version reference. The [lookup rules](../SECURITY.md#automated-security-checks)
cover both the version catalog and inline dependencies. The Gradle Plugin Portal
redirects some markers, including the binary compatibility validator, to Central.
Renovate checks the mirror as well so those redirects can fail without losing the
marker. Maven lookups query every configured registry, so adding Central as a
second source would still send requests there on every uncached lookup.

1. Run `renovate-config-validator --strict --no-global .github/renovate.json` from the repository root.
2. With the Renovate CLI, run `LOG_LEVEL=debug RENOVATE_FORCE='{"enabledManagers":["gradle"]}' renovate --platform=local --dry-run=lookup`. Check the lookup warnings and proposed versions even if the command exits successfully. When introducing a new repository or a Google Maven-only group outside `androidx.*` and `com.android.*`, check its effective registry before merging.
3. After merging, check [the dependency dashboard](https://github.com/szijpeter/webauthn-kotlin-multiplatform/issues/33) on the next hosted run. Confirm that lookups succeed and pending groups progress to PRs or an explicit rate limit. A local run cannot confirm Mend's network path.
4. Once the hosted logs confirm Mend's proxy is active for this repository, test the default registries again before removing the mirror rules. Check the validator marker separately because it can reach Central through a redirect.

## Android Gradle Plugin 9.5

The build uses AGP 9.5.0 with Gradle 9.8.2 and Kotlin 2.4.21. Android apps use
AGP's built-in Kotlin support; multiplatform libraries use
`com.android.kotlin.multiplatform.library` and the `kotlin.android` DSL.
The Android application modules stay separate from shared code. This follows the
[Android KMP plugin migration guidance](https://developer.android.com/kotlin/multiplatform/plugin)
and satisfies the [AGP 9.5 compatibility requirements](https://developer.android.com/build/releases/agp-9-5-0-release-notes).

- Enable `withHostTest {}` in Android KMP modules containing shared tests. A task
  reporting `NO-SOURCE` does not establish that those tests ran.
  The standalone published-consumer smoke check also runs its Android host tests.
- Custom source-set hierarchies must include AGP-owned Android compilations. The
  documentation examples select `KotlinPlatformType.androidJvm` so Android main
  and host-test compilations inherit the platform and common source sets.
- The Compose Android app includes Android resources in unit tests, as required
  by AGP's Compose Preview runfiles generation.
- Detekt aggregation filters typed `Detekt` tasks before inspecting task names.
  Scanning all task instances realizes unrelated AGP preview tasks, including
  variants without unit tests, and can fail otherwise unrelated verification.
- Validate with `--warning-mode all`, Android host tests, sample debug/release
  builds, API compatibility, documentation checks, and local publishing. Keep
  external-plugin warnings visible rather than suppressing them globally.

## Current State

`webauthn-server-jvm-crypto` is Signum-first:

- `at.asitplus.signum:supreme-jvm:0.12.0`
- `at.asitplus.signum:indispensable-cosef-jvm:3.20.0`
- `at.asitplus.signum:indispensable-josef-jvm:3.20.0`

These power runtime hashing, COSE decoding, signature parsing/verification, and SafetyNet JWS decoding.

`kotlinx-serialization` is unpinned and currently set to `1.10.0`.
The failing combination (`1.10.0` with older Signum runtime artifacts) is now avoided by upgrading the Signum set together.
Upstream tracking context: [a-sit-plus/signum#415](https://github.com/a-sit-plus/signum/issues/415) and fix PR [a-sit-plus/signum#416](https://github.com/a-sit-plus/signum/pull/416) included in Signum `3.20.0` / Supreme `0.12.0`.

Compatibility policy:

1. Keep runtime Signum-only (no JCA fallback in production paths).
2. Keep `serialization` + `signum` + `signum-indispensable` updated as a coordinated dependency set.
3. Keep captured Android assertion-vector regression tests green (`ServiceSmokeTest.authenticationFinishSupportsCapturedAndroidAssertionVector` and `ServiceSmokeTest.jvmSignatureVerifierSupportsCapturedAndroidAssertionVector`).
4. Treat single-dependency bumps that split this set as unsafe until the vector checks pass on that exact mix.

## Remaining JCA Boundary

JCA/JDK APIs are intentionally used only for PKI trust duties:

1. X.509 certificate parsing and extension access.
2. Trust-anchor loading.
3. PKIX path validation (`CertPathValidator`, `PKIXParameters`, `TrustAnchor`).

No runtime provider toggle or legacy crypto path is kept.

## API Boundary

`webauthn-crypto-api` stays library-owned and Signum-agnostic. Current public surface:

- `SignatureVerifier`
- `AttestationVerifier`
- `TrustAnchorSource`
- `RpIdHasher`
- `CoseAlgorithm`
- `coseAlgorithmFromCode`
- payload models

This keeps core/server contracts stable and independent from any single crypto vendor type system.

## Internal Result Pipelines

`at.asitplus:kmmresult` is approved for targeted internal pipeline ergonomics.
- **Role:** Helps internal sequential success/failure mapping (`catching`, `.transform`) where a single failure cause is expected.
- **Rule:** `KmmResult` remains an internal implementation detail and must never be exposed in public API contracts. External callers depend on domain-specific result wrappers (for example `PasskeyResult`, `ValidationResult`).
- **Coroutine cancellation rule:** `CancellationException` is control flow, not a domain failure. Rethrow it at suspend boundaries before mapping to `PasskeyResult`/`ValidationResult`.
- **Standard helper pattern:** Use `runSuspendCatching(...)` and `mapSuspendCatching(...)` as coroutine-safe drop-in replacements for stdlib `runCatching`/`mapCatching` in suspend contexts. Use `suspendCatchingNonCancellation(...)` when both cancellation rethrow and fatal-exception filtering (`nonFatalOrThrow`) are needed. Use `rethrowCancellationOrFatal(...)` for manual throwable paths.
- **External dependency decision:** Self-owned utilities in `webauthn-runtime-core` were chosen over external libraries (Arrow, kotlin-result) because the required functionality is ~30 lines and avoids adding a new transitive dependency. See [kotlinx.coroutines#1814](https://github.com/Kotlin/kotlinx.coroutines/issues/1814) for background.
- **Shared module:** `webauthn-runtime-core` owns these coroutine-boundary helpers for client/network adapter reuse.

## Client Runtime Dependencies

`webauthn-client-core` is typed-only and serializer-agnostic.
It does not depend on `kotlinx-serialization-json` or `:core:webauthn-json-kotlinx`.

Raw JSON API support is optional and lives in `webauthn-client-json-core`, which provides:
- `JsonPasskeyClient`
- `DefaultJsonPasskeyClient`
- `withJsonSupport(WebAuthnJsonCodec)`

The neutral codec contract lives in `webauthn-json-api`. `webauthn-client-json-core` requires callers
to supply that codec and does not resolve `webauthn-json-kotlinx` through its published metadata.

Policy:

1. Keep the platform wrappers in `webauthn-client-platform` thin and avoid moving shared logic back into target-specific source sets.
2. Keep the API boundary domain-owned (`PasskeyClient`, `PasskeyResult`, `PasskeyClientError`) even when platform SDK errors are richer.
3. Prefer additive capability flags (`PasskeyCapabilities`) over target-specific branching in public API signatures.
4. Keep serialization replaceable through `WebAuthnJsonCodec`; choose `webauthn-json-kotlinx` only in an explicit default/integration layer.

`webauthn-client-defaults` is that explicit platform composition layer. Depending on it intentionally
selects `webauthn-json-kotlinx` for Android convenience; consumers requiring dependency-pure codec
replacement depend on `webauthn-client-platform` and provide their codec directly.

## Immutable Byte Contracts

Public shared model contracts no longer expose raw `ByteArray` properties for value objects.

Decision:

1. Keep existing domain wrappers that already encode opaque binary values well (`Base64UrlBytes`, `Challenge`, `CredentialId`, `UserHandle`).
2. Use `Base64UrlBytes` as the shared generic immutable byte value type, with narrow wrappers only where domain invariants matter.
3. Use narrow domain wrappers where fixed-size invariants matter (`RpIdHash`, `Aaguid`).
4. Keep `webauthn-crypto-api` Signum-agnostic by exposing library-owned byte/domain types rather than third-party byte container types.

Rationale:

1. Kotlin `data class` equality and hashing are unsafe for array properties because arrays keep identity-based semantics.
2. Public `ByteArray` properties also leak mutability through shallow copies and shared references.
3. Repo-owned immutable wrappers give content-based equality, stable hashing, and defensive-copy boundaries without introducing a third-party public API dependency.
4. Fixed-size wrappers keep protocol invariants close to the type system and remove repeated length checks from call sites.
