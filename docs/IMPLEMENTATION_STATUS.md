# Implementation Status

This document tracks what is implemented today and the current maturity by module.

Last updated: 2026-12-30

## Status Legend

Maturity labels describe implementation readiness, not compatibility guarantees. All published artifacts
remain subject to the repository's coordinated pre-1.0 compatibility policy.

- `Production-leaning`: core behavior implemented and tested; hardening continues.
- `Beta`: usable for development/testing; behavior surface still evolving.
- `Scaffold`: structural/API foundation in place; significant implementation remains.

## Overall Snapshot

- GitHub and the public site share the [diagram catalog](diagrams/README.md). The 31 diagrams
  have light and dark desktop and phone views, along with text descriptions. Documentation CI
  includes an offline gallery and its sources with the site preview.
- Android and iOS 18+ clients support conditional creation. The [demo](../sample/compose-passkey/README.md#sign-in-with-saved-password)
  covers password login, conditional registration and subsequent sign-in. Live upgrade eligibility
  depends on a saved password, the provider and verified app association.
- The [Swift SDK](../swift/README.md) and [SwiftUI sample](../sample/swift-passkey/README.md)
  cover registration, authentication, capabilities, typed errors and local PRF sessions on arm64 iOS.
  The optional [`WebAuthnFlow` product](../swift/FLOW.md) sequences registration and sign-in.
  The sample extends `PasskeyClientProtocol` for its PRF operations and uses the Ktor contract. CI checks the SDK, sample, archive, consumer and public interface.
  Use a local build until a coordinated release provides the Swift manifest and assets.
- Kotlin 2.4.20: the model JVM API baseline includes compiler-generated no-argument constructors for
  `LargeBlobExtensionInput` and `LargeBlobExtensionOutput`. Both constructors initialize every property
  to `null`, matching the existing Kotlin default arguments.
- Mobile-first public documentation site (2026-08-24): a generated MkDocs site now presents 30 authored
  guides, 23 published-module pages, runnable sample guidance, and aggregate API reference behind a
  vertical, responsive navigation shell. The build stages an explicit public source map, validates local
  links and anchors, and keeps documentation examples under the existing `docsCheck` contract. Module and
  sample README wording was refreshed for the public catalog; this is documentation/build tooling only and
  does not change runtime behavior or public API.
- Repository-wide documentation verification (2026-07-24): all 103 user-facing Markdown and KDoc code
  blocks have generated ownership and verification metadata. Source-backed Kotlin examples compile through
  JVM, Android, and iOS project targets; behavior-sensitive examples have deterministic tests; dependency
  snippets are exercised by a Maven-local external consumer; and `docsCheck` is blocking CI. This is
  documentation/build tooling only and does not change runtime behavior or public API.
- Documentation verification hardening (2026-08-01): authentication examples now require an explicit
  signature-verification result before returning `Valid`; directive parsing rejects malformed or ambiguous
  metadata with source locations; owner/verification combinations are compatibility-checked; and CI checkout
  credentials are not persisted. These changes improve documentation and build security without changing the
  library's runtime or public API contracts.
- Documentation verification revalidation (2026-08-01): the branch was refreshed onto the current AGP 9.3.1
  and Ktor 3.5.2 baseline before the follow-up validation pass.
- Kotlin 2.4 feature-adoption pass (2026-06-25): enabled preview collection literals in shared/JVM build logic and adopted them across core, model, serialization, client, server, and sample modules where they improved clarity without changing behavior. Name-based destructuring was re-reviewed but intentionally not enabled because the low-risk `only-syntax` mode is more verbose than the existing code, while the concise `complete` mode would widen preview semantics across 26 existing destructuring sites for only slight readability gain in this public library. Compiler-proven collection-literal carveouts remain in `webauthn-client-platform` and `sample:compose-passkey`, where the active toolchain still rejects specific rewrites.
- Kotlin unused-return-value safety (2026-07-22): enabled `check` mode across KMP, JVM, and Android builds, elevated ignored marked results to compilation errors, and marked security-critical model parsing, core validation, extension validation, crypto, and trust API scopes as must-use. A published-consumer probe verifies that the annotations survive publication metadata and protect downstream Kotlin callers; `full` mode remains audit-only because intentional parser and persistence side effects still produce noise.
- Exhaustive collection-literal follow-up (2026-06-25): completed a branch-wide second pass over remaining `listOf`/`setOf` candidates in touched Kotlin sources and converted every compiler-safe site we could confirm. Nineteen call sites intentionally remain on `listOf`/`setOf`: two Android bridge calls in `webauthn-client-platform` main sources, ten `webauthn-client-platform` unit/androidTest source-set calls, and seven `sample:compose-passkey` commonMain/commonTest sites. Those carveouts currently fail compilation or trigger a Kotlin compiler analysis error when rewritten as collection literals under the active toolchain.
- Protocol model and core validation baselines are implemented with strict negative-path tests.
- Apple X64 target alignment update (2026-04-15): removed `iosX64()` targets across core/client/network/sample modules to align with upstream Signum 3.21.0 / Supreme 0.13.0 dropping Apple X64 variants; active iOS targets remain `iosArm64` and `iosSimulatorArm64`.
- Roadmap synchronization update (2026-04-17): phases 1 and 5 are now explicitly tracked as completed baselines, while active execution is centered on Phase 6 discoverable credentials, `credProps`, and account lifecycle contracts/signaling guidance.
- P6-003 implementation update (2026-04-17): authentication start is now unified with optional `userName` across server core + Ktor route + Ktor transport, challenge/session stores support nullable authentication `userName`, and named vs discoverable finish behavior is explicitly validated (credential ownership enforced for named mode, credential-id resolution for discoverable mode). Auth-start transport payloads dropped `userHandle`; sample sign-in now defaults to discoverable start while sample registration requests `residentKey=required`.
- Conformance hardening update (2026-04-03): added RFC-style golden coverage for base64url/CBOR/authenticator data parsing, offline registration and assertion ceremony fixtures, JVM-only differential checks against WebAuthn4J and Yubico server behavior, and client JSON interop checks for Yubico-generated browser payloads; serialization now rejects trailing `authenticatorData` bytes and malformed extension CBOR deterministically before ceremony verification.
- PR #92 review follow-up (2026-03-29): reverted low-value one-off helper extractions in client adapters, hardened `InMemoryCredentialStore` concurrency (`computeIfAbsent` + concurrent key set), and reused precomputed credential-id encoding in Exposed insert path; no public API contract change intended.
- Vertical chaining + callable-reference style consistency pass (2026-03-29): applied readability-only formatting and `::` adoption across client/network/serialization/server/store modules and related tests, with minimal crypto-internal touch-ups; no runtime/API behavior changes intended.
- Kotlin import hygiene update (2026-03-28): code-body fully qualified type references were removed across touched modules in favor of imports and explicit aliases where needed; this is a readability/maintainability refactor with no runtime or API semantic change.
- Core validator API KDoc coverage now documents registration/authentication/allow-list validation entry points plus extension-hook contracts; this is a documentation-only clarification with no runtime semantic change.
- Documentation hardening update (2026-03-25): module READMEs for model/core/client-core/client-compose/client-prf-crypto were upgraded with Mermaid diagrams and scenario-driven usage notes, core extension/origin validator KDocs were expanded, and strict changed-scope quality gates now include Mermaid diagram parse validation.
- Documentation breadth update (2026-03-25): the remaining module READMEs (BOM, crypto contracts, JVM server modules, transport adapters, platform client adapters, serialization, MDS trust source, and CBOR core helper) were upgraded with Mermaid diagrams plus practical integration guidance; this is a docs-only clarification with no runtime/API semantics change.
- JVM server flow is implemented with ceremony orchestration and store contract coverage.
- Attestation verification includes hardened TPM and Android Key policy checks with expanded tests.
- Strict UV policy coverage: `ChallengeSession` persists `userVerification`; `Services.kt` maps to `UserVerificationPolicy` for core validator enforcement.
- JVM crypto remains Signum-first (`supreme` + `indispensable-cosef` + `indispensable-josef`) with JCA only for PKIX/X.509 trust duties.
- Client architecture moved typed platform-operation validation and error mapping into `webauthn-client-core` (`DefaultPasskeyClient`) with thin Android/iOS platform bridges that preserve raw responses.
- Generic ceremony sequencing lives in `webauthn-client-flow`; it forwards opaque backend state, returns application-defined output, and deliberately propagates backend/callback exceptions.
- Client typed APIs are isolated in `webauthn-client-core`; raw JSON client APIs are optional via `webauthn-client-json-core`.
- Compose integration helpers now exist in `webauthn-client-compose` with `rememberPasskeyClient` and `rememberPasskeyFlow` for retained-VM-safe prompt usage.
- Model/serialization transport now includes authenticator attachment, attestation conveyance preference, and authenticator transports.
- Shared model contracts now use `Base64UrlBytes` plus domain-specific fixed-size wrappers (`RpIdHash`, `Aaguid`) instead of public raw `ByteArray` properties.
- Shared byte/domain wrappers now use redacted `toString()` output, add named `ClientDataHash` and `CosePublicKey` values where the semantics matter, and keep the JVM signature verifier on typed COSE-key inputs.
- Packed attestation now derives flags and AAGUID from `authData` with explicit truncated-input rejection, and MDS trust lookup normalizes hyphenated AAGUID metadata entries.
- Network interop uses the codec-neutral `webauthn-client-ktor` contract, with the opt-in Kotlinx implementation in `webauthn-client-ktor-kotlinx`, default `/webauthn/*` route wiring, and first-party sample backend routes under `sample/backend-ktor`.
- PRF client crypto module (`webauthn-client-prf-crypto`) is now published with Signum-backed HKDF/AES-GCM helpers plus a high-level PRF session facade.
- Samples include a Compose Multiplatform client-readiness app with committed Android and iOS hosts (`sample/compose-passkey-android`, `sample/compose-passkey-ios`) and shared `MainViewController` entrypoint wiring against the default `/webauthn/*` backend contract.
- Compose sample now includes a PRF crypto demo (`Sign In + PRF`, caller-owned salt load/generation, encrypt/decrypt, and explicit key clear) with unrecoverable-data warning when passkeys are removed.
- iOS PRF assertion input mapping now supports both shared `prf.eval` and per-credential `prf.evalByCredential`, with deterministic malformed-key rejection to invalid-options errors.
- Sample backend attestation policy now defaults to strict verification with explicit `NONE` opt-out for local bring-up only.
- Creation-options DTO decoding now treats `residentKey` as authoritative and rejects legacy `authenticatorSelection.requireResidentKey` payloads explicitly.
- `AppleAttestationStatementVerifier` tests now use a hardened `authData` parser that explicitly rejects truncated credential data missing the public key.
- Compose sample config now derives default `rpId` from the runtime `endpointBase` constructor argument (instead of always using build-time endpoint defaults).
- Repository quality gates now run detekt across all Kotlin modules plus `build-logic` with a shared strict config (`maxIssues=0`, no baseline); CI uploads XML/HTML detekt reports per run.
- Detekt hardening phase 2 tightened `ReturnCount`, `ThrowsCount`, and `UnusedParameter`; spec-facing public models now carry W3C section KDoc while DTO-heavy mapping code uses targeted local suppressions where documentation noise would not improve signal.
- Review follow-up keeps `Base64UrlBytes.parse` and Related Origins fetch error handling on explicit `try/catch` paths, with coroutine cancellation propagation preserved in the Ktor metadata provider.
- Detekt hardening follow-up now covers public production server/crypto/store APIs with explicit KDoc and narrow local suppressions for spec-shaped complexity hot paths; strict changed-scope quality gates are green after attestation parser regression tests were updated.
- Release-mode infrastructure is now active: coordinated `GROUP`/`VERSION_NAME` metadata, Maven Central publishing workflow, BCV baselines for supported published modules, and `publishToMavenLocal` preflight wiring.
- PR CI is now the blocking authority; local pre-push checks remain advisory so release work can iterate in PRs without bypassing verification.
- Local release-prep audit is green on 2026-03-12: strict full quality gate, `apiCheck`, `publishToMavenLocal`, and `verify-harness-sync`.
- First public release is complete: `0.1.0` published to Maven Central on 2026-03-12 with tag/release `v0.1.0`.
- Release docs now clarify that RP ID hashing examples are illustrative and production implementations must use SHA-256 before `RpIdHash.fromBytes`; PR template checks also require `publishToMavenLocal` when public API changes.
- Standards-first interop hardening (2026-03-25): response JSON emission now includes canonical `type="public-key"` plus always-present `clientExtensionResults` for registration/assertion payloads; request decode adds a compatibility-only `allowCredentials: null` tolerance shim that normalizes to an empty list before typed validation.
- Review hardening follow-up (2026-03-25): serialization now rejects non-`public-key` descriptor entries in `excludeCredentials`/`allowCredentials` with explicit validation errors instead of silently dropping them, and response DTO `type` is enforced as non-null canonical `public-key` while still force-encoded in JSON output.
- Client bridge interop hardening (2026-03-25): iOS defaults `authenticatorAttachment=null` to platform-only registration while preserving explicit cross-platform selection, and Android platform errors now include targeted RP ID troubleshooting guidance for domain/package/signing-certificate alignment.
- Runtime edge hardening follow-up (2026-03-25): `DefaultPasskeyClient` now preserves coroutine cancellation propagation for create/assertion/capabilities while keeping deterministic error mapping for invalid options and platform failures, iOS bridge assertions now reject missing `rpId` as invalid options, and Android RP ID troubleshooting hint coverage now includes both invalid-options and platform-failure paths.
- Runtime helper consolidation + CBOR module rename (2026-03-26): shared cancellation/failure boundary helpers now live in public `webauthn-runtime-core` and are consumed by client/network adapters, and `webauthn-cbor-core` replaces the old `webauthn-cbor-internal` module naming for published coordinates and project wiring.
- Sample recording docs update (2026-03-26): root README now embeds Android and iOS sample recordings; deferred tracker item `P6-001` is closed.
- Release preflight hardening (2026-03-25): CI release-preflight now includes an external-consumer smoke check after `publishToMavenLocal` to verify published artifact transitive resolution from a clean project.
- MDS integration docs now call out the required initial `refreshIfStale(...)` load so `FidoMdsTrustSource` is populated before attestation verification begins.
- Public API hardening follow-up #59 is implemented in code: core validator boundaries now use typed wrappers (`WebAuthnClientDataType`, `Challenge`, `CredentialId`), request-options `rpId` is optional in model/DTO ABI, and sensitive network payload `toString()` values are redacted.
- Snapshot adopter note: recompile and update call sites for nullable request-options `rpId` and typed validator inputs (`WebAuthnClientDataType`, `Challenge`, `CredentialId`); sensitive payload `toString()` output is now redacted.
- Review hardening follow-up (PR #53): CBOR byte scanner now rejects negative offsets and applies overflow-safe bounds checks before string/byte reads, request-options DTO mapping now rejects unknown `userVerification` values consistently, and JSON-core top-level mapper extensions are emitted in the legacy JVM owner class (`JsonPasskeyClientKt`) to preserve binary compatibility.
- Extension validation hardening (2026-03-29): PRF authentication validation now only checks global `eval.second` requirement instead of incorrectly validating per-credential `evalByCredential` entries without knowing which credential was selected; this prevents false-positive validation failures when multiple credentials have different PRF requirements.
- Client capability model simplification (2026-03-29): `PasskeyCapability` now uses two explicit variants only (`Extension`, `PlatformFeature`), `PasskeyCapabilities` stores supported values as a set with normalized key-based lookup, and duplicate capability keys now fail fast to keep integrator capability checks deterministic and unambiguous.

## Roadmap Phase Status (2026-04-17)

- Phase 1: Completed baseline; maintenance-only follow-up.
- Phase 2: Active conformance/security hardening.
- Phase 3: Active server robustness/store hardening.
- Phase 4: Active API and documentation clarity hardening.
- Phase 5: Completed baseline for `v0.1.0`; ongoing release discipline remains active.
- Phase 6: Active execution (`P6-003` discoverable auth, `P6-004` `credProps`, `P6-005` account lifecycle/signaling).

## Module Maturity

| Module | Maturity | Implemented | Gaps / Risks |
|---|---|---|---|
| `webauthn-model` | Production-leaning | Typed protocol models, strict base64url behavior, value semantics tests, immutable byte/domain wrappers for binary protocol values, redacted byte-wrapper diagnostics, named `ClientDataHash`/`CosePublicKey` values, raw response contracts that preserve untrusted platform/transport output before protocol interpretation, L3 extension models (PRF eval/evalByCredential, LargeBlob read/write, Related Origins), authenticator transports/attachment and attestation preference models | Continued edge-case coverage for uncommon protocol combinations |
| `webauthn-cbor-core` | Beta | Shared strict CBOR byte scanner helpers for attestation/authenticator parsing, minimal-encoding rejection, common KMP module consumed via normal project dependencies | Wider parser/vector coverage and compatibility guidance for direct consumption |
| `webauthn-json-api` | Beta | Replaceable WebAuthn-specific JSON codec boundary for typed options, raw credential responses, and signed client-data decoding, adopted by neutral client/platform and server boundaries without selecting an implementation | Wider independent-codec and cross-implementation compatibility coverage |
| `webauthn-protocol` | Beta | Codec-neutral interpretation of raw authenticator data, structural `authData` extraction from attestation objects, and raw-to-clean registration/assertion response conversion using only typed models and the strict CBOR scanner | Wider parser/vector coverage |
| `webauthn-runtime-core` | Beta | Shared coroutine-cancellation and suspend-boundary failure helpers (`rethrowCancellation`, `rethrowCancellationOrFatal`, `suspendCatchingNonCancellation`) reused by client/network adapters | Broader adoption across remaining adapter modules as they converge on shared runtime helpers |
| `webauthn-core` | Production-leaning | Core ceremony validation (type/challenge/origin/rpIdHash/UP/UV-policy/BE-BS-consistency/signCount/allowCredentials), allowedOrigins (Related Origins), broad negative-path tests, extension processing hooks, LargeBlob validation, PRF missing-output checks | Additional L3 extension hardening |
| `webauthn-json-kotlinx` | Beta | DTO mapping and signed `clientDataJSON` parsing for transport adapters, with round-trip tests, attachment/attestation/transports mapping, canonical response JSON emission (`type` + `clientExtensionResults`) and a null-tolerant `allowCredentials` decode shim. Binary protocol interpretation belongs to `webauthn-protocol`. | Wider cross-implementation differential coverage beyond current JVM fixture set |
| `webauthn-crypto-api` | Beta | Lean cross-module contracts (`SignatureVerifier`, `AttestationVerifier`, `TrustAnchorSource`, `RpIdHasher`, `CoseAlgorithm`, `coseAlgorithmFromCode`, payload models), typed `CosePublicKey` and `ClientDataHash` surfaces for crypto-relevant bytes | Additional implementations and cross-platform behavior parity |
| `webauthn-server-jvm-crypto` | Beta | Signum-first crypto path (digest, COSE decode, signature verification, JOSE SafetyNet decode), typed COSE-key verification boundary, `none`/`packed`/`android-key`/`apple`/`tpm`/`android-safetynet`/`fido-u2f` verifiers, deterministic malformed/unsupported COSE rejection vectors, shared `webauthn-cbor-core` byte scanner usage, strict minimal CBOR attestation parsing, packed-attestation `authData` length enforcement for AAGUID extraction, unified trust-chain flow through `TrustChainVerifier` | Broader attestation vector and trust-anchor coverage depth |
| `webauthn-server-core-jvm` | Beta | Registration/authentication service flow + single-authority raw finish requests + neutral signed-client-data decoding and protocol interpretation + rpId hash verification + duplicate credential rejection for explicit and conditional registration + in-memory stores + failure-path tests + persistence race tests + shared store-contract tests validated on in-memory and H2-backed stores, strict UV policy mapping through `Services.kt`, offline registration/assertion ceremony fixtures, signed-assertion-bytes coverage, and JVM-side differential checks against WebAuthn4J and Yubico for selected success/reject outcomes | Broader external store implementations beyond H2 contract adapter |
| `webauthn-server-store-exposed` | Beta | JetBrains Exposed store module (`ExposedChallengeStore`, `ExposedCredentialStore`, `ExposedUserAccountStore`), forUpdate() row locking for challenge consumption, database-agnostic via Exposed, H2-backed contract tests + Docker-gated PostgreSQL Testcontainers tests, persists `ChallengeSession.extensions` via JSON | Additional database vendor testing and production hardening |
| `webauthn-server-ktor` | Beta | Thin route adapters + tests; finish routes map transport DTOs to single-authority raw requests and accept no duplicate client-data payload fields, while server-core derives signed ceremony data. | Operational hardening and sample-level integration depth |
| `webauthn-client-core` | Beta | Typed passkey operations (`DefaultPasskeyClient`) that validate shared inputs, delegate to platform bridges, preserve byte-faithful raw responses, classify platform failures, propagate cancellation, and expose typed capabilities | More extension-focused policy helpers and fixture coverage |
| `webauthn-client-flow` | Beta | Generic registration/authentication start-prompt-finish sequencing, opaque backend-state forwarding, application-defined output, explicit concurrent-use rejection, and deliberate backend/callback exception propagation | Broader application integration patterns and runtime stress coverage |
| `webauthn-client-json-core` | Beta | Optional raw JSON client APIs (`JsonPasskeyClient`) using a caller-supplied replaceable `WebAuthnJsonCodec`, with JVM-side Yubico JSON interop tests for options/response payload compatibility and no published Kotlinx implementation dependency | Additional fixture depth and profile-oriented JSON interop coverage |
| `webauthn-client-compose` | Beta | Compose integration helpers (`rememberPasskeyClient`, `rememberPasskeyFlow`) for flow-driven orchestration and retained-VM-safe prompt resolution | Broader UI/runtime lifecycle coverage across host app patterns |
| `webauthn-client-swift-bridge` | Internal | Adapts iOS ceremonies, capability reporting and local PRF handling for Swift. CI tests the bridge and links the static framework for arm64 iOS and simulator targets. | Physical passkey provider checks |
| `webauthn-client-platform` | Beta | KMP platform module: Android Credential Manager bridge with replaceable JSON codec injection and iOS AuthenticationServices bridge without a JSON implementation dependency; both preserve raw responses, map platform errors deterministically, report capabilities, and delegate orchestration to shared core | OEM/provider and iOS runtime/device matrix hardening |
| `webauthn-client-prf-crypto` | Beta | Signum-backed PRF helpers (request/response extraction), HKDF-SHA256 key derivation, AES-GCM helpers, and zeroizable in-memory session facade | Additional interop vectors and long-term key-management guidance |
| `WebAuthn` Swift package | Beta | Swift-owned async/actor API for passkeys, capabilities, typed errors, application-owned test fakes, and PRF crypto over a static arm64 XCFramework; compiler API baseline, client KLIB inventory, semantic parity checks, privacy manifest, sample, CI, and coordinated release packaging are implemented | Physical-device/signing/association release matrix, and wider external-consumer feedback; no Intel simulator slice |
| `webauthn-client-ktor` | Beta | Codec-neutral Ktor transport contract with caller-owned engine/serialization, configurable routes, and exact opaque continuation-state forwarding | Broader contract fixtures and retry/error policy guidance |
| `webauthn-client-ktor-kotlinx` | Production-leaning | Opt-in Kotlinx implementation of the default `/webauthn/*` contract, including typed start payloads and finish outcomes | Additional backend contract profiles and error-policy guidance |
| `webauthn-client-defaults` | Beta | Recommended Android/iOS platform factories that select the Kotlinx Android codec while preserving explicit codec and iOS presentation-anchor overrides | Broader host/runtime lifecycle coverage |
| `webauthn-attestation-mds` | Beta | Optional trust source module and tests, normalized AAGUID lookup across hyphenated metadata and raw-byte authenticator values | Full attestation format/trust-chain verification depth |
| `sample:*` | Beta | Runnable backend/android/ios structure and Compose KMP readiness sample wired to default `/webauthn/*` contract via `sample/backend-ktor` | More real-device matrix coverage and extension-focused end-to-end examples |

## Validation Coverage Status

Implemented and traced in `spec-notes/webauthn-l3-validation-map.md`:

- `clientData` type/challenge/origin checks
- `authenticatorData` rpIdHash verification (with type-enforced fixed-size invariant) and UP flag checks
- signCount non-increase invalid case
- strict base64url parsing guarantees
- allowCredentials membership enforcement
- deterministic rejection of malformed `authenticatorData` / embedded credential public key bytes before server verification

Pending high-impact coverage:

- Broader discoverable credential conformance matrix (additional fixture/differential vectors across adapters and stores).
- Standards-first extension expansion beyond `prf`/`largeBlob`, starting with `credProps`.
- Account lifecycle delete/recovery/signaling coverage across store contracts and sample UX guidance.

## Current Quality Gates

Local:

- Fast advisory: `tools/agent/quality-gate.sh --mode fast --scope changed --block false`
- Strict advisory: `tools/agent/quality-gate.sh --mode strict --scope changed --block false`
- API compatibility: `./gradlew apiCheck --stacktrace`
- Publish preflight: `./gradlew publishToMavenLocal --stacktrace`

Docs trace requirements in strict mode:

- Spec trace: `spec-notes/webauthn-l3-validation-map.md` for validator/model semantic changes.
- Status trace: `docs/IMPLEMENTATION_STATUS.md` and/or `docs/ROADMAP.md` for core/security-critical changes.
