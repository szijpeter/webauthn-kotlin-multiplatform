# Swift API parity

The native facade intentionally mirrors the stable client capabilities of the Kotlin implementation while
using Swift conventions at the application boundary. Parity means the same supported ceremonies, typed
outcomes, capability semantics, cancellation behavior, and PRF lifecycle guarantees; it does not require
generated Kotlin names or Kotlin-only convenience overloads to appear in Swift.

The Swift JSON client uses default registration. The `.conditionalCreate` identifier describes the
platform capability. Selecting conditional mediation requires the Kotlin typed client overload with
`PasskeyCreateOptions`. This client-side hint is separate from the registration options JSON.

## Using the local package

On macOS, [build the local XCFramework](../client/webauthn-client-swift-bridge/README.md) and add
the repository root as a local package in Xcode. Link the `WebAuthn` product and import `WebAuthn`.
Supply a foreground `UIWindow` or a provider that resolves one on the main actor. Pass UTF-8
options bytes from the server to `createCredential` or `getAssertion`. These return raw JSON,
so review extension outputs before forwarding them.

For a local PRF key, use `PrfCryptoClient.authenticate`. Selecting `.second` requires a second salt.
Verify `responseJSON` with the server before relying on the result. Keep `results` on the device
and discard them promptly. Call `await session.clear()` when finished. It disables that session
and overwrites its buffer. It cannot clear independent copies of the results.

## Automated contract

`swift/api/parity.json` declares the reviewed cross-language mapping. `tools/swift/check-parity.py` derives
normalized contracts from source and fails when:

- a mapped operation's parameters, order, types, nullability, defaults, result type, async behavior, or
  actor isolation differs between Kotlin, the internal bridge, and Swift;
- any Kotlin `PasskeyClientError` declaration lacks a stable bridge code or Swift case, including class and
  object declaration forms;
- capability support states, every standard WebAuthn extension, known platform capabilities, namespaces,
  or stable identifiers drift;
- high-level PRF authentication or session signatures diverge;
- the reviewed Kotlin/Swift HKDF derivation vector changes;
- a generated bridge type leaks into the public Swift baseline.

The manifest separately lists bridge-only operations, Swift-only boundary failures, and Kotlin-only string
conveniences with a required rationale. These are intentional semantic adaptations, not silent omissions.
`tools/swift/test_check_parity.py` contains negative fixtures proving that signature, error-declaration, and
capability-namespace drift is rejected by the checker itself.

## Reviewed client-surface inventory

[The client inventory](api/client-surface-parity.json) covers 432 ABI symbols under 41 top-level roots
in eight checked-in Kotlin/Native client dumps. These cover core, flow, JSON, defaults, iOS platform,
PRF, Ktor and Kotlinx transport. Compose and the internal bridge have separate tests and documented
exclusions. JVM and Android-only declarations are outside the KLIB snapshot.

Each symbol inherits its root's disposition. `direct` identifies the native equivalent, `adapted`
explains a change in shape, and `kotlin-specific` records a Kotlin-only choice. A `deferred` entry
needs an owner, phase, tracking document and review date. Revisit it by that date.

Run `tools/swift/check-client-parity.py` after changing the client API. It checks the dump set, roots,
symbol counts, Swift interface lines, evidence and review deadlines. Each root's SHA-256 covers the
sorted stable IDs and their declaration text, separated by a tab with a newline after each pair.
A return-type change can keep the same ID. Review the changed declarations and supporting tests
before updating a digest. An inventory entry records a decision. The semantic checks and tests
above exercise the behavior.

## Transport review

On 26 December 2026 we reviewed the eight Ktor and Kotlinx entries against the native sample backend.
The sample tests cover the application-owned HTTP contract. They do not establish demand for a second
SDK transport. Keep these entries deferred and reassess on 26 March 2027 against independent consumer
requirements for routes, serialization, authentication and retries. The expiry check stays enabled.
The separate ceremony entries track the optional flow product in the follow-up PR.

## Planned native parity work

The inventory currently defers application-neutral ceremony orchestration and any optional native transport.
Orchestration is the next public capability: it must preserve opaque backend state, ceremony phase order,
single-operation behavior, cancellation, and backend verification ordering without taking ownership of UI or
persistence. Native transport remains behind a consumer-evidence gate and must not mirror Ktor concepts merely
to make module names match. Deferred entries expire on their recorded review date so these decisions cannot
remain silently unresolved.

## Public client protocol

`PasskeyClientProtocol` is main-actor isolated and `Sendable`. The concrete `PasskeyClient` and
consumer-owned test doubles conform to the same registration, authentication and capability
contract. Tests import `WebAuthn` normally, exercise all three operations and check cancellation
and presentation errors on the concrete implementation. The demo adds its own PRF operation.
The generated bridge stays internal.

## Public API compatibility

`swift/api/WebAuthn.swiftinterface` is generated by the Swift compiler in library-evolution mode. CI compares
the normalized interface with that baseline. Normalization removes compiler headers, unifies
module qualifiers and ignores the compiler-generated availability line on the actor executor. Any public declaration, actor isolation, sendability, default
argument, error case, or signature change therefore requires explicit review.

After an intentional compatible API change, build the Release configuration with
`BUILD_LIBRARY_FOR_DISTRIBUTION=YES`, inspect the interface diff, then update the baseline:

<!-- doc-example: id=swift-api-parity-bash-1; owner=markdown; verify=syntax; audience=contributor -->
```bash
DERIVED_DATA=/path/to/DerivedData
tools/swift/check-api.sh --update "$DERIVED_DATA"
tools/swift/check-parity.py
```

Never update the baseline merely to make CI green. Determine whether the change is source compatible,
whether the coordinated release needs a migration note, and whether the Kotlin surface needs a matching
change first.

## Kotlin change workflow

When a Kotlin client API changes:

1. Run the client-surface inventory check and review every added, removed, or changed KLIB symbol.
2. Update its `direct`, `adapted`, `kotlin-specific`, or `deferred` disposition with current rationale, tests,
   documentation, and any required Swift symbol mapping.
3. Decide whether the behavior belongs in the supported native Swift surface.
4. Add or update a stable primitive bridge contract; do not export project-domain graphs directly.
5. Add the Swift-owned API and typed mapping, preserving cancellation and main-actor rules.
6. Update `swift/api/parity.json` and the relevant Kotlin and Swift behavioral tests.
7. Review the generated Swift interface diff.
8. Run the complete Swift and repository quality gates before merging.

An intentionally Kotlin-only API must be recorded as an explicit parity exception with rationale. The check
must still fail first so the omission cannot happen accidentally.

## Local checks

The macOS check runs Kotlin PRF and bridge tests, XCFramework validation, direct semantic and complete
client-surface parity checks, Swift package validation, Debug tests, a Release library-evolution build, and the
API baseline comparison:

<!-- doc-example: id=swift-api-parity-bash-2; owner=markdown; verify=syntax; audience=contributor -->
```bash
tools/swift/ci-check.sh
```

Set `WEBAUTHN_SWIFT_SIMULATOR_ID` to select a specific iPhone simulator. CI runs tests with
Xcode 16.4 and 26.6. The pinned 26.6 job owns the normalized public API baseline comparison.
