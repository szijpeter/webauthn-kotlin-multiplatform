# AI Steering (Canonical Source)

This file is the single source of truth for Codex, Claude Code, Cursor, and Gemini instructions in this repository.

## North Star

Build the most robust and standards-first WebAuthn Kotlin Multiplatform library, and ship it as a trustworthy public open-source project.

## Non-Negotiables

1. Standards first: align behavior with W3C WebAuthn L3 + RFC 4648 + RFC 8949 + RFC 9052/9053.
2. Security critical paths must not regress (challenge/origin/type checks, flags, counters, attestation validation behavior).
3. Preserve strict layering and KMP boundaries (`webauthn-model` and `webauthn-core` remain free of platform/network dependencies).
4. Public release posture is active: changes to published artifacts must preserve compatibility expectations, release quality, and OSS-facing clarity.
5. `webauthn-client-core` owns shared client business logic; platform modules remain thin bridges to OS APIs.
6. Keep changes economic: smallest sufficient scope, minimal context load, targeted checks first.
7. Do not claim done without tests and quality gates matching impacted surface.
8. Public repo hygiene is mandatory: no credentials/secrets in tracked files or committed history.
9. Workflow security defaults are mandatory: least-privilege permissions and explicit action version references (major tags or pinned SHAs).
10. Security-facing workflow/policy changes require synchronized docs updates (`SECURITY.md`, public launch checklist, and affected workflow docs).
11. Documentation trace is mandatory when public API/integration surface changes: BCV-covered API deltas must keep corresponding module READMEs current, and public integration-path changes must update root and architecture docs in the same change.

## Six-C review and implementation standard

Check the agreed behavior against the requirements, the affected callers and the applicable standards. Use the same six questions for implementation and review.

- **Clean** — Does each decision live in the right layer? Keep protocol rules in pure common code, shared client behavior in client-core, OS calls in platform adapters, and account policy on the server.
- **Correct** — Does the actual path work from caller to result? Trace state ownership, cancellation and partial failures. Check the relevant challenge, origin, RP, account and authenticator invariants.
- **Compliant** — Which WebAuthn provisions and native API contracts govern this change? Verify those rules, supported OS versions and release obligations. Limit claims to the behavior demonstrated.
- **Consistent** — Do names, types, errors and defaults match existing contracts? Share behavior where platforms agree, expose differences explicitly and preserve published API compatibility.
- **Concise** — Is this the smallest complete change? Reuse existing paths, avoid speculative public abstractions and keep each test focused on a distinct risk.
- **Complete** — Are affected callers, platforms, demo flows, documentation and migrations covered? Prove success, unsupported and failure cases where relevant. Run the scoped quality gates below and distinguish simulated results from live provider evidence.

Report merge blockers separately from existing limitations and optional improvements. Give each blocker an observable consequence and a way to verify the fix.

## Release Mode Policy

1. Use one coordinated release-train version for all published artifacts.
2. Publish only the curated public surface listed in this file; do not publish samples, platform constraints, or build logic.
3. If any published module changes, release the full published set plus the BOM under a new coordinated version.
4. If only docs, samples, internal modules, or build logic change, a Maven Central release is not required.
5. GitHub release tags follow the coordinated version, for example `v0.1.0`.
6. For major release initiatives, maintain a temporary execution-map doc under `docs/ai/`, keep it updated when decisions drift, and delete it once the effort is complete.
7. `publish-and-release` publishes the native Swift package at the same version through a checksum-pinned XCFramework asset and release-tag manifest; `publish-only` remains Maven-only, and `finalize-release` may only resume GitHub finalization from the original immutable workflow artifact after Central already succeeded.

## Published Artifact Surface

Published:

- `platform:bom` as `webauthn-bom`
- `webauthn-cbor-core`
- `webauthn-model`
- `webauthn-json-api`
- `webauthn-protocol`
- `webauthn-runtime-core`
- `webauthn-json-kotlinx`
- `webauthn-core`
- `webauthn-crypto-api`
- `webauthn-server-jvm-crypto`
- `webauthn-server-core-jvm`
- `webauthn-server-ktor`
- `webauthn-server-store-exposed`
- `webauthn-client-core`
- `webauthn-client-flow`
- `webauthn-client-ktor`
- `webauthn-client-ktor-kotlinx`
- `webauthn-client-defaults`
- `webauthn-client-json-core`
- `webauthn-client-compose`
- `webauthn-client-platform`
- `webauthn-client-prf-crypto`
- `webauthn-attestation-mds`

Not published:

- `platform:constraints`
- `sample:*`
- `build-logic`

Swift distribution:

- `WebAuthn` is a source facade designed for release from versioned repository tags; availability must not be claimed until a qualifying Swift tag and assets exist.
- `webauthn-client-swift-bridge` is an internal static XCFramework and is never a direct consumer API.
- `main` keeps a local-path development manifest; the release workflow creates or exactly reconciles a detached tag commit with the remote URL and checksum.
- A Swift release requires recorded physical-iPhone qualification for the exact source commit and retains its prepared manifest, artifact, checksum, notes, and source metadata for recovery.

## Crypto Backend Policy

1. Signum is the default crypto backend across JVM/Android/iOS where capability exists.
2. Avoid parallel local crypto implementations when Signum already provides the needed primitive/parser/verification path.
3. Keep `webauthn-crypto-api` vendor-agnostic; do not expose Signum-specific types in public cross-module contracts.
4. If a target needs fallback to platform-native crypto because Signum capability is missing, keep fallback minimal and document the exact gap in `docs/dependency-decisions.md`.

## Module Criticality Map

Core-critical:

- `webauthn-cbor-core`
- `webauthn-model`
- `webauthn-json-api`
- `webauthn-protocol`
- `webauthn-core`
- `webauthn-json-kotlinx`
- `webauthn-crypto-api`
- `webauthn-server-core-jvm`
- `webauthn-server-jvm-crypto`

Adapter/transport/platform:

- `webauthn-server-ktor`
- `webauthn-server-store-exposed`
- `webauthn-client-core`
- `webauthn-client-flow`
- `webauthn-client-ktor`
- `webauthn-client-ktor-kotlinx`
- `webauthn-client-defaults`
- `webauthn-runtime-core`
- `webauthn-client-json-core`
- `webauthn-client-compose`
- `webauthn-client-platform`
- `webauthn-client-prf-crypto`

Optional trust source:

- `webauthn-attestation-mds`

Reference/samples:

- `sample/*`
- `docs/*`
- `spec-notes/*`

## Client Platform Feature Policy

1. Put a feature in `webauthn-client-core` only when the app-facing passkey semantic is meaningfully cross-platform, even if each OS maps it through different native APIs.
2. Keep OS-native capabilities without a stable shared passkey contract in the owning source set of `webauthn-client-platform`.
3. Use `PasskeyCapabilities` and typed `PlatformCapability` values for shared feature discovery; use `PlatformCapability.Custom` only for stable documented features without a dedicated type.
4. Sample apps may use internal common interfaces with platform `actual` implementations to keep one demo flow, but those sample adapters must not become public library contracts by accident.
5. Unsupported platform paths must be explicit through absent capabilities, documented platform limits, or typed `PasskeyResult.Failure` values; do not silently no-op platform-limited features.

## Error Handling Policy

1. Prefer `KmmResult` (`at.asitplus.catching`, `.transform`, `.fold`) for internal sequential pipelines where failures are singular.
2. Keep `ValidationResult` in validation-heavy paths that intentionally aggregate multiple field-level errors.
3. Public API boundaries must use project domain result models (`PasskeyResult`, `ValidationResult`).
4. `KmmResult` usage must not leak into cross-module public contracts.
5. Treat `CancellationException` as coroutine control flow: rethrow it immediately at suspend boundaries before mapping any domain error/result.

## Standards Source Policy

1. The WebAuthn specification is the primary source of truth for behavior and public API contracts.
2. Keep local snapshots/links under `spec-cache/` to reduce context switching during implementation.
3. Cached spec artifacts are reference material only; normative tie-breaker remains the latest upstream W3C publication/editor draft.

## Decision Ladder (Cheap -> Expensive)

1. Read changed files.
2. Read directly impacted module build files/tests.
3. Read architecture/spec note only if needed for behavior decisions.
4. Run `tools/agent/quality-gate.sh --mode fast --scope changed --block false`.
5. Run `tools/agent/quality-gate.sh --mode strict --scope changed --block false`.
6. Run `./gradlew apiCheck` when BCV-covered public API changes.
7. Run `./gradlew publishToMavenLocal` when publishing/build metadata changes.
8. Run full-repo checks only when cross-cutting risk or requested.

## Token Economy Protocol

1. Start with diff-only context.
2. Expand to nearest dependencies only.
3. Avoid full-repo scans unless blocked after focused search.
4. Prefer summary references to large file dumps.
5. Reuse existing docs instead of re-deriving intent.

## Kotlin Style Policy

1. Do not use fully qualified type references in Kotlin code bodies.
2. Prefer imports for all type references.
3. Resolve naming conflicts with import aliases first; use local `typealias` only when import aliasing is not sufficiently clear.
4. Keep aliases explicit and domain-prefixed for readability (for example `ModelXxx`, `DtoXxx`).
5. When a module enables Kotlin collection literals, prefer bracket collection literals over `listOf(...)` and `setOf(...)` where the active toolchain accepts the rewrite cleanly and behavior stays unchanged.
6. Keep explicit `listOf(...)` / `setOf(...)` only for documented carveouts such as compiler/toolchain failures, Java-interop limitations, or call sites where the literal form materially harms clarity.

## Return Value Safety Policy

1. Enable Kotlin's unused return value checker in `check` mode for KMP, JVM, and Android compilations.
2. Treat `RETURN_VALUE_NOT_USED` as an error so ignored marked results fail local and CI compilation.
3. Mark cohesive security-critical validation, parsing, conversion, crypto, and trust API scopes with `@MustUseReturnValues`.
4. Express intentional discards locally with `val _ = ...`; do not suppress the diagnostic broadly.
5. Keep `full` mode exploratory until its side-effect and third-party diagnostics can be adopted without noise.

## Documentation Trace Policy

1. If a BCV-covered published module API baseline changes (for example `<module>/api/*` deltas), update that module's `README.md` in the same change.
2. If public integration paths change (for example published module graph/adoption wiring, root/BOM dependency surface), update both `README.md` (root) and `docs/architecture.md` in the same change.
3. New or updated architecture/flow diagrams must use the maintained `docs/diagrams` catalog: reviewable semantic sources and layouts, generated responsive SVGs, and accessible text embeds. Follow `docs/diagrams/README.md`; run `docsDiagramsCheck` and visually review both widths and themes. Mermaid may be retained only as historical comparison evidence under `docs/experiments/`.
4. Keep module READMEs implementation-oriented: what it provides, when to use, correct usage patterns, system fit, pitfalls/limits, and status.
5. Every user-facing fenced block and Kotlin KDoc example must have a `doc-example` directive with one owner and verification level.
6. Edit source-, sample-, and configuration-owned examples at their declared source region, then run `./gradlew docsUpdate`; do not edit their rendered Markdown bodies.
7. Run `./gradlew docsCheck` for documentation-example or tooling changes. The generated `documentation/example-inventory.md` must stay current.

## Done Criteria

A change is done only when all apply:

1. Code and tests updated for impacted modules.
2. `tools/agent/quality-gate.sh` passes at required mode.
3. If validator/model rule semantics changed, `spec-notes/webauthn-l3-validation-map.md` is updated.
4. If core/security-critical modules changed, `docs/IMPLEMENTATION_STATUS.md`, `docs/ROADMAP.md`, or `docs/IMPLEMENTATION_TRACKER.md` is updated.
5. If a BCV-covered published API changed, matching `.api` baselines are intentionally updated via `apiDump` and validated via `apiCheck`.
6. If publishing, coordinates, or metadata changed, `publishToMavenLocal` has been run locally or the gap is called out explicitly.
7. Documentation trace policy is satisfied for impacted public API/integration surface (`README.md`, affected module READMEs, and `docs/architecture.md` when public integration paths change).
8. If CI/security posture changed, `SECURITY.md` and `docs/PUBLIC_LAUNCH_CHECKLIST.md` are updated in the same change.
9. If a temporary release execution-map doc is active for the current effort, keep it updated in the same change when scope/sequence decisions change.
10. If the Swift facade or bridge changed, strict Swift tests, Release library evolution, the public API baseline, semantic parity, and XCFramework checks pass.

## Quality Gate Contract

Use `tools/agent/quality-gate.sh`.

Parameters:

- `--mode fast|strict`
- `--scope changed|full`
- `--format human|json`
- `--block true|false`

Defaults:

- `mode=fast`
- `scope=changed`
- `format=human`
- `block=true`

## Required Workflow Defaults

- Pre-commit: advisory fast changed-scope gate.
- Pre-push: advisory strict changed-scope gate.
- PR CI: blocking authority for quality, compatibility, and release preflight.
- Maven Central publishing: manual workflow dispatch only.

## Branch and PR Naming Policy

1. Use lowercase, hyphenated branch names with a type prefix: `<type>/<short-kebab-summary>`.
2. Preferred branch types are `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `release`, and `security`.
3. Use the smallest accurate type: `feat` for user-visible capability, `fix` for bug or security corrections, `docs` for documentation-only work, `ci` for workflow changes, and `chore` only when no more specific type fits.
4. Optional issue IDs may follow the type when useful, for example `fix/1234-origin-validation` or `feat/passkey-registration-options`.
5. Do not include tool names, agent names, personal names, timestamps, or throwaway labels in branch names or PR titles.
6. PR titles should follow Conventional Commits style: `<type>(optional-scope): <imperative summary>`.
7. Match the PR title type to the dominant shipped change, and mention secondary cleanup in the PR body instead of overloading the title.
8. Keep PR summaries human-reviewable: concise, behavior-focused, and clear about public API, security, release, or documentation impact.

## Stop Conditions

Stop and ask before continuing when:

1. A required change conflicts with this steering file.
2. You need destructive git/file actions not explicitly requested.
3. Unknown policy would alter API compatibility or release semantics.
4. Live release publication, tag creation, or secret setup is required.

## Source Pointers

- Architecture: `docs/architecture.md`
- Dependency policy: `docs/dependency-decisions.md`
- Implementation status: `docs/IMPLEMENTATION_STATUS.md`
- Roadmap: `docs/ROADMAP.md`
- Tracker: `docs/IMPLEMENTATION_TRACKER.md`
- Validation mapping: `spec-notes/webauthn-l3-validation-map.md`
- Client-first execution: `docs/CLIENT_FIRST_EXECUTION.md`
- Client API benchmark notes: `docs/CLIENT_API_BENCHMARKS.md`
- Spec cache index: `spec-cache/README.md`
- CI baseline: `.github/workflows/ci.yml`
- Security policy: `SECURITY.md`
- Public launch checklist: `docs/PUBLIC_LAUNCH_CHECKLIST.md`
- Maven Central publishing guide: `docs/MAVEN_CENTRAL.md`
- Swift package guide: `swift/README.md`
- Swift compatibility contract: `swift/API_PARITY.md`
