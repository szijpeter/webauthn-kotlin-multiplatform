# Public Launch Checklist

Use this checklist when moving from private to public operation.

## In-Repo Baseline

1. Security policy file exists and is current: `SECURITY.md`.
2. CI workflows use least-privilege `permissions`, explicit versioned action references, and
   `persist-credentials: false` on every checkout before repository code executes.
   - Central publication runs with read-only repository contents and no persisted Git credentials; a separate `publish-and-release`-only job requires `contents:write` solely to create the release tag from curated changelog notes.
   - Any privileged `pull_request_target` workflow loads executable code only from trusted, explicitly versioned references. Data-only configuration may come from the trusted default branch or the exact pull-request base commit, never the pull-request head; pull-request content is treated as API metadata only.
3. Dependency automation exists and is current: `.github/renovate.json`.
4. Local/sensitive files are ignored (`.env*`, `local.properties`, build outputs, IDE state).
5. Required quality and release-preflight gates pass:
   - `tools/agent/quality-gate.sh --mode fast --scope changed --block false`
   - `tools/agent/quality-gate.sh --mode strict --scope changed --block false`
   - `tools/agent/verify-harness-sync.sh`
   - `tools/agent/quality-gate.sh --mode strict --scope full --block true`
   - `./gradlew apiCheck --stacktrace`
   - `./gradlew docsDiagramsCheck --stacktrace` and visual review of both widths/themes in the documentation workflow artifact
   - `./gradlew publishToMavenLocal --stacktrace`
   - `bash tools/agent/check-published-consumer-smoke.sh`
6. Demo/sample runtime security defaults are explicit (sample backend attestation mode defaults to `STRICT`; relaxed `NONE` mode is opt-in only).
   - Password upgrades are disabled unless a disposable server password is configured. Check that explicit registration and assertions still reject a missing user presence flag.
7. If a temporary release execution-map doc is active, keep it current with scope/sequence changes.

## GitHub Repository Settings

1. Default branch is `main`.
2. Visibility is public.
3. Branch protections/rulesets require CI, dependency review, and release-preflight checks.
4. Enable security analysis features:
   - Dependency graph
   - Dependabot alerts
   - Dependabot security updates
   - Secret scanning
   - Secret scanning push protection
   - Code scanning (CodeQL for workflow files; Java/Kotlin scan can remain disabled while Kotlin `2.3.10` is unsupported upstream)
5. Ensure dependency review checks run on pull requests (`.github/workflows/dependency-review.yml`).
6. Ensure Renovate is active for Gradle and GitHub Actions updates.
7. Enable private vulnerability reporting.
8. Confirm GitHub Actions repository settings are least privilege.
9. Configure Maven Central and signing secrets before attempting a live publish.

## Post-Launch Verification

1. CI runs successfully on `main` pushes and pull requests.
2. Renovate creates update PRs for Gradle and GitHub Actions.
   Check [the dependency dashboard](https://github.com/szijpeter/webauthn-kotlin-multiplatform/issues/33) for failed KmmResult and Signum lookups. Revisit the temporary mirror rule once [Mend's Maven Central proxy](https://github.com/renovatebot/renovate/discussions/48599) is active for this repository.
3. `SECURITY.md` appears in repository security surfaces.
4. Maven Central artifacts resolve using the published coordinates and BOM.
5. No secret findings exist in baseline scans; if any are found, rotate credentials immediately and evaluate targeted history rewrite.
6. Delete any temporary release execution-map doc once that release effort is complete.

The [registration canary](../sample/backend-ktor/README.md#fido-server-registration-compatibility-canary)
must pass in CI. Keep its test routes disabled in ordinary deployments. Formal FIDO certification
requires separate evidence.

For native demo qualification, use a dedicated backend and stop it after the [controlled rejection check](../sample/backend-ktor/README.md#controlled-authentication-rejection).

Swift changes require the SDK matrix, public interface and parity checks, both arm64 slices and per-slice
metadata/privacy/license checks before merge. Physical-device qualification remains a separate
release requirement.
