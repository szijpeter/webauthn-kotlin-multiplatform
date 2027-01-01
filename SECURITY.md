# Security Policy

## Supported Versions

This project is currently pre-1.0 and evolves quickly. Security fixes are applied on a best-effort basis to:

- the latest commit on `main`
- the most recent release tag, when available

Older commits and snapshots are generally unsupported.

## Reporting a Vulnerability

Use GitHub private vulnerability reporting for this repository:

1. Open the repository Security tab.
2. Choose "Report a vulnerability".
3. Submit a private report with impact, reproduction steps, and any proof of concept.

Please do not open public issues for suspected vulnerabilities.

## Disclosure Process

- Initial maintainer response target: within 3 business days.
- Triage and severity assessment target: within 7 business days.
- Fix timeline depends on severity and scope; critical issues are prioritized first.
- After remediation, disclosure details are coordinated through GitHub Security Advisories.

## Scope Notes

When reporting, include affected module(s), threat model assumptions, and whether behavior conflicts with WebAuthn/RFC requirements. This helps triage quickly for security-sensitive validation and attestation paths.

## Automated Security Checks

- CodeQL runs on GitHub Actions workflow files (`language: actions`).
- Java/Kotlin CodeQL scanning is temporarily disabled while the current CodeQL CLI toolchain does not support Kotlin `2.3.10`.
- Dependency risk is enforced on pull requests via `actions/dependency-review-action`.
- CI checkout steps disable persisted Git credentials before Gradle executes repository code.
- The [Diff Breakdown event policy](docs/ai/WORKFLOWS.md#diff-breakdown-workflow) targets only `.github/workflows/diff-breakdown.yml` and allows `pull_request_target` and `workflow_dispatch`. The workflow pins the action to a full commit SHA and reads configuration from the exact pull-request base commit. It uses only GitHub API metadata from the pull request and never checks out or executes the head. Its permissions are `contents: read` and `pull-requests: write`.
- Renovate manages dependency and GitHub Actions updates. To work around [Maven Central rate limits](https://github.com/szijpeter/webauthn-kotlin-multiplatform/issues/33), it temporarily checks Google's Maven Central mirror for the four KmmResult and Signum modules listed in [the Renovate configuration](.github/renovate.json). Gradle still resolves dependencies from the repositories in [settings.gradle.kts](settings.gradle.kts).
- The sample backend defaults to strict attestation verification; use `WEBAUTHN_SAMPLE_ATTESTATION=NONE` only as an explicit local-development override.
- Maven Central publication is a manual workflow and requires signing plus Central Portal credentials.
- The Central publishing job runs with read-only repository contents and disables persisted Git credentials before executing Gradle. A separate `publish-and-release`-only job receives `contents:write` solely to create the matching GitHub release tag from curated changelog notes.
