#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "Usage: $0 <version> [prepared-release-directory]" >&2
  exit 2
fi
if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "The external Swift release smoke check requires macOS." >&2
  exit 1
fi

version="$1"
python3 "$(dirname "$0")/release_version.py" "$version"
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
actual_xcode_version="$(xcodebuild -version | awk 'NR == 1 { print $2 }')"
expected_xcode_version="${WEBAUTHN_EXPECTED_XCODE_VERSION:-26.6}"
if [[ $# -eq 2 && -z "${WEBAUTHN_EXPECTED_XCODE_VERSION:-}" ]]; then
  expected_xcode_version="$actual_xcode_version"
fi
if [[ "$actual_xcode_version" != "$expected_xcode_version" ]]; then
  echo "Expected Xcode $expected_xcode_version, found $actual_xcode_version." >&2
  exit 1
fi

temporary="$(mktemp -d "${TMPDIR:-/tmp}/webauthn-swift-consumer.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT
mkdir -p "$temporary/Sources"
if [[ $# -eq 2 ]]; then
  # Compile an isolated copy, substituting only the location of the prepared binary.
  package="$temporary/WebAuthn"
  mkdir -p "$package/swift"
  archive="WebAuthnBridge.xcframework.zip"
  checksum="$(swift package compute-checksum "$2/$archive")"
  test "$checksum" = "$(cat "$2/$archive.sha256")"
  "$repo_root/tools/swift/render-release-package.sh" "$version" "$checksum" "$temporary/expected.swift"
  cmp "$temporary/expected.swift" "$2/Package.swift"
  cp "$2/$archive" "$package/"
  cp -R "$repo_root/swift/Sources" "$repo_root/swift/Tests" "$package/swift/"
  sed -e '/^            url: /d' \
      -e "s|^            checksum: .*|            path: \"$archive\"|" \
      "$2/Package.swift" > "$package/Package.swift"
  package_spec="path: WebAuthn"
else
  package_spec="url: https://github.com/szijpeter/webauthn-kotlin-multiplatform.git
    exactVersion: \"$version\""
fi
cat > "$temporary/project.yml" <<EOF
name: SwiftReleaseConsumer
options:
  deploymentTarget:
    iOS: "16.0"
packages:
  WebAuthn:
    $package_spec
targets:
  SwiftReleaseConsumer:
    type: framework
    platform: iOS
    sources: [Sources]
    dependencies:
      - package: WebAuthn
        product: WebAuthn
      - package: WebAuthn
        product: WebAuthnFlow
    settings:
      base:
        SWIFT_VERSION: "6.0"
        CODE_SIGNING_ALLOWED: NO
EOF
cat > "$temporary/Sources/Consumer.swift" <<'EOF'
import Foundation
import WebAuthn
import WebAuthnFlow

@MainActor
public func makePasskeyClient() -> PasskeyClient {
    PasskeyClient(presentationAnchorProvider: { nil })
}

@MainActor
public func makePasskeyFlow(client: any PasskeyClientProtocol) -> PasskeyFlow {
    PasskeyFlow(client: client)
}
EOF

expected_xcodegen_version="$(tr -d '[:space:]' < "$repo_root/sample/swift-passkey/.xcodegen-version")"
actual_xcodegen_version="$(xcodegen --version | awk '{ print $2 }')"
if [[ "$actual_xcodegen_version" != "$expected_xcodegen_version" ]]; then
  echo "Expected XcodeGen $expected_xcodegen_version, found $actual_xcodegen_version." >&2
  exit 1
fi
xcodegen generate --spec "$temporary/project.yml" --project "$temporary" --quiet
xcodebuild \
  -quiet \
  -project "$temporary/SwiftReleaseConsumer.xcodeproj" \
  -scheme SwiftReleaseConsumer \
  -configuration Release \
  -destination 'generic/platform=iOS Simulator' \
  -derivedDataPath "$temporary/DerivedData" \
  ARCHS=arm64 \
  VALID_ARCHS=arm64 \
  EXCLUDED_ARCHS=x86_64 \
  CODE_SIGNING_ALLOWED=NO \
  SWIFT_TREAT_WARNINGS_AS_ERRORS=YES \
  build

echo "Clean external iOS consumer resolved and compiled WebAuthn and WebAuthnFlow $version."
