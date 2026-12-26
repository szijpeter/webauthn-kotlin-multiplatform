#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 --local <package-path> | --release <released-version>" >&2
}

if [[ $# -ne 2 ]]; then
  usage
  exit 2
fi
if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "The external Swift package consumer check requires macOS." >&2
  exit 1
fi

mode="$1"
value="$2"
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
DEVELOPER_DIR="${DEVELOPER_DIR:-$(python3 "$repo_root/tools/swift/select_xcode.py")}"
export DEVELOPER_DIR
case "$mode" in
  --local)
    package_path="$(cd "$value" && pwd)"
    package_path_json="$(python3 -c 'import json, sys; print(json.dumps(sys.argv[1]))' "$package_path")"
    package_reference="    path: $package_path_json"
    consumer_label="local package"
    ;;
  --release)
    version="$value"
    python3 "$repo_root/tools/swift/release_version.py" "$version"
    package_reference="    url: https://github.com/szijpeter/webauthn-kotlin-multiplatform.git
    exactVersion: \"$version\""
    consumer_label="released package $version"
    ;;
  *)
    usage
    exit 2
    ;;
esac

temporary="$(mktemp -d "${TMPDIR:-/tmp}/webauthn-swift-consumer.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT
mkdir -p "$temporary/Sources/BaseConsumer" "$temporary/Sources/FlowConsumer"
cat > "$temporary/project.yml" <<EOF
name: SwiftPackageConsumers
options:
  deploymentTarget:
    iOS: "16.0"
packages:
  WebAuthn:
$package_reference
targets:
  BaseConsumer:
    type: framework
    platform: iOS
    sources: [Sources/BaseConsumer]
    dependencies:
      - package: WebAuthn
        product: WebAuthn
    settings:
      base:
        SWIFT_VERSION: "6.0"
        CODE_SIGNING_ALLOWED: NO
  FlowConsumer:
    type: framework
    platform: iOS
    sources: [Sources/FlowConsumer]
    dependencies:
      - package: WebAuthn
        product: WebAuthn
      - package: WebAuthn
        product: WebAuthnFlow
    settings:
      base:
        SWIFT_VERSION: "6.0"
        CODE_SIGNING_ALLOWED: NO
schemes:
  BaseConsumer:
    build:
      targets:
        BaseConsumer: all
  FlowConsumer:
    build:
      targets:
        FlowConsumer: all
EOF
cat > "$temporary/Sources/BaseConsumer/Consumer.swift" <<'EOF'
import UIKit
import WebAuthn

#if canImport(WebAuthnFlow)
#error("The base product must not expose WebAuthnFlow")
#endif

/// UIKit consumer that requires only the base package product.
@MainActor
public final class UIKitPasskeyOwner {
    public let client: PasskeyClient

    public init(window: UIWindow) {
        client = PasskeyClient(presentationAnchorProvider: { [weak window] in window })
    }
}
EOF
cat > "$temporary/Sources/FlowConsumer/Consumer.swift" <<'EOF'
import SwiftUI
import WebAuthn
import WebAuthnFlow

/// SwiftUI consumer that explicitly opts into the ceremony-flow product.
@MainActor
public struct PasskeyFlowConsumerView: View {
    private let flow: PasskeyFlow

    public init(client: any PasskeyClientProtocol) {
        flow = PasskeyFlow(client: client)
    }

    public var body: some View {
        Text("Passkey flow ready")
    }
}
EOF

expected_xcodegen_version="$(tr -d '[:space:]' < "$repo_root/sample/swift-passkey/.xcodegen-version")"
actual_xcodegen_version="$(xcodegen --version | awk '{ print $2 }')"
if [[ "$actual_xcodegen_version" != "$expected_xcodegen_version" ]]; then
  echo "Expected XcodeGen $expected_xcodegen_version, found $actual_xcodegen_version." >&2
  exit 1
fi
xcodegen generate --spec "$temporary/project.yml" --project "$temporary" --quiet

# Separate build products prevent the flow target from masking a missing dependency.
for scheme in BaseConsumer FlowConsumer; do
  xcodebuild \
    -quiet \
    -project "$temporary/SwiftPackageConsumers.xcodeproj" \
    -scheme "$scheme" \
    -configuration Release \
    -destination 'generic/platform=iOS Simulator' \
    -derivedDataPath "$temporary/$scheme" \
    ARCHS=arm64 \
    VALID_ARCHS=arm64 \
    EXCLUDED_ARCHS=x86_64 \
    CODE_SIGNING_ALLOWED=NO \
    SWIFT_TREAT_WARNINGS_AS_ERRORS=YES \
    GCC_TREAT_WARNINGS_AS_ERRORS=YES \
    build
  echo "$scheme compiled the $consumer_label in Release."
done
