#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Swift CI checks require macOS." >&2
  exit 1
fi

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
DEVELOPER_DIR="${DEVELOPER_DIR:-$(python3 "$repo_root/tools/swift/select_xcode.py")}"
export DEVELOPER_DIR
temporary="$(mktemp -d "${TMPDIR:-/tmp}/webauthn-swift-ci.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT
derived_data="${WEBAUTHN_SWIFT_DERIVED_DATA:-$temporary/DerivedData}"
results_root="${WEBAUTHN_SWIFT_RESULTS_DIR:-$repo_root/build/mobile-ui/swift}"
mkdir -p "$results_root"
results_run="$(mktemp -d "$results_root/run.XXXXXX")"

"$repo_root/gradlew" -p "$repo_root" \
  :client:webauthn-client-prf-crypto:jvmTest \
  :client:webauthn-client-swift-bridge:iosSimulatorArm64Test \
  :client:webauthn-client-swift-bridge:assembleWebAuthnBridgeReleaseXCFramework \
  --stacktrace
"$repo_root/tools/swift/check-xcframework.sh"
"$repo_root/tools/swift/check-xcodegen.sh"
python3 "$repo_root/tools/swift/test_check_parity.py"
python3 "$repo_root/tools/swift/test_check_client_parity.py"
python3 "$repo_root/tools/swift/test_check_package_layout.py"
python3 "$repo_root/tools/swift/test_select_xcode.py"
python3 "$repo_root/tools/swift/test_reconcile_release.py"
"$repo_root/tools/swift/check-parity.py"
"$repo_root/tools/swift/check-client-parity.py"
"$repo_root/tools/swift/check-package-consumer.sh" --local "$repo_root"
version="$(sed -n 's/^VERSION_NAME=//p' "$repo_root/gradle.properties")"
version="${version%-SNAPSHOT}"
"$repo_root/tools/swift/prepare-release.sh" "$version" "$temporary/release"
"$repo_root/tools/swift/check-release-consumer.sh" "$version" "$temporary/release"

simulator_id="${WEBAUTHN_SWIFT_SIMULATOR_ID:-${WEBAUTHN_IOS_TEST_SIMULATOR:-$(python3 "$repo_root/tools/mobile/select-ios-simulator.py")}}"

common_arguments=(
  -quiet
  -project "$repo_root/sample/swift-passkey/WebAuthnSwiftDemo.xcodeproj"
  -scheme WebAuthnSwiftDemo
  -destination "platform=iOS Simulator,id=$simulator_id"
  -derivedDataPath "$derived_data"
  -collect-test-diagnostics never
  ARCHS=arm64
  VALID_ARCHS=arm64
  EXCLUDED_ARCHS=x86_64
  ONLY_ACTIVE_ARCH=YES
  CODE_SIGNING_ALLOWED=YES CODE_SIGN_IDENTITY=- CODE_SIGNING_REQUIRED=NO
  SWIFT_TREAT_WARNINGS_AS_ERRORS=YES
  GCC_TREAT_WARNINGS_AS_ERRORS=YES
)

(
  cd "$repo_root"
  started_at="$(python3 -c 'import time; print(time.time())')"
  test_status=0
  xcodebuild "${common_arguments[@]}" -configuration Debug -resultBundlePath "$results_run/Debug.xcresult" test || test_status=$?
  python3 "$repo_root/tools/mobile/record-test-run.py" \
    --out "$results_run/metadata.json" --platform swift-ios \
    --destination "$simulator_id" --status "$test_status" --started-at "$started_at" || {
      if [[ "$test_status" == 0 ]]; then exit 1; fi
    }
  if [[ "$test_status" != 0 ]]; then exit "$test_status"; fi
  "$repo_root/tools/swift/check-sample-app.sh" \
    "$derived_data/Build/Products/Debug-iphonesimulator/WebAuthnSwiftDemo.app"
  xcodebuild \
    "${common_arguments[@]}" \
    -configuration Release \
    BUILD_LIBRARY_FOR_DISTRIBUTION=YES \
    build
)
python3 "$repo_root/tools/swift/check_doc_examples.py" "$derived_data"
"$repo_root/tools/swift/check-api.sh" "$derived_data"

echo "Swift bridge, package/sample tests, consumers, Release build, API, parity, and XcodeGen checks passed."
