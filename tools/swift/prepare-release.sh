#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: $0 <version> <output-directory>" >&2
  exit 2
fi
if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "Swift release artifacts must be prepared on macOS." >&2
  exit 1
fi

version="$1"
output_dir="$2"
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
DEVELOPER_DIR="${DEVELOPER_DIR:-$(python3 "$repo_root/tools/swift/select_xcode.py")}"
export DEVELOPER_DIR
python3 "$repo_root/tools/swift/release_version.py" "$version"
source_xcframework="$repo_root/client/webauthn-client-swift-bridge/build/XCFrameworks/release/WebAuthnBridge.xcframework"
temporary="$(mktemp -d "${TMPDIR:-/tmp}/webauthn-swift-release.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT

"$repo_root/gradlew" -p "$repo_root" \
  :client:webauthn-client-swift-bridge:assembleWebAuthnBridgeReleaseXCFramework \
  -PVERSION_NAME="$version" \
  --stacktrace
"$repo_root/tools/swift/check-xcframework.sh" "$source_xcframework"

mkdir -p "$output_dir"
artifact="$temporary/WebAuthnBridge.xcframework"
ditto --norsrc --noextattr --noqtn --noacl "$source_xcframework" "$artifact"
find "$artifact" -type f -name '*.swiftsourceinfo' -delete
for binary in "$artifact"/*/WebAuthnBridge.framework/WebAuthnBridge; do
  xcrun strip -S "$binary"
done
"$repo_root/tools/swift/check-xcframework.sh" "$artifact"

archive="$output_dir/WebAuthnBridge.xcframework.zip"
ditto --norsrc --noextattr --noqtn --noacl -c -k --keepParent "$artifact" "$archive"
unzip -tq "$archive" >/dev/null
if unzip -Z1 "$archive" | grep -E '(^|/)(__MACOSX|\.DS_Store|\._)' >/dev/null; then
  echo "Release archive contains macOS metadata sidecars." >&2
  exit 1
fi
python3 - "$archive" "$version" <<'PY'
import plistlib
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1]) as archive:
    for platform in ("ios-arm64", "ios-arm64-simulator"):
        path = f"WebAuthnBridge.xcframework/{platform}/WebAuthnBridge.framework/Info.plist"
        if plistlib.loads(archive.read(path))["CFBundleShortVersionString"] != sys.argv[2].split("-")[0]:
            raise SystemExit(f"Incorrect release version in {path}")
PY
checksum="$(swift package compute-checksum "$archive")"
printf '%s\n' "$checksum" > "$output_dir/WebAuthnBridge.xcframework.zip.sha256"
"$repo_root/tools/swift/render-release-package.sh" \
  "$version" \
  "$checksum" \
  "$output_dir/Package.swift"
manifest_validation_root="$temporary/ManifestValidation"
mkdir -p "$manifest_validation_root"
cp "$output_dir/Package.swift" "$manifest_validation_root/Package.swift"
ln -s "$repo_root/swift" "$manifest_validation_root/swift"
python3 "$repo_root/tools/swift/check-package-layout.py" \
  "$repo_root" "$manifest_validation_root" "$version" "$checksum"

echo "Prepared Swift release artifact and manifest for v$version."
