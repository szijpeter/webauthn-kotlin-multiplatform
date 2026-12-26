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
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
DEVELOPER_DIR="${DEVELOPER_DIR:-$(python3 "$repo_root/tools/swift/select_xcode.py")}"
export DEVELOPER_DIR
consumer="$repo_root/tools/swift/check-package-consumer.sh"
if [[ $# -eq 1 ]]; then
  exec "$consumer" --release "$version"
fi

python3 "$repo_root/tools/swift/release_version.py" "$version"
temporary="$(mktemp -d "${TMPDIR:-/tmp}/webauthn-swift-consumer.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT
# Compile an isolated copy, substituting only the location of the prepared binary.
package="$temporary/WebAuthn"
mkdir -p "$package/swift"
archive="WebAuthnBridge.xcframework.zip"
checksum="$(swift package compute-checksum "$2/$archive")"
if [[ "$checksum" != "$(cat "$2/$archive.sha256")" ]]; then
  echo "Prepared Swift archive checksum mismatch." >&2
  exit 1
fi
"$repo_root/tools/swift/render-release-package.sh" "$version" "$checksum" "$temporary/expected.swift"
if ! cmp -s "$temporary/expected.swift" "$2/Package.swift"; then
  echo "Prepared Package.swift does not match the expected release manifest." >&2
  exit 1
fi
echo "Checking consumers against the verified release ZIP for $version."
cp "$2/$archive" "$package/"
cp -R "$repo_root/swift/Sources" "$repo_root/swift/Tests" "$package/swift/"
sed -e '/^            url: /d' \
    -e "s|^            checksum: .*|            path: \"$archive\"|" \
    "$2/Package.swift" > "$package/Package.swift"
"$consumer" --local "$package"
