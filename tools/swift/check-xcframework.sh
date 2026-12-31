#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
DEVELOPER_DIR="${DEVELOPER_DIR:-$(python3 "$repo_root/tools/swift/select_xcode.py")}"
export DEVELOPER_DIR
xcframework="${1:-$repo_root/client/webauthn-client-swift-bridge/build/XCFrameworks/release/WebAuthnBridge.xcframework}"
if [[ ! -d "$xcframework" ]]; then
  echo "Missing XCFramework: $xcframework" >&2
  exit 1
fi
xcframework="$(cd "$xcframework" && pwd)"
deployment_scan="$(mktemp -d "${TMPDIR:-/tmp}/webauthn-xcframework-minos.XXXXXX")"
trap 'rm -rf "$deployment_scan"' EXIT

python3 - "$xcframework/Info.plist" <<'PY'
import plistlib
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
with path.open("rb") as source:
    info = plistlib.load(source)
actual = {
    (
        item["LibraryIdentifier"],
        tuple(item["SupportedArchitectures"]),
        item["SupportedPlatform"],
        item.get("SupportedPlatformVariant"),
    )
    for item in info["AvailableLibraries"]
}
expected = {
    ("ios-arm64", ("arm64",), "ios", None),
    ("ios-arm64-simulator", ("arm64",), "ios", "simulator"),
}
if actual != expected or len(info["AvailableLibraries"]) != len(expected):
    raise SystemExit(f"Unexpected XCFramework slices: {actual}")
for item in info["AvailableLibraries"]:
    if (item["LibraryPath"] != "WebAuthnBridge.framework" or
            item["BinaryPath"] != "WebAuthnBridge.framework/WebAuthnBridge"):
        raise SystemExit(f"Unexpected framework path in {item['LibraryIdentifier']}")

expected_framework_infos = {
    path.parent / identifier / "WebAuthnBridge.framework" / "Info.plist"
    for identifier, _, _, _ in expected
}
actual_framework_infos = set(path.parent.glob("*/WebAuthnBridge.framework/Info.plist"))
if actual_framework_infos != expected_framework_infos:
    raise SystemExit("Missing or unexpected framework Info.plist")

for framework_info in sorted(actual_framework_infos):
    with framework_info.open("rb") as source:
        framework = plistlib.load(source)
    if framework.get("CFBundleIdentifier") != "dev.webauthn.swift.bridge":
        raise SystemExit(f"Unexpected framework bundle identifier: {framework_info}")
    version = framework.get("CFBundleShortVersionString", "")
    if re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) is None:
        raise SystemExit(f"Invalid framework bundle version {version!r}: {framework_info}")
PY

for slice in ios-arm64 ios-arm64-simulator; do
  framework="$xcframework/$slice/WebAuthnBridge.framework"
  binary="$framework/WebAuthnBridge"
  manifest="$framework/PrivacyInfo.xcprivacy"
  license="$framework/LICENSE"
  notices="$framework/THIRD_PARTY_NOTICES.txt"
  [[ -f "$binary" ]] || { echo "Missing framework binary: $binary" >&2; exit 1; }
  [[ -s "$license" ]] || { echo "Missing framework license: $license" >&2; exit 1; }
  [[ -s "$notices" ]] || { echo "Missing framework third-party notices: $notices" >&2; exit 1; }
  cmp -s "$repo_root/LICENSE" "$license" || {
    echo "Framework license does not match the repository license: $license" >&2
    exit 1
  }
  cmp -s "$repo_root/swift/THIRD_PARTY_NOTICES.txt" "$notices" || {
    echo "Framework third-party notices are stale: $notices" >&2
    exit 1
  }
  [[ "$(lipo -archs "$binary")" == "arm64" ]] || {
    echo "Unexpected architecture in $binary: $(lipo -archs "$binary")" >&2
    exit 1
  }
  file "$binary" | grep 'current ar archive' >/dev/null || {
    echo "Expected a static framework archive: $binary" >&2
    exit 1
  }
  python3 - "$binary" "$slice" <<'PY'
import re
import subprocess
import sys

binary, identifier = sys.argv[1:]
# Inspect each member in place, including archive members with duplicate filenames.
platform = {"ios-arm64": {"2", "IOS"}, "ios-arm64-simulator": {"7", "IOSSIMULATOR"}}[identifier]
headers = subprocess.check_output(["xcrun", "otool", "-l", binary], text=True)
objects = re.split(r"(?m)^.+\(.+\):$", headers)[1:]
if not objects:
    raise SystemExit(f"No Mach-O objects in {binary}")
for obj in objects:
    target = re.search(r"cmd LC_BUILD_VERSION\s+cmdsize \d+\s+platform (\w+)\s+minos ([\d.]+)", obj)
    if not target or target[1].upper() not in platform:
        raise SystemExit(f"Unexpected or missing build platform in {binary}")
    version = tuple(map(int, target[2].split(".")))
    if version + (0,) * (3 - len(version)) > (16, 0, 0):
        raise SystemExit(f"Object requires iOS {target[2]}, above package minimum: {binary}")
PY
  plutil -lint "$manifest" >/dev/null
  if grep -a -q '/Users/' "$binary"; then
    echo "Build-machine path found in release binary: $binary" >&2
    exit 1
  fi
  nm -u "$binary" > "$deployment_scan/symbols"
  if grep -E '(^|[[:space:]])(_mach_absolute_time|_stat|_fstat|_lstat|_statfs|_fstatfs|_getattrlist|_getattrlistbulk|_fgetattrlist|_CFPreferencesCopyAppValue|_OBJC_CLASS_[$]_NSUserDefaults)$' "$deployment_scan/symbols" >/dev/null; then
    echo "A reviewed required-reason API symbol appeared; inspect the complete Xcode privacy report and update PrivacyInfo.xcprivacy before release." >&2
    exit 1
  fi
done

python3 - "$xcframework" <<'PY'
import plistlib
import sys
from pathlib import Path

root = Path(sys.argv[1])
for manifest in root.glob("*/WebAuthnBridge.framework/PrivacyInfo.xcprivacy"):
    with manifest.open("rb") as source:
        data = plistlib.load(source)
    expected = {
        "NSPrivacyAccessedAPITypes": [],
        "NSPrivacyCollectedDataTypes": [],
        "NSPrivacyTracking": False,
        "NSPrivacyTrackingDomains": [],
    }
    if data != expected:
        raise SystemExit(f"Unexpected privacy manifest contents: {manifest}")
PY

while IFS= read -r -d '' interface; do
  if grep -n '/Users/' "$interface"; then
    echo "Build-machine path found in a Swift interface: $interface" >&2
    exit 1
  fi
done < <(find "$xcframework" -type f -name '*.swiftinterface' -print0)

swift_smoke="$deployment_scan/BridgeLinkSmoke.swift"
cat > "$swift_smoke" <<'SWIFT'
import UIKit
import WebAuthnBridge

@main
struct BridgeLinkSmoke {
    @MainActor static func main() async throws {
        let bridge = SwiftPasskeyBridge()
        try bridge.updatePresentationAnchor(window: nil)
        _ = try await bridge.capabilities()
        _ = try await bridge.createCredential(requestJson: "{}")
    }
}
SWIFT
for sdk in iphoneos iphonesimulator; do
  suffix=""
  if [[ "$sdk" == iphonesimulator ]]; then suffix="-simulator"; fi
  xcrun --sdk "$sdk" swiftc \
    -target "arm64-apple-ios16.0$suffix" \
    -sdk "$(xcrun --sdk "$sdk" --show-sdk-path)" \
    -F "$xcframework/ios-arm64$suffix" \
    -framework WebAuthnBridge \
    -parse-as-library \
    -o "$deployment_scan/BridgeLinkSmoke$suffix" \
    "$swift_smoke"
done

echo "XCFramework structure, declared metadata, selected required-reason symbols, path hygiene, and Swift import/link checks passed."
