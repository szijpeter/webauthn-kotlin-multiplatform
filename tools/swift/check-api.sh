#!/usr/bin/env bash
set -euo pipefail

usage() {
  echo "Usage: $0 [--update] <derived-data-path>" >&2
}

mode="check"
if [[ "${1:-}" == "--update" ]]; then
  mode="update"
  shift
fi
if [[ $# -ne 1 ]]; then
  usage
  exit 2
fi

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
derived_data="$1"
temporary="$(mktemp -d "${TMPDIR:-/tmp}/webauthn-swift-api.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT
for module in WebAuthn WebAuthnFlow; do
  baseline="$repo_root/swift/api/$module.swiftinterface"
  interface="$derived_data/Build/Products/Release-iphonesimulator/$module.swiftmodule/arm64-apple-ios-simulator.swiftinterface"
  if [[ ! -s "$interface" ]]; then
    echo "No arm64 $module.swiftinterface found under $derived_data" >&2
    exit 1
  fi

  normalized="$temporary/$module.swiftinterface"
  python3 - "$interface" > "$normalized" <<'PY'
import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text()
text = re.sub(r"^// swift-(?:interface-format-version|compiler-version|module-flags(?:-ignorable)?):.*\n", "", text, flags=re.M)
# Swift 6.4 qualifies module names with ::, including the module of a nested typealias.
text = text.replace("WebAuthn::PasskeyClient.WebAuthn::", "WebAuthn::PasskeyClient.")
text = re.sub(r"\b(WebAuthn|WebAuthnFlow|Foundation|Swift|UIKit|_Concurrency)::", r"\1.", text)
# Only the compiler-synthesized actor executor lost this redundant availability annotation.
text = text.replace(
    '  @available(iOS 13.0, tvOS 13.0, watchOS 6.0, macOS 10.15, *)\n'
    '  @_semantics("defaultActor") nonisolated final public var unownedExecutor:',
    '  @_semantics("defaultActor") nonisolated final public var unownedExecutor:',
)
sys.stdout.write(text)
PY

  if grep -E -n '/Users/|WebAuthnBridge' "$normalized"; then
    echo "The public Swift API contains a build-machine path or generated bridge type." >&2
    exit 1
  fi

  if [[ "$mode" == "update" ]]; then
    cp "$normalized" "$baseline"
    echo "Updated ${baseline#"$repo_root/"}."
    continue
  fi

  if [[ ! -f "$baseline" ]]; then
    echo "Missing Swift API baseline: ${baseline#"$repo_root/"}" >&2
    echo "Run $0 --update <derived-data-path> after reviewing the public API." >&2
    exit 1
  fi
  if ! diff -u "$baseline" "$normalized"; then
    echo "$module Swift public API drift detected. Review compatibility before updating the baseline." >&2
    exit 1
  fi
done
echo "Swift public API baselines match."
