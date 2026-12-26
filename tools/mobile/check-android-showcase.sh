#!/usr/bin/env bash
set -euo pipefail
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$repo_root"
serial="${WEBAUTHN_ANDROID_TEST_SERIAL:-}"
if [[ -z "$serial" ]]; then
  serial="$(adb devices | python3 -c '
import sys
serials = [line.split()[0] for line in sys.stdin if line.startswith("emulator-") and line.split()[1] == "device"]
if len(serials) != 1:
    raise SystemExit("Select exactly one emulator with WEBAUTHN_ANDROID_TEST_SERIAL")
print(serials[0])
')"
fi
if [[ ! "$serial" =~ ^emulator-[0-9]+$ ]]; then
  echo "This fixture driver requires an emulator; physical-provider tests are separate." >&2
  exit 2
fi
export ANDROID_SERIAL="$serial"
results="$repo_root/build/mobile-ui/android"
mkdir -p "$results"
run="$(mktemp -d "$results/run.XXXXXX")"
started_at="$(python3 -c 'import time; print(time.time())')"
test_status=0
./gradlew :sample:compose-passkey-android:connectedDebugAndroidTest --stacktrace | tee "$run/test.log" || test_status=$?
python3 tools/mobile/record-test-run.py --out "$run/metadata.json" --platform android \
  --destination "$serial" --status "$test_status" --started-at "$started_at" || {
    if [[ "$test_status" == 0 ]]; then exit 1; fi
  }
exit "$test_status"
