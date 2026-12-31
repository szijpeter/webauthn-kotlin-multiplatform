#!/usr/bin/env python3
"""Write allowlisted fixture metadata; never dump environment or response bodies."""
import argparse
import json
import platform
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path


def output(*command):
    return subprocess.check_output(command, text=True).strip()


# The named journeys are the minimum coverage contract on each CI host.
ANDROID_SUITE = "dev.webauthn.samples.composepasskey.android.MainActivitySmokeTest"
ANDROID_TESTS = {
    "busyCeremonyDisablesAllActionsButKeepsDiagnosticsAvailable",
    "configurationExpansionSurvivesRecreation",
    "largeTextKeepsAuthenticationAndConfigurationReachable",
    "liveAppExposesAuthenticationAndDismissibleLogs",
    "longAndBidirectionalTextKeepSessionActionsReachable",
    "messageRemainsEditableAndSurvivesGalleryRecreation",
    "pendingPrfCanBeClearedOrSignedOut",
    "prfActionsFollowSessionAndCiphertextAvailability",
    "registeredUserCanSignInWithoutAnotherRegistration",
    "restoreRequiresVerifiedSessionAndDoesNotTrapSignOut",
    "terminalFailuresAllowRetry",
}
IOS_TESTS = {
    "testBusyAndTerminalStatesKeepCorrectActionsAvailable()",
    "testLargeTypeAllowsScrollingToConfigurationAndActions()",
    "testLaunchesAndOpensLogs()",
    "testLongAndBidirectionalTextKeepSessionActionsReachable()",
    "testPendingPRFCanBeClearedOrSignedOut()",
    "testPRFControlsFollowSessionAndCiphertext()",
}


def record(cases, name, passed):
    if name in cases:
        raise ValueError(f"Duplicate showcase result for {name}")
    cases[name] = passed


def android_cases(run, started, serial):
    outputs = Path("sample/compose-passkey-android/build/outputs")
    reports = outputs / "androidTest-results/connected/debug"
    captures = outputs / "connected_android_test_additional_output/debugAndroidTest/connected"
    cases = {}
    for report in reports.glob("TEST-*.xml"):
        if report.stat().st_mtime < started:
            continue
        for suite in ET.parse(report).iter("testsuite"):
            device = suite.find("./properties/property[@name='device']")
            if device is None or device.get("value") != serial:
                continue
            for case in suite.findall("testcase"):
                name = case.get("name")
                if case.get("classname") != ANDROID_SUITE or name not in ANDROID_TESTS:
                    continue
                passed = not any(child.tag in ("failure", "error", "skipped") for child in case)
                record(cases, name, passed)
                # AGP uses TEST-<device>.xml and a matching <device> output directory.
                image = captures / report.stem.removeprefix("TEST-") / "ui-failures" / f"{name}.png"
                if not passed and image.is_file() and not image.is_symlink() and image.stat().st_mtime >= started:
                    (run / "ui-failures").mkdir(exist_ok=True)
                    shutil.copyfile(image, run / "ui-failures" / image.name)

    # Render a result-only report. Raw Gradle XML can contain logs and other test suites.
    if cases:
        report = ET.Element("testsuite", name=ANDROID_SUITE, tests=str(len(cases)),
                            failures=str(len(cases) - sum(cases.values())))
        for name, passed in cases.items():
            case = ET.SubElement(report, "testcase", classname=ANDROID_SUITE, name=name)
            if not passed:
                ET.SubElement(case, "failure", message="Showcase case did not pass")
        ET.ElementTree(report).write(run / "TEST-MainActivitySmokeTest.xml", encoding="utf-8", xml_declaration=True)
    return cases


def ios_cases(run, failed):
    bundle = run / "Debug.xcresult"
    results = json.loads(output("xcrun", "xcresulttool", "get", "test-results", "tests", "--path", str(bundle)))
    # Raw bundles can contain automatic screen recordings, even with verbose diagnostics off.
    if failed:
        output("xcrun", "xcresulttool", "export", "attachments", "--path", str(bundle),
               "--output-path", str(run / "ui-failures"), "--filter", "showcase-failure*.png")
    cases = {}
    for plan in results["testNodes"]:
        for target in plan.get("children", []):
            if target.get("nodeType") != "UI test bundle":
                continue
            for suite in target.get("children", []):
                if suite.get("name") == "ShowcaseUITests":
                    for case in suite.get("children", []):
                        if case.get("nodeType") == "Test Case" and case.get("name") in IOS_TESTS:
                            record(cases, case["name"], case.get("result") == "Passed")
    return cases


parser = argparse.ArgumentParser()
parser.add_argument("--out", required=True)
parser.add_argument("--platform", required=True, choices=["android", "compose-ios", "swift-ios"])
parser.add_argument("--destination", required=True)
parser.add_argument("--status", type=int, required=True)
parser.add_argument("--started-at", type=float, required=True)
args = parser.parse_args()
metadata = {
    "schema_version": 1,
    "revision": output("git", "rev-parse", "HEAD"),
    "working_tree_dirty": bool(output("git", "status", "--porcelain")),
    "platform": args.platform,
    "destination": args.destination,
    "configuration": "Debug",
    "scenario": "showcase smoke suite",
    "evidence_kind": "deterministic fixture",
    "expected_result": "all selected tests pass",
    "test_exit_status": args.status,
    "host_os": platform.platform(),
    "provider_evidence": False,
}
metadata["duration_seconds"] = round(time.time() - args.started_at, 2)
try:
    if args.platform == "android":
        metadata["device_os"] = output("adb", "-s", args.destination, "shell", "getprop", "ro.build.version.release")
        metadata["device_sdk"] = output("adb", "-s", args.destination, "shell", "getprop", "ro.build.version.sdk")
        metadata["device_model"] = output("adb", "-s", args.destination, "shell", "getprop", "ro.product.model")
    else:
        metadata["xcode"] = output("xcodebuild", "-version")
        metadata["simulator_sdk"] = output("xcrun", "--sdk", "iphonesimulator", "--show-sdk-version")
        devices = json.loads(output("xcrun", "simctl", "list", "devices", "available", "-j"))["devices"]
        for runtime, entries in devices.items():
            for device in entries:
                if device["udid"] == args.destination:
                    metadata["device_os"] = runtime
                    metadata["device_model"] = device["name"]
except (subprocess.CalledProcessError, OSError, ValueError, KeyError):
    metadata["device_metadata_unavailable"] = True
run = Path(args.out).parent
try:
    if args.platform == "android":
        cases = android_cases(run, args.started_at, args.destination)
        expected = ANDROID_TESTS
    else:
        cases = ios_cases(run, args.status != 0)
        expected = IOS_TESTS
    metadata["missing_ui_tests"] = sorted(expected - cases.keys())
    metadata["ui_tests"] = len(cases)
    metadata["ui_tests_passed"] = sum(cases.values())
    metadata["ui_test_results"] = cases
finally:
    Path(args.out).write_text(json.dumps(metadata, indent=2) + "\n")
if args.status == 0 and (metadata["missing_ui_tests"] or not all(cases.values())):
    raise SystemExit("Expected the complete showcase suite to pass. See metadata.json for missing or failed cases.")
