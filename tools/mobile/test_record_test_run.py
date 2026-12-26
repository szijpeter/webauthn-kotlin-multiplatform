"""Exercise the evidence boundary with synthetic Gradle and XCTest reports."""
import json
import os
import runpy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree as ET


RECORDER = Path(__file__).with_name("record-test-run.py").resolve()
SUITE = "dev.webauthn.samples.composepasskey.android.MainActivitySmokeTest"


class TestRecorder(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(folder.name)
        self.outputs = Path("sample/compose-passkey-android/build/outputs")
        self.reports = self.outputs / "androidTest-results/connected/debug"
        self.reports.mkdir(parents=True)
        self.run = Path("run")
        self.run.mkdir()

    def record(self, platform="android", tests=None):
        args = [str(RECORDER), "--platform", platform, "--destination", "emulator-1234",
                "--out", "run/metadata.json", "--started-at", "50", "--status", "0"]
        with patch.object(sys, "argv", args), patch("platform.platform", return_value="host"), \
                patch("subprocess.check_output", return_value=json.dumps(tests)):
            runpy.run_path(str(RECORDER), run_name="__main__")

    def test_partial_suite_and_unrelated_outputs(self):
        case = "pendingPrfCanBeClearedOrSignedOut"
        xml = f"""<testsuite><properties><property name="device" value="emulator-1234"/></properties>
            <testcase classname="{SUITE}" name="{case}"><failure>private error</failure></testcase>
            <testcase classname="Other" name="unrelated"/><system-out>private log</system-out></testsuite>"""
        (self.reports / "TEST-main.xml").write_text(xml)
        (self.reports / "TEST-other.xml").write_text(xml.replace("1234", "5678"))
        old = self.reports / "TEST-stale.xml"
        old.write_text(xml)
        os.utime(old, (1, 1))
        images = self.outputs / "connected_android_test_additional_output/debugAndroidTest/connected/main/ui-failures"
        images.mkdir(parents=True)
        for name in [case, "unrelated"]:
            (images / f"{name}.png").write_bytes(b"fixture")

        with self.assertRaisesRegex(SystemExit, "complete showcase"):
            self.record()
        metadata = json.loads((self.run / "metadata.json").read_text())
        self.assertEqual(metadata["ui_test_results"], {case: False})
        self.assertEqual(len(metadata["missing_ui_tests"]), 10)
        self.assertEqual([f.name for f in (self.run / "ui-failures").iterdir()], [case + ".png"])
        reports = list(self.run.glob("*.xml"))
        self.assertEqual(len(reports), 1)
        self.assertEqual(len(ET.parse(reports[0]).findall("testcase")), 1)
        self.assertNotIn("private", reports[0].read_text())

    def test_one_passing_case_cannot_stand_in_for_the_suite(self):
        case = {"nodeType": "Test Case", "name": "testLaunchesAndOpensLogs()", "result": "Passed"}
        suite = {"name": "ShowcaseUITests", "children": [case]}
        target = {"nodeType": "UI test bundle", "children": [suite]}
        tests = {"testNodes": [{"children": [target]}]}
        with self.assertRaisesRegex(SystemExit, "complete showcase"):
            self.record("swift-ios", tests)
        suite["children"].append(dict(case, result="Skipped"))
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            self.record("compose-ios", tests)


if __name__ == "__main__":
    unittest.main()
