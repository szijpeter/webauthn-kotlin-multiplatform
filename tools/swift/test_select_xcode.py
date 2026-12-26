"""Runner aliases, local installations and numeric ordering for Xcode selection."""

import plistlib
import tempfile
import unittest
from pathlib import Path

from select_xcode import latest_developer_dir


class SelectXcodeTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.apps = Path(folder.name)

    def install(self, name, version):
        contents = self.apps / name / "Contents"
        binary = contents / "Developer/usr/bin/xcodebuild"
        binary.parent.mkdir(parents=True)
        binary.touch()
        with (contents / "Info.plist").open("wb") as info:
            plistlib.dump({"CFBundleShortVersionString": version}, info)

    def test_latest_is_numeric_and_can_be_newer_than_the_default(self):
        self.install("Xcode.app", "27.9")
        self.install("Xcode_27.10.app", "27.10")
        self.install("Xcode_27.10.1.app", "27.10.1")
        self.install("Xcode_28_beta.app", "28.0")
        self.assertEqual(latest_developer_dir(self.apps), self.apps / "Xcode_27.10.1.app/Contents/Developer")

    def test_only_a_stable_alias_qualifies_a_candidate(self):
        self.install("Xcode_28_Release_Candidate.app", "28.0")
        (self.apps / "Xcode.app").symlink_to(self.apps / "Xcode_28_Release_Candidate.app")
        with self.assertRaisesRegex(SystemExit, "No stable Xcode"):
            latest_developer_dir(self.apps)
        alias = self.apps / "Xcode_28.0.app"
        alias.symlink_to(self.apps / "Xcode_28_Release_Candidate.app")
        self.assertEqual(latest_developer_dir(self.apps), alias / "Contents/Developer")

    def test_newer_local_installation_and_incomplete_bundle(self):
        self.install("Xcode.app", "28.1")
        self.install("Xcode_28.app", "28.0")
        (self.apps / "Xcode_28.2.app").mkdir()
        self.assertEqual(latest_developer_dir(self.apps), self.apps / "Xcode.app/Contents/Developer")


if __name__ == "__main__":
    unittest.main()
