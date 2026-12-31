"""Select the newest stable Xcode installation without changing xcode-select."""

from __future__ import annotations

import os
import plistlib
import re
import subprocess
import sys
from pathlib import Path


def latest_developer_dir(applications: Path) -> Path:
    candidates = {}
    for app in sorted(applications.glob("Xcode*.app")):
        # GitHub exposes stable numeric aliases, even when the final build shipped as an RC.
        name = app.resolve().name if app.name == "Xcode.app" else app.name
        if not re.fullmatch(r"Xcode(?:_[0-9]+(?:\.[0-9]+)*)?\.app", name):
            continue
        developer = app / "Contents/Developer"
        if not (developer / "usr/bin/xcodebuild").is_file():
            continue
        with (app / "Contents/Info.plist").open("rb") as info:
            version = plistlib.load(info)["CFBundleShortVersionString"]
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+)*", version):
            candidates[tuple(map(int, version.split(".")))] = developer
    if not candidates:
        raise SystemExit(f"No stable Xcode found in {applications}")
    return candidates[max(candidates)]


if __name__ == "__main__":
    developer = str(latest_developer_dir(Path("/Applications")))
    subprocess.run(
        ["xcodebuild", "-version"], env={**os.environ, "DEVELOPER_DIR": developer},
        stdout=sys.stderr, check=True,
    )
    if os.environ.get("GITHUB_ENV"):
        with Path(os.environ["GITHUB_ENV"]).open("a") as output:
            print(f"DEVELOPER_DIR={developer}", file=output)
    print(developer)
