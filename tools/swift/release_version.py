"""One version policy for the Swift archive, tag, workflow and consumer."""

import re
import sys

NUMBER = r"(?:0|[1-9][0-9]*)"
IDENTIFIER = rf"(?:{NUMBER}|[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION = re.compile(rf"{NUMBER}\.{NUMBER}\.{NUMBER}(?:-{IDENTIFIER}(?:\.{IDENTIFIER})*)?")


def valid_version(value: object, mode: str = "publish-and-release") -> bool:
    return (
        mode in ("publish-only", "publish-and-release", "finalize-release")
        and isinstance(value, str)
        and VERSION.fullmatch(value) is not None
        and (mode == "publish-only" or "SNAPSHOT" not in value.upper())
    )


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or not valid_version(*sys.argv[1:]):
        sys.exit("Expected a valid release version. Snapshots require publish-only.")
