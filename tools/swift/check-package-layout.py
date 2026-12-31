#!/usr/bin/env python3
"""Validate the supported Swift package product and target topology."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


class PackageLayoutError(RuntimeError):
    """Raised when a Swift package no longer has the reviewed modular shape."""


BRIDGE_PATH = "client/webauthn-client-swift-bridge/build/XCFrameworks/release/WebAuthnBridge.xcframework"
RELEASES = "https://github.com/szijpeter/webauthn-kotlin-multiplatform/releases/download"
PRODUCTS = {"WebAuthn", "WebAuthnFlow"}
# Kind, source path and unconditional direct dependencies in each manifest.
TARGETS = {
    "WebAuthnBridge": ("binary", None, []),
    "WebAuthn": ("regular", "swift/Sources/WebAuthn", ["WebAuthnBridge"]),
    "WebAuthnFlow": ("regular", "swift/Sources/WebAuthnFlow", ["WebAuthn"]),
    "WebAuthnTests": ("test", "swift/Tests/WebAuthnTests", ["WebAuthn"]),
    "WebAuthnFlowTests": ("test", "swift/Tests/WebAuthnFlowTests", ["WebAuthn", "WebAuthnFlow"]),
}


def declarations(items: Any, label: str) -> dict[str, dict]:
    if not isinstance(items, list):
        raise PackageLayoutError(f"{label} are missing")
    result = {}
    for item in items:
        name = item.get("name") if isinstance(item, dict) else None
        if not isinstance(name, str) or name in result:
            raise PackageLayoutError(f"{label}: missing or duplicate name {name!r}")
        result[name] = item
    return result


def dependency_name(dependency: Any, target: str) -> str:
    if isinstance(dependency, dict) and len(dependency) == 1:
        kind, value = next(iter(dependency.items()))
        if (kind in {"byName", "target"} and isinstance(value, list) and len(value) == 2
                and isinstance(value[0], str) and value[1] is None):
            return value[0]
    raise PackageLayoutError(f"{target}: expected an unconditional target dependency, got {dependency!r}")


def validate_package(
    manifest: dict[str, Any], label: str = "package", *, release: tuple[str, str] | None = None
) -> None:
    if manifest.get("name") != "WebAuthn" or manifest.get("dependencies") != []:
        raise PackageLayoutError(f"{label}: expected WebAuthn without external packages")
    if (manifest.get("platforms") != [{"options": [], "platformName": "ios", "version": "16.0"}]
            or manifest.get("swiftLanguageVersions") != ["6"]
            or manifest.get("toolsVersion") != {"_version": "6.0.0"}):
        raise PackageLayoutError(f"{label}: expected iOS 16, Swift tools 6.0 and Swift 6 mode")

    products = declarations(manifest.get("products"), f"{label} products")
    if set(products) != PRODUCTS or any(
        product.get("type") != {"library": ["automatic"]} or product.get("targets") != [name]
        for name, product in products.items()
    ):
        raise PackageLayoutError(f"{label}: product topology drifted: {products!r}")

    targets = declarations(manifest.get("targets"), f"{label} targets")
    if set(targets) != set(TARGETS):
        raise PackageLayoutError(f"{label}: target set drifted: {sorted(targets)}")
    for name, (kind, path, dependencies) in TARGETS.items():
        target = targets[name]
        if target.get("type") != kind or (kind != "binary" and target.get("path") != path):
            raise PackageLayoutError(f"{label}: {name} kind or source path drifted")
        raw = target.get("dependencies")
        if not isinstance(raw, list) or sorted(dependency_name(d, name) for d in raw) != dependencies:
            raise PackageLayoutError(f"{label}: {name} dependencies drifted: {raw!r}")

    bridge = targets["WebAuthnBridge"]
    expected = (BRIDGE_PATH, None, None)
    if release is not None:
        version, checksum = release
        expected = (None, f"{RELEASES}/v{version}/WebAuthnBridge.xcframework.zip", checksum)
    if (bridge.get("path"), bridge.get("url"), bridge.get("checksum")) != expected:
        raise PackageLayoutError(f"{label}: unexpected bridge location or checksum")


def dump_package(package_root: Path) -> dict[str, Any]:
    result = subprocess.run(
        ["swift", "package", "dump-package"],
        cwd=package_root,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        diagnostic = result.stderr.strip() or result.stdout.strip()
        raise PackageLayoutError(f"{package_root}: swift package dump-package failed: {diagnostic}")
    try:
        manifest = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise PackageLayoutError(f"{package_root}: invalid dump-package JSON: {error}") from error
    if not isinstance(manifest, dict):
        raise PackageLayoutError(f"{package_root}: dump-package returned a non-object")
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("development", type=Path)
    parser.add_argument("prepared", type=Path)
    parser.add_argument("version")
    parser.add_argument("checksum")
    args = parser.parse_args()
    validate_package(dump_package(args.development), "development")
    validate_package(dump_package(args.prepared), "release", release=(args.version, args.checksum))
    print("Swift development and prepared release manifests match the reviewed package layout.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except PackageLayoutError as error:
        print(error, file=sys.stderr)
        sys.exit(1)
