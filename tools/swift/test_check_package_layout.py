#!/usr/bin/env python3
"""Negative tests for the reviewed Swift package product topology."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


CHECKER_PATH = Path(__file__).with_name("check-package-layout.py")
SPEC = importlib.util.spec_from_file_location("check_package_layout", CHECKER_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {CHECKER_PATH}")
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


def dependency(name: str) -> dict[str, list[str | None]]:
    return {"byName": [name, None]}


def valid_manifest() -> dict[str, object]:
    return {
        "name": "WebAuthn",
        "dependencies": [],
        "platforms": [{"options": [], "platformName": "ios", "version": "16.0"}],
        "swiftLanguageVersions": ["6"],
        "toolsVersion": {"_version": "6.0.0"},
        "products": [
            {"name": name, "targets": [name], "type": {"library": ["automatic"]}}
            for name in ("WebAuthn", "WebAuthnFlow")
        ],
        "targets": [
            {
                "name": "WebAuthnBridge",
                "type": "binary",
                "path": CHECKER.BRIDGE_PATH,
                "dependencies": [],
            },
            {
                "name": "WebAuthn",
                "type": "regular",
                "path": "swift/Sources/WebAuthn",
                "dependencies": [dependency("WebAuthnBridge")],
            },
            {
                "name": "WebAuthnFlow",
                "type": "regular",
                "path": "swift/Sources/WebAuthnFlow",
                "dependencies": [dependency("WebAuthn")],
            },
            {
                "name": "WebAuthnTests",
                "type": "test",
                "path": "swift/Tests/WebAuthnTests",
                "dependencies": [dependency("WebAuthn")],
            },
            {
                "name": "WebAuthnFlowTests",
                "type": "test",
                "path": "swift/Tests/WebAuthnFlowTests",
                "dependencies": [dependency("WebAuthnFlow"), dependency("WebAuthn")],
            },
        ],
    }


def target(manifest: dict[str, object], name: str) -> dict[str, object]:
    targets = manifest["targets"]
    assert isinstance(targets, list)
    return next(item for item in targets if isinstance(item, dict) and item.get("name") == name)


class PackageLayoutCheckerTest(unittest.TestCase):
    def test_development_and_prepared_binary_are_distinct(self) -> None:
        manifest = valid_manifest()
        release = ("1.2.3", "a" * 64)
        CHECKER.validate_package(manifest)
        with self.assertRaisesRegex(CHECKER.PackageLayoutError, "bridge"):
            CHECKER.validate_package(manifest, release=release)
        bridge = target(manifest, "WebAuthnBridge")
        bridge.pop("path")
        bridge["url"] = f"{CHECKER.RELEASES}/v1.2.3/WebAuthnBridge.xcframework.zip"
        bridge["checksum"] = "a" * 64
        CHECKER.validate_package(manifest, release=release)
        with self.assertRaisesRegex(CHECKER.PackageLayoutError, "bridge"):
            CHECKER.validate_package(manifest)

    def test_release_requires_the_exact_version_location_and_checksum(self) -> None:
        manifest = valid_manifest()
        bridge = target(manifest, "WebAuthnBridge")
        bridge.pop("path")
        url = f"{CHECKER.RELEASES}/v1.2.3/WebAuthnBridge.xcframework.zip"
        for location, checksum in (
            (url, None), (url, "b" * 64), (url.replace("1.2.3", "1.2.4"), "a" * 64),
            ("https://example.invalid/WebAuthnBridge.xcframework.zip", "a" * 64),
        ):
            with self.subTest(url=location, checksum=checksum):
                bridge.update(url=location, checksum=checksum)
                with self.assertRaisesRegex(CHECKER.PackageLayoutError, "bridge"):
                    CHECKER.validate_package(manifest, release=("1.2.3", "a" * 64))

    def test_lookalike_local_path_is_rejected(self) -> None:
        manifest = valid_manifest()
        target(manifest, "WebAuthnBridge")["path"] = "OtherWebAuthnBridge.xcframework"
        with self.assertRaisesRegex(CHECKER.PackageLayoutError, "bridge"):
            CHECKER.validate_package(manifest)

    def test_product_must_be_a_library(self) -> None:
        manifest = valid_manifest()
        manifest["products"][0]["type"] = {"executable": None}
        with self.assertRaisesRegex(CHECKER.PackageLayoutError, "product topology"):
            CHECKER.validate_package(manifest)

    def test_dependency_cannot_be_conditional(self) -> None:
        manifest = valid_manifest()
        target(manifest, "WebAuthn")["dependencies"] = [
            {"target": ["WebAuthnBridge", {"platformNames": ["macos"]}]}
        ]
        with self.assertRaisesRegex(CHECKER.PackageLayoutError, "unconditional"):
            CHECKER.validate_package(manifest)

    def test_new_xcode_must_preserve_the_consumer_requirements(self) -> None:
        for key, value in (("platforms", []), ("swiftLanguageVersions", ["5"]),
                           ("toolsVersion", {"_version": "6.3.0"})):
            with self.subTest(field=key):
                manifest = valid_manifest()
                manifest[key] = value
                with self.assertRaisesRegex(CHECKER.PackageLayoutError, "expected iOS"):
                    CHECKER.validate_package(manifest)

    def test_flow_cannot_leak_into_base_product(self) -> None:
        manifest = valid_manifest()
        products = manifest["products"]
        assert isinstance(products, list)
        products[0]["targets"].append("WebAuthnFlow")

        with self.assertRaisesRegex(CHECKER.PackageLayoutError, "product topology drifted"):
            CHECKER.validate_package(manifest)

    def test_base_target_cannot_depend_on_optional_flow(self) -> None:
        manifest = valid_manifest()
        base = target(manifest, "WebAuthn")
        dependencies = base["dependencies"]
        assert isinstance(dependencies, list)
        dependencies.append(dependency("WebAuthnFlow"))

        with self.assertRaisesRegex(CHECKER.PackageLayoutError, "WebAuthn dependencies drifted"):
            CHECKER.validate_package(manifest)

    def test_flow_must_depend_on_base_product(self) -> None:
        manifest = valid_manifest()
        target(manifest, "WebAuthnFlow")["dependencies"] = []

        with self.assertRaisesRegex(CHECKER.PackageLayoutError, "WebAuthnFlow dependencies drifted"):
            CHECKER.validate_package(manifest)

    def test_base_only_tests_cannot_require_optional_flow(self) -> None:
        manifest = valid_manifest()
        base_tests = target(manifest, "WebAuthnTests")
        dependencies = base_tests["dependencies"]
        assert isinstance(dependencies, list)
        dependencies.append(dependency("WebAuthnFlow"))

        with self.assertRaisesRegex(CHECKER.PackageLayoutError, "WebAuthnTests dependencies drifted"):
            CHECKER.validate_package(manifest)

    def test_unreviewed_product_requires_explicit_checker_update(self) -> None:
        manifest = valid_manifest()
        products = manifest["products"]
        targets = manifest["targets"]
        assert isinstance(products, list)
        assert isinstance(targets, list)
        products.append({"name": "Unexpected", "targets": ["Unexpected"]})
        targets.append(
            {
                "name": "Unexpected",
                "type": "regular",
                "path": "swift/Sources/Unexpected",
                "dependencies": [],
            }
        )

        with self.assertRaisesRegex(CHECKER.PackageLayoutError, "product topology drifted"):
            CHECKER.validate_package(manifest)


if __name__ == "__main__":
    unittest.main()
