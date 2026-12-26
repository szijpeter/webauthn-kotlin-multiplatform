#!/usr/bin/env python3
"""Negative and parser tests for the Swift/Kotlin parity checker."""

from __future__ import annotations

import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path


CHECKER_PATH = Path(__file__).with_name("check-parity.py")
SPEC = importlib.util.spec_from_file_location("check_parity", CHECKER_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"Could not load {CHECKER_PATH}")
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


class ParityCheckerTest(unittest.TestCase):
    def test_release_interface_rejects_drift_and_generated_imports(self) -> None:
        root = CHECKER_PATH.parents[2]
        with tempfile.TemporaryDirectory() as directory:
            command = [str(CHECKER_PATH.with_name("check-api.sh")), directory]
            interfaces = {}
            for name in ("WebAuthn", "WebAuthnFlow"):
                baseline = (root / f"swift/api/{name}.swiftinterface").read_text()
                module = Path(directory) / f"Build/Products/Release-iphonesimulator/{name}.swiftmodule"
                module.mkdir(parents=True)
                interface = module / "arm64-apple-ios-simulator.swiftinterface"
                interface.write_text(baseline.replace("Swift.", "Swift::"))
                interfaces[interface] = baseline
            subprocess.run(command, check=True, capture_output=True)
            for interface, baseline in interfaces.items():
                for drift in [baseline.replace("func ", "func changed_", 1), "import WebAuthnBridge\n" + baseline]:
                    interface.write_text(drift)
                    self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
                interface.write_text(baseline)

    def test_kotlin_signature_includes_parameters_defaults_and_result(self) -> None:
        block = """
        public suspend fun authenticate(
            options: Options,
            context: String = DEFAULT_CONTEXT,
        ): PasskeyResult<Result> {
            error("fixture")
        }
        """

        self.assertEqual(
            CHECKER.function_signatures(block, "kotlin"),
            {
                "authenticate": (
                    "public suspend fun authenticate(options: Options, "
                    "context: String = DEFAULT_CONTEXT): PasskeyResult<Result>"
                )
            },
        )

    def test_swift_signature_includes_defaults_async_and_result(self) -> None:
        block = """
        public func authenticate(
            options: Data,
            context: String = defaultContext
        ) async throws -> Result {
            fatalError()
        }
        """

        self.assertEqual(
            CHECKER.function_signatures(block, "swift"),
            {
                "authenticate": (
                    "public func authenticate(options: Data, context: String = defaultContext) "
                    "async throws -> Result"
                )
            },
        )

    def test_conditional_overload_is_checked_independently_of_order(self) -> None:
        typed = "public suspend fun createCredential(options: Options, createOptions: Hints): Result"
        plain = "public suspend fun createCredential(options: Options): Result"
        for block in (typed + "\n" + plain, plain + "\n" + typed):
            actual = CHECKER.function_signatures(block, "kotlin")
            self.assertEqual(actual, {"createCredential": plain, "createCredential(options,createOptions)": typed})
        with self.assertRaises(CHECKER.ParityError):
            CHECKER.function_signatures(typed + "\n" + typed, "kotlin")

    def test_signature_mutation_is_rejected(self) -> None:
        expected = [{"name": "capabilities", "swift": "public func capabilities() async throws -> Caps"}]

        with self.assertRaises(CHECKER.ParityError):
            CHECKER.require_signature_contract(
                "Swift client",
                {"capabilities": "public func capabilities() async -> Caps"},
                expected,
                "swift",
            )

    def test_data_object_error_is_discovered(self) -> None:
        source = """
        public sealed interface PasskeyClientError
        public data object UserCancelled : PasskeyClientError
        public data class Platform(val message: String) : PasskeyClientError
        """

        self.assertEqual(CHECKER.kotlin_error_cases(source), {"UserCancelled", "Platform"})

    def test_capability_namespace_is_part_of_identity(self) -> None:
        actual = {("extension", "securityKey"), ("platform", "securityKey")}
        expected = {("extension", "securityKey"), ("platform", "securityKey")}
        CHECKER.require_equal("capabilities", actual, expected)

        with self.assertRaises(CHECKER.ParityError):
            CHECKER.require_equal("capabilities", actual, {("platform", "securityKey")})


if __name__ == "__main__":
    unittest.main()
