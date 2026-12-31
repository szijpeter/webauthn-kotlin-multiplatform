"""Type-check the native Swift guide against the built Release product."""

from pathlib import Path
import re
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[2]
guide = (root / "swift/README.md").read_text()
setup, testing, ceremonies, capabilities, prf = re.findall(r"^```swift\n(.*?)^```$", guide, re.M | re.S)
adapter, run_flow = re.findall(
    r"^```swift\n(.*?)^```$", (root / "swift/FLOW.md").read_text(), re.M | re.S
)
products = Path(sys.argv[1]) / "Build/Products/Release-iphonesimulator"

# Only the host scene, server interface and application data come from the fixture.
source = setup + testing + """
@MainActor protocol Backend {
    func startRegistration() async throws -> Data
    func finishRegistration(responseJSON: Data) async throws
    func startAuthentication() async throws -> Data
    func finishAuthentication(responseJSON: Data) async throws
}

@MainActor func example(scene: UIWindowScene, backend: any Backend,
                        callerOwnedRandomSalt: Data, secret: Data, accountID: Data) async throws {
""" + ceremonies + capabilities + prf + "}\n"

source += adapter + """
typealias AccountRegistration = String
typealias Account = String

@MainActor protocol BackendClient {
    func startRegistration(_ input: AccountRegistration) async throws -> (transactionID: String, optionsJSON: Data)
    func finishRegistration(transactionID: String, responseJSON: Data) async throws -> Account
}

@MainActor final class ViewState {
    var phase: PasskeyPhase?
    var account: Account?
    var failure: CeremonyFailure?
    func showUnknownResult() {}
}

@MainActor func flowExample(passkeys: any PasskeyClientProtocol, registration: AccountRegistration,
                            api: any BackendClient, viewState: ViewState) async throws {
""" + run_flow + "}\n"

with tempfile.TemporaryDirectory() as directory:
    example = Path(directory) / "Guide.swift"
    example.write_text(source)
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphonesimulator", "--show-sdk-path"], text=True)
    subprocess.run([
        "xcrun", "swiftc", "-typecheck", "-warnings-as-errors", "-parse-as-library",
        "-swift-version", "6", "-sdk", sdk.strip(), "-target", "arm64-apple-ios16.0-simulator",
        "-I", products, "-F", products, example,
    ], check=True)
print("Swift guide examples passed.")
