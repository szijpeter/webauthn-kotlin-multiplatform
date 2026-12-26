import Foundation
import WebAuthn
import XCTest

@MainActor
final class PasskeyClientProtocolTests: XCTestCase {
    func testConsumerFakeCanDriveApplicationCode() async throws {
        let fake = ConsumerFakePasskeyClient()
        let client: any PasskeyClientProtocol = fake
        let creation = Data(#"{"challenge":"YQ"}"#.utf8)
        let request = Data(#"{"challenge":"Yg"}"#.utf8)

        let credential = try await client.createCredential(optionsJSON: creation)
        let assertion = try await client.getAssertion(optionsJSON: request)
        let capabilities = try await client.capabilities()

        XCTAssertEqual(credential, Data(#"{"id":"registered"}"#.utf8))
        XCTAssertEqual(assertion, Data(#"{"id":"authenticated"}"#.utf8))
        XCTAssertEqual(fake.requests, [creation, request])
        XCTAssertTrue(capabilities.supports(.prf))
    }

    func testConcreteClientPreservesPresentationError() async throws {
        let client: any PasskeyClientProtocol = PasskeyClient { nil }
        do {
            _ = try await client.getAssertion(optionsJSON: Data("{}".utf8))
            XCTFail("A missing window must fail before presentation")
        } catch PasskeyClientError.unavailablePresentationAnchor {}
    }

    func testCancelledOperationFailsBeforeWindowLookup() async throws {
        let client: any PasskeyClientProtocol = PasskeyClient {
            XCTFail("A cancelled task must not resolve a window")
            return nil
        }
        let task = Task { @MainActor in
            try await client.createCredential(optionsJSON: Data("{}".utf8))
        }
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("Expected cancellation")
        } catch is CancellationError {}
    }
}

@MainActor
private final class ConsumerFakePasskeyClient: PasskeyClientProtocol {
    private(set) var requests: [Data] = []

    func createCredential(optionsJSON: Data) async throws -> Data {
        requests.append(optionsJSON)
        return Data(#"{"id":"registered"}"#.utf8)
    }

    func getAssertion(optionsJSON: Data) async throws -> Data {
        requests.append(optionsJSON)
        return Data(#"{"id":"authenticated"}"#.utf8)
    }

    func capabilities() async throws -> PasskeyCapabilities {
        PasskeyCapabilities(support: [.prf: .supported])
    }
}
