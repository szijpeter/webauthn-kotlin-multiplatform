import Foundation
import WebAuthn
import WebAuthnFlow
import XCTest

@MainActor
final class PasskeyFlowTests: XCTestCase {
    func testRegistrationPreservesResponseStateOutputAndPhases() async throws {
        let client = FakePasskeyClient()
        client.registrationResponse = Data("registration-response".utf8)
        let backend = RegistrationFixtureBackend()
        let flow = PasskeyFlow(client: client)
        var phases: [PasskeyPhase] = []

        let result = try await flow.register(
            "user",
            backend: backend,
            onPhaseChanged: { phases.append($0) }
        )

        XCTAssertEqual(result, .success("registered"))
        XCTAssertEqual(client.registrationOptions, Data("registration-options".utf8))
        XCTAssertEqual(backend.finishedState, "continuation:user")
        XCTAssertEqual(backend.finishedResponse, client.registrationResponse)
        XCTAssertEqual(phases, [.starting, .platformPrompt, .finishing])
    }

    func testAuthenticationPreservesResponseStateAndOutput() async throws {
        let client = FakePasskeyClient()
        client.authenticationResponse = Data("authentication-response".utf8)
        let backend = AuthenticationFixtureBackend()
        let flow = PasskeyFlow(client: client)

        let result = try await flow.signIn(42, backend: backend)

        XCTAssertEqual(result, .success(7))
        XCTAssertEqual(backend.finishedState, 42)
        XCTAssertEqual(backend.finishedResponse, client.authenticationResponse)
    }

    func testPlatformFailureIsClassifiedAndBackendFailurePropagates() async throws {
        let client = FakePasskeyClient()
        client.registrationError = PasskeyClientError.userCancelled
        let flow = PasskeyFlow(client: client)

        let platformResult = try await flow.register("user", backend: RegistrationFixtureBackend())
        XCTAssertEqual(platformResult, .failure(.platform(.userCancelled)))

        do {
            _ = try await flow.register("user", backend: ThrowingRegistrationBackend(stage: .start))
            XCTFail("Expected backend error to propagate")
        } catch let error as FixtureError {
            XCTAssertEqual(error, .backend)
        }
    }

    func testConcurrentCeremonyIsRejectedAndLockIsReleased() async throws {
        let client = FakePasskeyClient()
        client.suspendRegistration = true
        let flow = PasskeyFlow(client: client)
        let backend = RegistrationFixtureBackend()
        let first = Task { @MainActor in
            try await flow.register("first", backend: backend)
        }
        try await client.waitForRegistration()

        let second = try await flow.signIn(42, backend: AuthenticationFixtureBackend())
        XCTAssertEqual(second, .failure(.alreadyInProgress))

        client.resumeRegistration(returning: Data("first-response".utf8))
        let firstResult = try await first.value
        let thirdResult = try await flow.register("third", backend: backend)
        XCTAssertEqual(firstResult, .success("registered"))
        XCTAssertEqual(thirdResult, .success("registered"))
    }

    func testCallbackAndFinishErrorsPropagateAndReleaseLock() async throws {
        let flow = PasskeyFlow(client: FakePasskeyClient())

        do {
            _ = try await flow.register(
                "user",
                backend: RegistrationFixtureBackend(),
                onPhaseChanged: { _ in throw FixtureError.callback }
            )
            XCTFail("Expected callback error to propagate")
        } catch let error as FixtureError {
            XCTAssertEqual(error, .callback)
        }

        do {
            _ = try await flow.register("user", backend: ThrowingRegistrationBackend(stage: .finish))
            XCTFail("Expected finish error to propagate")
        } catch let error as FixtureError {
            XCTAssertEqual(error, .backend)
        }

        let retryResult = try await flow.register("user", backend: RegistrationFixtureBackend())
        XCTAssertEqual(retryResult, .success("registered"))
    }

    func testCancellationPropagatesAndReleasesLock() async throws {
        let client = FakePasskeyClient()
        client.suspendRegistration = true
        let flow = PasskeyFlow(client: client)
        let backend = RegistrationFixtureBackend()
        let operation = Task { @MainActor in
            try await flow.register("user", backend: backend)
        }
        try await client.waitForRegistration()

        operation.cancel()
        client.resumeRegistration(returning: Data("late-response".utf8))

        do {
            _ = try await operation.value
            XCTFail("Expected cancellation to propagate")
        } catch is CancellationError {
            // Expected.
        }

        let retryResult = try await flow.register("next", backend: backend)
        XCTAssertEqual(retryResult, .success("registered"))
    }

    func testCancellationFromEachPhaseStopsBeforeTheNextSideEffect() async throws {
        for phase in [PasskeyPhase.starting, .platformPrompt, .finishing] {
            let client = FakePasskeyClient()
            let flow = PasskeyFlow(client: client)
            let backend = RegistrationFixtureBackend()
            let task = Task { @MainActor in
                try await flow.register("user", backend: backend) {
                    if $0 == phase { withUnsafeCurrentTask { $0?.cancel() } }
                }
            }
            do {
                _ = try await task.value
                XCTFail("Expected cancellation")
            } catch is CancellationError {}
            XCTAssertEqual(backend.started, phase != .starting)
            XCTAssertEqual(client.registrationOptions != nil, phase == .finishing)
            XCTAssertNil(backend.finishedResponse)
            let retry = try await flow.register("retry", backend: backend)
            XCTAssertEqual(retry, .success("registered"))
        }
    }

    func testCancellationDuringFinishDoesNotReportSuccess() async throws {
        let flow = PasskeyFlow(client: FakePasskeyClient())
        let backend = RegistrationFixtureBackend()
        backend.cancelDuringFinish = true
        let task = Task { @MainActor in try await flow.register("user", backend: backend) }
        do {
            _ = try await task.value
            XCTFail("Expected cancellation")
        } catch is CancellationError {}
        XCTAssertNotNil(backend.finishedResponse)
        backend.cancelDuringFinish = false
        let retry = try await flow.register("retry", backend: backend)
        XCTAssertEqual(retry, .success("registered"))
    }

    func testCancellationTakesPrecedenceOverLatePlatformError() async throws {
        let client = FakePasskeyClient()
        client.registrationError = PasskeyClientError.noCredential
        client.cancelBeforeError = true
        let flow = PasskeyFlow(client: client)
        let task = Task { @MainActor in
            try await flow.register("user", backend: RegistrationFixtureBackend())
        }
        do {
            _ = try await task.value
            XCTFail("Expected cancellation")
        } catch is CancellationError {}
    }

    func testActorOwnedNonSendableStateAndOutputRemainSupported() async throws {
        let backend = NonSendableRegistrationBackend()
        let flow = PasskeyFlow(client: FakePasskeyClient())

        let result = try await flow.register((), backend: backend)

        guard case let .success(output) = result else {
            return XCTFail("Expected non-Sendable application output")
        }
        XCTAssertIdentical(output, backend.output)
        XCTAssertIdentical(backend.finishedState, backend.state)
    }
}

private enum FixtureError: Error, Equatable {
    case backend
    case callback
    case timeout
}

@MainActor
private final class FakePasskeyClient: PasskeyClientProtocol {
    var registrationOptions: Data?
    var registrationResponse = Data("registration".utf8)
    var authenticationResponse = Data("authentication".utf8)
    var registrationError: Error?
    var cancelBeforeError = false
    var suspendRegistration = false
    private var registrationContinuation: CheckedContinuation<Data, Error>?

    func waitForRegistration() async throws {
        let deadline = ContinuousClock.now + .seconds(5)
        while registrationContinuation == nil {
            guard ContinuousClock.now < deadline else { throw FixtureError.timeout }
            await Task.yield()
        }
    }

    func createCredential(optionsJSON: Data) async throws -> Data {
        registrationOptions = optionsJSON
        if let registrationError {
            if cancelBeforeError { withUnsafeCurrentTask { $0?.cancel() } }
            throw registrationError
        }
        if suspendRegistration {
            suspendRegistration = false
            return try await withCheckedThrowingContinuation { continuation in
                registrationContinuation = continuation
            }
        }
        return registrationResponse
    }

    func getAssertion(optionsJSON: Data) async throws -> Data {
        authenticationResponse
    }

    func capabilities() async throws -> PasskeyCapabilities {
        PasskeyCapabilities()
    }

    func resumeRegistration(returning response: Data) {
        let continuation = registrationContinuation
        registrationContinuation = nil
        continuation?.resume(returning: response)
    }
}

@MainActor
private final class RegistrationFixtureBackend: RegistrationBackend {
    private(set) var started = false
    var cancelDuringFinish = false
    private(set) var finishedState: String?
    private(set) var finishedResponse: Data?

    func start(input: String) async throws -> CeremonyStart<String> {
        started = true
        return CeremonyStart(state: "continuation:\(input)", optionsJSON: Data("registration-options".utf8))
    }

    func finish(state: String, responseJSON: Data) async throws -> String {
        finishedState = state
        finishedResponse = responseJSON
        if cancelDuringFinish { withUnsafeCurrentTask { $0?.cancel() } }
        return "registered"
    }
}

@MainActor
private final class AuthenticationFixtureBackend: AuthenticationBackend {
    private(set) var finishedState: Int?
    private(set) var finishedResponse: Data?

    func start(input: Int) async throws -> CeremonyStart<Int> {
        CeremonyStart(state: input, optionsJSON: Data("authentication-options".utf8))
    }

    func finish(state: Int, responseJSON: Data) async throws -> Int {
        finishedState = state
        finishedResponse = responseJSON
        return 7
    }
}

@MainActor
private struct ThrowingRegistrationBackend: RegistrationBackend {
    enum Stage: Equatable {
        case start
        case finish
    }

    let stage: Stage

    func start(input: String) async throws -> CeremonyStart<Void> {
        if stage == .start {
            throw FixtureError.backend
        }
        return CeremonyStart(state: (), optionsJSON: Data("registration-options".utf8))
    }

    func finish(state: Void, responseJSON: Data) async throws -> Void {
        if stage == .finish {
            throw FixtureError.backend
        }
    }
}

private final class NonSendableState {}

private final class NonSendableOutput {}

@MainActor
private final class NonSendableRegistrationBackend: RegistrationBackend {
    let state = NonSendableState()
    let output = NonSendableOutput()
    private(set) var finishedState: NonSendableState?

    func start(input: Void) async throws -> CeremonyStart<NonSendableState> {
        CeremonyStart(state: state, optionsJSON: Data("registration-options".utf8))
    }

    func finish(state: NonSendableState, responseJSON: Data) async throws -> NonSendableOutput {
        finishedState = state
        return output
    }
}
