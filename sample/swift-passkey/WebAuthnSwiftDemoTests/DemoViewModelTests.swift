import WebAuthn
import XCTest
@testable import WebAuthnSwiftDemo

@MainActor
final class DemoViewModelTests: XCTestCase {
    func testRegistrationRunsAllPhasesAndRemainsSignedOut() async {
        let fixture = Fixture()

        await fixture.viewModel.register()

        XCTAssertEqual(fixture.viewModel.ceremonyState, .success(action: .register))
        XCTAssertEqual(fixture.viewModel.route, .authentication)
        XCTAssertEqual(fixture.backend.registrationStarts, 1)
        XCTAssertEqual(fixture.backend.registrationFinishes, 1)
        XCTAssertEqual(fixture.passkeys.registrationCalls, 1)
        XCTAssertEqual(
            fixture.viewModel.logs.entries.map(\.message).filter { $0.hasPrefix("Register ") },
            ["Register starting", "Register platformPrompt", "Register finishing", "Register success"]
        )
    }

    func testSignOutWhileFinishingCannotRestoreAuthentication() async {
        let fixture = Fixture()
        let model = fixture.viewModel
        fixture.backend.onFinish = { await model.signOut() }
        await model.signIn()
        fixture.backend.onFinish = nil
        XCTAssertEqual(model.route, .authentication)
        XCTAssertEqual(model.ceremonyState, .idle)
    }

    func testSignOutWhileStartingPRFDoesNotPrompt() async {
        let fixture = Fixture()
        let model = fixture.viewModel
        fixture.passkeys.capabilityValue = PasskeyCapabilities(support: [.prf: .supported])
        await model.loadCapabilities()
        fixture.backend.onStart = { await model.signOut() }
        await model.signInWithPRF()
        fixture.backend.onStart = nil
        XCTAssertNil(fixture.passkeys.lastPrfSalt)
        XCTAssertEqual(fixture.backend.authenticationFinishes, 0)
        XCTAssertFalse(model.prfBusy)
    }

    func testLateRejectionCannotOverwriteSignOut() async {
        let fixture = Fixture()
        let model = fixture.viewModel
        fixture.passkeys.capabilityValue = PasskeyCapabilities(support: [.prf: .supported])
        await model.loadCapabilities()
        model.plaintext = "sensitive"
        fixture.backend.onFinish = { await model.signOut() }
        fixture.backend.authenticationFinish = .rejected("unsafe-server-detail")
        await model.signInWithPRF()
        fixture.backend.onFinish = nil
        XCTAssertEqual(model.route, .authentication)
        XCTAssertEqual(model.prfSessionState, .noSession)
        XCTAssertEqual(fixture.passkeys.session.clearCalls, 1)
        XCTAssertFalse(model.plaintext.contains("sensitive"))
        XCTAssertFalse(model.prfStatus.contains("rejected"))
    }

    func testServerAndPlatformDetailsStayOutOfDiagnostics() async {
        let fixture = Fixture()
        let model = fixture.viewModel
        fixture.backend.authenticationFinish = .rejected("unsafe-server-detail")
        await model.signIn()
        fixture.passkeys.assertionError = PasskeyClientError.platform(message: "unsafe-platform-detail")
        await model.signIn()
        for entry in model.logs.entries {
            XCTAssertFalse(entry.message.contains("unsafe-"))
            XCTAssertFalse(entry.message.contains(model.config.rpID))
        }
    }

    func testSignInOpensMainOnlyAfterBackendVerification() async {
        let fixture = Fixture()

        await fixture.viewModel.signIn()

        XCTAssertEqual(fixture.viewModel.ceremonyState, .success(action: .signIn))
        XCTAssertEqual(fixture.viewModel.route, .main)
        XCTAssertEqual(fixture.backend.authenticationStarts, 1)
        XCTAssertEqual(fixture.backend.authenticationFinishes, 1)
    }

    func testRejectedSignInStaysOnAuthenticationRoute() async {
        let fixture = Fixture()
        fixture.backend.authenticationFinish = .rejected("not verified")

        await fixture.viewModel.signIn()

        XCTAssertEqual(
            fixture.viewModel.ceremonyState,
            .failure(
                action: .signIn,
                failure: DemoFailure(kind: .rejected, message: "The backend rejected the credential response.")
            )
        )
        XCTAssertEqual(fixture.viewModel.route, .authentication)
    }

    func testPlatformCancellationRemainsTyped() async {
        let fixture = Fixture()
        fixture.passkeys.assertionError = PasskeyClientError.userCancelled

        await fixture.viewModel.signIn()

        guard case let .failure(_, failure) = fixture.viewModel.ceremonyState else {
            return XCTFail("Expected typed ceremony failure")
        }
        XCTAssertEqual(failure.kind, .userCancelled)
        XCTAssertEqual(fixture.viewModel.ceremonyState.status.tone, .warning)
    }

    func testConcurrentActionPreservesActiveCeremony() async {
        let fixture = Fixture()
        let model = fixture.viewModel
        fixture.backend.onStart = {
            await model.register()
            XCTAssertEqual(model.ceremonyState, .inProgress(action: .signIn, phase: .starting))
        }
        await model.signIn()
        fixture.backend.onStart = nil
        XCTAssertEqual(fixture.backend.registrationStarts, 0)
        XCTAssertEqual(model.ceremonyState, .success(action: .signIn))
        XCTAssertEqual(model.route, .main)
    }

    func testSignOutDuringStartSkipsPromptAndFinish() async {
        let fixture = Fixture()
        let model = fixture.viewModel
        fixture.backend.onStart = { await model.signOut() }
        await model.signIn()
        fixture.backend.onStart = nil
        XCTAssertEqual(fixture.passkeys.assertionCalls, 0)
        XCTAssertEqual(fixture.backend.authenticationFinishes, 0)
        XCTAssertEqual(model.ceremonyState, .idle)
    }

    func testBackgroundClearsKeyAndVisiblePlaintext() async {
        let fixture = Fixture()
        fixture.passkeys.capabilityValue = PasskeyCapabilities(support: [.prf: .supported])
        await fixture.viewModel.loadCapabilities()
        await fixture.viewModel.signInWithPRF()
        fixture.viewModel.plaintext = "private message"
        await fixture.viewModel.encrypt()
        await fixture.viewModel.decrypt()

        let cleanup = fixture.viewModel.backgrounded()

        XCTAssertEqual(fixture.viewModel.prfSessionState, .noSession)
        XCTAssertEqual(fixture.viewModel.plaintext, "")
        XCTAssertNil(fixture.viewModel.decryptedText)
        await cleanup?.value
        XCTAssertEqual(fixture.passkeys.session.clearCalls, 1)
    }

    func testSignOutDuringEitherPromptStopsBackendSubmission() async {
        let fixture = Fixture()
        let model = fixture.viewModel
        fixture.passkeys.onPrompt = { await model.signOut() }
        await model.signIn()
        await model.register()
        fixture.passkeys.onPrompt = nil
        XCTAssertEqual(fixture.passkeys.assertionCalls, 1)
        XCTAssertEqual(fixture.passkeys.registrationCalls, 1)
        XCTAssertEqual(fixture.backend.authenticationFinishes, 0)
        XCTAssertEqual(fixture.backend.registrationFinishes, 0)
        XCTAssertEqual(model.route, .authentication)
        XCTAssertEqual(model.ceremonyState, .idle)
    }

    func testQueuedActionsCannotReopenSessionInBackground() async {
        let fixture = Fixture()
        let model = fixture.viewModel
        fixture.passkeys.capabilityValue = PasskeyCapabilities(support: [.prf: .supported])
        await model.loadCapabilities()

        let queued = Task {
            await model.signInWithPRF()
            await model.signIn()
        }
        model.backgrounded()
        await queued.value
        model.plaintext = "late edit"
        XCTAssertEqual(model.plaintext, "")

        XCTAssertEqual(fixture.backend.authenticationStarts, 0)
        XCTAssertEqual(model.prfSessionState, .noSession)
        XCTAssertEqual(model.route, .authentication)

        model.foregrounded()
        await model.signIn()
        await model.signInWithPRF()
        XCTAssertEqual(model.route, .main)
        XCTAssertEqual(model.prfSessionState, .sessionReady)
        await model.signOut()
    }

    func testBackgroundDuringOrdinaryStartStopsPromptAndFinish() async {
        let fixture = Fixture()
        let model = fixture.viewModel
        fixture.backend.onStart = { model.backgrounded() }
        await model.signIn()
        fixture.backend.onStart = nil
        XCTAssertEqual(model.ceremonyState, .idle)
        XCTAssertEqual(fixture.passkeys.assertionCalls, 0)
        XCTAssertEqual(fixture.backend.authenticationFinishes, 0)
    }

    func testClearDuringFinishPreventsLateSessionOrRejection() async {
        for outcome in [FinishOutcome.verified, .rejected("private server response")] {
            let fixture = Fixture()
            let model = fixture.viewModel
            fixture.passkeys.capabilityValue = PasskeyCapabilities(support: [.prf: .supported])
            await model.loadCapabilities()
            fixture.backend.authenticationFinish = outcome
            let session = fixture.passkeys.session
            fixture.backend.onFinish = {
                XCTAssertEqual(model.prfSessionState, .noSession)
                await model.clearPrfSession()
                XCTAssertEqual(session.clearCalls, 1)
            }
            await model.signInWithPRF()
            fixture.backend.onFinish = nil

            XCTAssertEqual(model.prfSessionState, .noSession)
            XCTAssertEqual(model.prfStatus, "PRF session cleared.")
            XCTAssertEqual(model.plaintext, "")
            XCTAssertFalse(model.prfBusy)
            XCTAssertEqual(fixture.passkeys.session.clearCalls, 1)
        }
    }

    func testRawErrorTextIsExcludedFromUiAndLogs() async {
        let fixture = Fixture()
        fixture.passkeys.assertionError = PasskeyClientError.platform(message: "private assertion token")
        await fixture.viewModel.signIn()

        XCTAssertEqual(fixture.viewModel.ceremonyState.status.headline, "Platform")
        XCTAssertFalse(fixture.viewModel.ceremonyState.status.detail.contains("private assertion token"))
        XCTAssertFalse(fixture.viewModel.logs.entries.contains { $0.message.contains("private assertion token") })
    }

    func testCryptoFailuresGiveLocalRecoveryGuidanceWithoutRawErrors() async {
        let fixture = Fixture()
        fixture.passkeys.capabilityValue = PasskeyCapabilities(support: [.prf: .supported])
        await fixture.viewModel.loadCapabilities()
        await fixture.viewModel.signInWithPRF()
        let error = DemoFailure(kind: .internalContract, message: "private crypto error")
        fixture.passkeys.session.encryptError = error

        await fixture.viewModel.encrypt()

        XCTAssertEqual(fixture.viewModel.prfStatus, "Could not encrypt the message. Unlock a session and try again.")
        XCTAssertEqual(fixture.viewModel.prfSessionState, .sessionReady)
        XCTAssertFalse(fixture.viewModel.prfBusy)
        fixture.passkeys.session.encryptError = nil
        await fixture.viewModel.encrypt()
        fixture.passkeys.session.decryptError = error

        await fixture.viewModel.decrypt()

        XCTAssertEqual(fixture.viewModel.prfStatus, "Could not decrypt the message. Check that you used the same passkey and saved data.")
        XCTAssertEqual(fixture.viewModel.prfSessionState, .ciphertextReady)
        XCTAssertNil(fixture.viewModel.decryptedText)
        XCTAssertFalse(fixture.viewModel.prfBusy)
        XCTAssertFalse(fixture.viewModel.logs.entries.contains { $0.message.contains("private crypto error") })
    }

    func testCapabilitiesAndPrfSessionLifecycle() async throws {
        let fixture = Fixture()
        fixture.passkeys.capabilityValue = PasskeyCapabilities(support: [.prf: .supported])
        await fixture.viewModel.loadCapabilities()

        await fixture.viewModel.signInWithPRF()
        XCTAssertEqual(fixture.viewModel.prfSessionState, .sessionReady)
        XCTAssertEqual(
            fixture.viewModel.prfStatus,
            "PRF session ready. Caller-owned salt is available."
        )

        fixture.viewModel.plaintext = "secret"
        await fixture.viewModel.encrypt()
        XCTAssertEqual(fixture.viewModel.prfSessionState, .ciphertextReady)

        await fixture.viewModel.decrypt()
        XCTAssertEqual(fixture.viewModel.decryptedText, "secret")

        let firstSalt = try XCTUnwrap(fixture.passkeys.lastPrfSalt)
        let ciphertext = try XCTUnwrap(fixture.passkeys.session.lastCiphertext)
        let surfacedDiagnostics = (
            [fixture.viewModel.prfStatus] + fixture.viewModel.logs.entries.map(\.message)
        ).joined(separator: "\n")
        let sensitiveValues = [
            fixture.viewModel.config.userHandle,
            "\(fixture.viewModel.config.rpID):\(fixture.viewModel.config.userHandle)",
            firstSalt.base64EncodedString(),
            firstSalt.map { String(format: "%02x", $0) }.joined(),
            fixture.passkeys.prfOutputMarker.base64EncodedString(),
            String(decoding: fixture.passkeys.assertionResponseJSON, as: UTF8.self),
            fixture.passkeys.session.keyFingerprint,
            ciphertext.ciphertext.base64EncodedString(),
        ]
        for value in sensitiveValues {
            XCTAssertFalse(surfacedDiagnostics.contains(value), "Surfaced sensitive diagnostic value: \(value)")
        }

        await fixture.viewModel.clearPrfSession()
        XCTAssertEqual(fixture.viewModel.prfSessionState, .noSession)
        XCTAssertEqual(fixture.passkeys.session.clearCalls, 1)
    }

    func testRejectedPrfAuthenticationClearsDerivedSession() async {
        let fixture = Fixture()
        fixture.passkeys.capabilityValue = PasskeyCapabilities(support: [.prf: .supported])
        fixture.backend.authenticationFinish = .rejected("no")
        await fixture.viewModel.loadCapabilities()

        await fixture.viewModel.signInWithPRF()

        XCTAssertEqual(fixture.viewModel.prfSessionState, .noSession)
        XCTAssertEqual(fixture.passkeys.session.clearCalls, 1)
    }

    func testSignOutInvalidatesAnInFlightPrfSession() async {
        let passkeys = SuspendingPasskeyService()
        let backend = FakePasskeyBackend()
        let viewModel = DemoViewModel(
            config: .testValue,
            passkeys: passkeys,
            backend: backend,
            loadCapabilitiesImmediately: false
        )
        await viewModel.loadCapabilities()
        let operation = Task { await viewModel.signInWithPRF() }
        while !passkeys.isAuthenticationSuspended {
            await Task.yield()
        }

        await viewModel.signOut()
        passkeys.resumeAuthentication()
        await operation.value

        XCTAssertEqual(viewModel.route, .authentication)
        XCTAssertEqual(viewModel.prfSessionState, .noSession)
        XCTAssertFalse(viewModel.prfBusy)
        XCTAssertEqual(passkeys.session.clearCalls, 1)
    }

    func testSignOutInvalidatesInFlightEncryption() async {
        let session = SuspendingCryptoSession()
        let passkeys = FixedSessionPasskeyService(session: session)
        let viewModel = DemoViewModel(
            config: .testValue,
            passkeys: passkeys,
            backend: FakePasskeyBackend(),
            loadCapabilitiesImmediately: false
        )
        await viewModel.loadCapabilities()
        await viewModel.signInWithPRF()
        viewModel.plaintext = "secret"
        let operation = Task { await viewModel.encrypt() }
        while !session.isEncryptionSuspended {
            await Task.yield()
        }

        await viewModel.signOut()
        session.resumeEncryption()
        await operation.value

        XCTAssertEqual(viewModel.route, .authentication)
        XCTAssertEqual(viewModel.prfSessionState, .noSession)
        XCTAssertFalse(viewModel.prfBusy)
        XCTAssertNil(viewModel.decryptedText)
        XCTAssertEqual(session.clearCalls, 1)
    }
}

@MainActor
private struct Fixture {
    let passkeys = FakePasskeyService()
    let backend = FakePasskeyBackend()
    let viewModel: DemoViewModel

    init() {
        viewModel = DemoViewModel(
            config: .testValue,
            passkeys: passkeys,
            backend: backend,
            loadCapabilitiesImmediately: false
        )
    }
}

@MainActor
private final class FakePasskeyService: PasskeyServing {
    let session = FakeCryptoSession()
    let assertionResponseJSON = Data("{\"authentication\":\"fixture-assertion-response\"}".utf8)
    let prfOutputMarker = Data("fixture-prf-output".utf8)
    var capabilityValue = PasskeyCapabilities()
    var onPrompt: (() async -> Void)?
    var assertionError: Error?
    var assertionCalls = 0
    var registrationCalls = 0
    private(set) var lastPrfSalt: Data?

    func createCredential(optionsJSON: Data) async throws -> Data {
        registrationCalls += 1
        await onPrompt?()
        return Data("{\"registration\":true}".utf8)
    }

    func getAssertion(optionsJSON: Data) async throws -> Data {
        assertionCalls += 1
        await onPrompt?()
        if let assertionError { throw assertionError }
        return assertionResponseJSON
    }

    func capabilities() async throws -> PasskeyCapabilities {
        capabilityValue
    }

    func authenticateWithPrf(optionsJSON: Data, firstSalt: Data) async throws -> DemoPrfAuthentication {
        lastPrfSalt = firstSalt
        return DemoPrfAuthentication(
            responseJSON: assertionResponseJSON,
            session: session
        )
    }
}

@MainActor
private final class SuspendingPasskeyService: PasskeyServing {
    let session = FakeCryptoSession()
    private var continuation: CheckedContinuation<DemoPrfAuthentication, Error>?
    var isAuthenticationSuspended: Bool { continuation != nil }

    func createCredential(optionsJSON: Data) async throws -> Data {
        Data("{}".utf8)
    }

    func getAssertion(optionsJSON: Data) async throws -> Data {
        Data("{}".utf8)
    }

    func capabilities() async throws -> PasskeyCapabilities {
        PasskeyCapabilities(support: [.prf: .supported])
    }

    func authenticateWithPrf(optionsJSON: Data, firstSalt: Data) async throws -> DemoPrfAuthentication {
        try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
        }
    }

    func resumeAuthentication() {
        let continuation = continuation
        self.continuation = nil
        continuation?.resume(
            returning: DemoPrfAuthentication(
                responseJSON: Data("{}".utf8),
                session: session
            )
        )
    }
}

@MainActor
private final class FixedSessionPasskeyService: PasskeyServing {
    private let session: any DemoCryptoSession

    init(session: any DemoCryptoSession) {
        self.session = session
    }

    func createCredential(optionsJSON: Data) async throws -> Data { Data("{}".utf8) }
    func getAssertion(optionsJSON: Data) async throws -> Data { Data("{}".utf8) }

    func capabilities() async throws -> PasskeyCapabilities {
        PasskeyCapabilities(support: [.prf: .supported])
    }

    func authenticateWithPrf(optionsJSON: Data, firstSalt: Data) async throws -> DemoPrfAuthentication {
        DemoPrfAuthentication(responseJSON: Data("{}".utf8), session: session)
    }
}

@MainActor
private final class SuspendingCryptoSession: DemoCryptoSession {
    let keyFingerprint = "0123456789abcdef"
    private var continuation: CheckedContinuation<DemoPrfCiphertext, Error>?
    private(set) var clearCalls = 0
    var isEncryptionSuspended: Bool { continuation != nil }

    func encrypt(_ plaintext: Data, associatedData: Data?) async throws -> DemoPrfCiphertext {
        try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
        }
    }

    func decrypt(_ ciphertext: DemoPrfCiphertext) async throws -> Data { ciphertext.ciphertext }

    func clear() async {
        clearCalls += 1
    }

    func resumeEncryption() {
        let continuation = continuation
        self.continuation = nil
        continuation?.resume(
            returning: DemoPrfCiphertext(
                nonce: Data(repeating: 1, count: 12),
                ciphertext: Data("late".utf8),
                authenticationTag: Data(repeating: 2, count: 16),
                associatedData: nil
            )
        )
    }
}

@MainActor
private final class FakeCryptoSession: DemoCryptoSession {
    let keyFingerprint = "0123456789abcdef"
    var clearCalls = 0
    private(set) var lastCiphertext: DemoPrfCiphertext?
    var encryptError: Error?
    var decryptError: Error?

    func encrypt(_ plaintext: Data, associatedData: Data?) async throws -> DemoPrfCiphertext {
        if let encryptError { throw encryptError }
        let value = DemoPrfCiphertext(
            nonce: Data(repeating: 1, count: 12),
            ciphertext: plaintext,
            authenticationTag: Data(repeating: 2, count: 16),
            associatedData: associatedData
        )
        lastCiphertext = value
        return value
    }

    func decrypt(_ ciphertext: DemoPrfCiphertext) async throws -> Data {
        if let decryptError { throw decryptError }
        return ciphertext.ciphertext
    }

    func clear() async {
        clearCalls += 1
    }
}

@MainActor
private final class FakePasskeyBackend: PasskeyBackend {
    var registrationStarts = 0
    var registrationFinishes = 0
    var onStart: (() async -> Void)?
    var onFinish: (() async -> Void)?
    var authenticationStarts = 0
    var authenticationFinishes = 0
    var registrationFinish: FinishOutcome = .verified
    var authenticationFinish: FinishOutcome = .verified

    func startRegistration(config: DemoConfiguration) async throws -> Data {
        registrationStarts += 1
        return Data("{}".utf8)
    }

    func finishRegistration(responseJSON: Data) async throws -> FinishOutcome {
        registrationFinishes += 1
        return registrationFinish
    }

    func startAuthentication(config: DemoConfiguration, prfSalt: Data?) async throws -> Data {
        authenticationStarts += 1
        await onStart?()
        return Data("{}".utf8)
    }

    func finishAuthentication(responseJSON: Data) async throws -> FinishOutcome {
        authenticationFinishes += 1
        await onFinish?()
        return authenticationFinish
    }
}
