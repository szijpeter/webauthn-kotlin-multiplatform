import Combine
import Foundation
import WebAuthn
import WebAuthnFlow

@MainActor
final class DemoViewModel: ObservableObject {
    @Published private(set) var route: DemoRoute = .authentication
    @Published private(set) var ceremonyState: CeremonyState = .idle
    @Published private(set) var capabilities = PasskeyCapabilities()
    @Published private(set) var prfSessionState: PrfSessionState = .noSession
    @Published private(set) var decryptedText: String?
    @Published private(set) var prfStatus = "Run Sign In + PRF to derive an in-memory AES session key."
    @Published private var activePrfOperation: UUID?
    @Published private var message = "The answer is 42"
    private var isForeground = true

    var plaintext: String {
        get { message }
        set { if isForeground { message = newValue } }
    }

    let config: DemoConfiguration
    let logs: DebugLogStore

    private let passkeys: any PasskeyServing
    private let backend: any PasskeyBackend
    private let passkeyFlow: PasskeyFlow
    private let saltStore: PrfSaltStore
    private var prfSession: (any DemoCryptoSession)?
    private var ciphertext: DemoPrfCiphertext?
    private var activeCeremony: UUID?

    var prfBusy: Bool { activePrfOperation != nil }

    var supportsPRF: Bool { capabilities.supports(.prf) }
    var ceremonyActionsEnabled: Bool { ceremonyState.actionsEnabled && !prfBusy }

    init(
        config: DemoConfiguration,
        passkeys: any PasskeyServing,
        backend: any PasskeyBackend,
        logs: DebugLogStore = DebugLogStore(),
        saltStore: PrfSaltStore = PrfSaltStore(),
        loadCapabilitiesImmediately: Bool = true
    ) {
        self.config = config
        self.passkeys = passkeys
        self.backend = backend
        self.passkeyFlow = PasskeyFlow(client: passkeys)
        self.logs = logs
        self.saltStore = saltStore

        if loadCapabilitiesImmediately {
            Task { await loadCapabilities() }
        }
    }

    func register() async {
        await runCeremony(.register)
    }

    func signIn() async {
        await runCeremony(.signIn)
    }

    private func runCeremony(_ action: DemoAction) async {
        guard isForeground, ceremonyActionsEnabled, route == .authentication, !Task.isCancelled else { return }
        let id = UUID()
        activeCeremony = id
        defer {
            if activeCeremony == id { activeCeremony = nil }
        }
        func transitionIfActive(_ phase: PasskeyPhase) throws {
            guard activeCeremony == id else { throw CancellationError() }
            transition(action, to: CeremonyPhase(phase))
        }

        do {
            let result: CeremonyResult<FinishOutcome>
            switch action {
            case .register:
                result = try await passkeyFlow.register(
                    config,
                    backend: RegistrationFlowBackend(backend: backend),
                    onPhaseChanged: transitionIfActive
                )
            case .signIn:
                result = try await passkeyFlow.signIn(
                    config,
                    backend: AuthenticationFlowBackend(backend: backend),
                    onPhaseChanged: transitionIfActive
                )
            }
            guard activeCeremony == id else { return }
            try Task.checkCancellation()
            switch result {
            case .success(.verified):
                succeed(action)
                if action == .signIn { route = .main }
            case .success(.rejected):
                fail(action, DemoFailure(kind: .rejected, message: "The backend rejected the credential response."))
            case let .failure(failure):
                fail(action, .flow(failure))
            @unknown default:
                fail(action, .unknownFlowResult())
            }
        } catch {
            guard activeCeremony == id else { return }
            if error is CancellationError || Task.isCancelled {
                ceremonyState = .idle
            } else {
                failCurrent(action, error: error)
            }
        }
    }

    func loadCapabilities() async {
        logs.info("capabilities", "Loading capability hints")
        do {
            capabilities = try await passkeys.capabilities()
            logs.info(
                "capabilities",
                "loaded PRF=\(supportsPRF) reported=\(capabilities.reportedCount)"
            )
        } catch {
            capabilities = PasskeyCapabilities()
            logs.error("capabilities", "load failed: \(safeMessage(error))")
        }
    }

    private var canStartPRF: Bool {
        isForeground && !prfBusy && activeCeremony == nil && !Task.isCancelled
    }

    func signInWithPRF() async {
        guard canStartPRF else { return }
        guard supportsPRF else {
            applyPrfFailure("This device does not report PRF support.")
            return
        }
        let operationID = UUID()
        activePrfOperation = operationID
        logs.info("prf", "Sign In + PRF tapped")
        defer {
            if activePrfOperation == operationID { activePrfOperation = nil }
        }

        await detachSession()?.clear()
        guard activePrfOperation == operationID, !Task.isCancelled else { return }
        do {
            let salt = try saltStore.loadOrCreate(scope: "\(config.rpID):\(config.userHandle)")
            let options = try await backend.startAuthentication(config: config, prfSalt: salt)
            guard activePrfOperation == operationID else { return }
            try Task.checkCancellation()
            let authenticated = try await passkeys.authenticateWithPrf(optionsJSON: options, firstSalt: salt)
            guard activePrfOperation == operationID else {
                await authenticated.session.clear()
                return
            }
            // Own the key for cleanup during verification. Only a verified result enables its use.
            prfSession = authenticated.session
            try Task.checkCancellation()
            let outcome = try await backend.finishAuthentication(responseJSON: authenticated.responseJSON)
            guard activePrfOperation == operationID else { return }
            try Task.checkCancellation()
            switch outcome {
            case .verified:
                prfSessionState = .sessionReady
                prfStatus = "PRF session ready. Caller-owned salt is available."
                logs.info("prf", "PRF session ready after backend verification.")
            case .rejected:
                await detachSession()?.clear()
                guard activePrfOperation == operationID else { return }
                applyPrfFailure(DemoFailureKind.rejected.guidance)
            }
        } catch {
            guard activePrfOperation == operationID else { return }
            await detachSession()?.clear()
            guard activePrfOperation == operationID else { return }
            if error is CancellationError || Task.isCancelled {
                applyPrfFailure("PRF sign-in cancelled.")
            } else {
                applyPrfFailure("PRF sign-in failed. \(safeMessage(error))")
            }
        }
    }

    func encrypt() async {
        guard canStartPRF else { return }
        guard let prfSession else {
            applyPrfFailure("No PRF session. Run Sign In + PRF first.")
            return
        }
        guard !plaintext.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            applyPrfFailure("Enter plaintext before encryption.")
            return
        }
        let operationID = UUID()
        activePrfOperation = operationID
        defer {
            if activePrfOperation == operationID { activePrfOperation = nil }
        }
        do {
            let value = try await prfSession.encrypt(
                Data(plaintext.utf8),
                associatedData: Data("samples-swift-passkey".utf8)
            )
            guard activePrfOperation == operationID else { return }
            try Task.checkCancellation()
            ciphertext = value
            decryptedText = nil
            prfSessionState = .ciphertextReady
            prfStatus = "Encrypted \(plaintext.count) chars to \(value.ciphertext.count) bytes."
            logs.info("prf", prfStatus)
        } catch {
            guard activePrfOperation == operationID, !Task.isCancelled else { return }
            applyPrfFailure("Could not encrypt the message. Unlock a session and try again.")
        }
    }

    func decrypt() async {
        guard canStartPRF else { return }
        guard let prfSession else {
            applyPrfFailure("No PRF session. Run Sign In + PRF first.")
            return
        }
        guard let ciphertext else {
            applyPrfFailure("No ciphertext. Encrypt text first.")
            return
        }
        let operationID = UUID()
        activePrfOperation = operationID
        defer {
            if activePrfOperation == operationID { activePrfOperation = nil }
        }
        do {
            let plaintext = try await prfSession.decrypt(ciphertext)
            guard activePrfOperation == operationID else { return }
            try Task.checkCancellation()
            guard let decoded = String(data: plaintext, encoding: .utf8) else {
                throw DemoFailure(kind: .internalContract, message: "Decrypted bytes are not UTF-8.")
            }
            decryptedText = decoded
            prfStatus = "Decrypt succeeded."
            logs.info("prf", prfStatus)
        } catch {
            guard activePrfOperation == operationID, !Task.isCancelled else { return }
            applyPrfFailure("Could not decrypt the message. Check that you used the same passkey and saved data.")
        }
    }

    func clearPrfSession() async {
        await invalidatePrfSession()?.clear()
    }

    private func invalidatePrfSession() -> (any DemoCryptoSession)? {
        activePrfOperation = nil
        message = ""
        let previous = detachSession()
        prfStatus = "PRF session cleared."
        logs.info("session", prfStatus)
        return previous
    }

    private func detachSession() -> (any DemoCryptoSession)? {
        let previous = prfSession
        prfSession = nil
        ciphertext = nil
        decryptedText = nil
        prfSessionState = .noSession
        return previous
    }

    func foregrounded() {
        isForeground = true
    }

    // Invalidate synchronously so a queued callback cannot win the race with app suspension.
    @discardableResult
    func backgrounded() -> Task<Void, Never>? {
        isForeground = false
        activeCeremony = nil
        ceremonyState = .idle
        guard let previous = invalidatePrfSession() else { return nil }
        return Task { await previous.clear() }
    }

    func signOut() async {
        activeCeremony = nil
        ceremonyState = .idle
        route = .authentication
        logs.info("session", "Signed out")
        await clearPrfSession()
    }

    private func transition(_ action: DemoAction, to phase: CeremonyPhase) {
        ceremonyState = .inProgress(action: action, phase: phase)
        logs.info("ceremony", "\(action.rawValue) \(phase.rawValue)")
    }

    private func succeed(_ action: DemoAction) {
        ceremonyState = .success(action: action)
        logs.info("ceremony", "\(action.rawValue) success")
    }

    private func failCurrent(_ action: DemoAction, error: Error) {
        let failure: DemoFailure
        if case .inProgress(_, .platformPrompt) = ceremonyState {
            failure = .platform(error)
        } else if let known = error as? DemoFailure {
            failure = known
        } else {
            failure = DemoFailure(kind: .backend, message: safeMessage(error))
        }
        fail(action, failure)
    }

    private func fail(_ action: DemoAction, _ failure: DemoFailure) {
        ceremonyState = .failure(action: action, failure: failure)
        let message = "\(action.rawValue) failed [\(failure.kind.label)]"
        if failure.kind == .userCancelled {
            logs.warning("ceremony", message)
        } else {
            logs.error("ceremony", message)
        }
    }

    private func applyPrfFailure(_ message: String) {
        prfStatus = message
        logs.warning("prf", message)
    }

    private func safeMessage(_ error: Error) -> String {
        if case let BackendError.httpStatus(status, _) = error {
            return "The backend returned HTTP \(status)."
        }
        if let error = error as? URLError {
            return "Network error \(error.errorCode)."
        }
        if let error = error as? PasskeyClientError {
            return DemoFailure.platform(error).kind.guidance
        }
        return "The operation could not be completed."
    }
}
