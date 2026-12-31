import Foundation
import UIKit

/// Native Swift facade for WebAuthn registration and authentication on iOS.
@MainActor
public final class PasskeyClient {
    /// Resolves the foreground window used to present a platform ceremony.
    public typealias PresentationAnchorProvider = @MainActor @Sendable () -> UIWindow?

    private let bridge: any PasskeyCoreBridge
    private var isPresenting = false
    private let presentationAnchorProvider: PresentationAnchorProvider

    /// Creates a client that resolves its presentation window immediately before each ceremony.
    public init(presentationAnchorProvider: @escaping PresentationAnchorProvider) {
        self.bridge = KmpPasskeyCoreBridge()
        self.presentationAnchorProvider = presentationAnchorProvider
    }

    /// Creates a client for a stable presentation window.
    public convenience init(presentationAnchor: UIWindow) {
        self.init { presentationAnchor }
    }

    init(
        bridge: any PasskeyCoreBridge,
        presentationAnchorProvider: @escaping PresentationAnchorProvider
    ) {
        self.bridge = bridge
        self.presentationAnchorProvider = presentationAnchorProvider
    }

    /// Creates a credential from UTF-8 WebAuthn creation-options JSON.
    ///
    /// Returns raw UTF-8 credential JSON, including extension outputs. Keep local PRF results
    /// off the wire. Use `PrfCryptoClient` for local key derivation.
    public func createCredential(optionsJSON: Data) async throws -> Data {
        let request = try Self.utf8String(from: optionsJSON)
        let result = try await withPresentation { window in
            try await bridge.createCredential(optionsJSON: request, presentationAnchor: window)
        }
        return try Self.responseData(from: result)
    }

    /// Gets an assertion from UTF-8 WebAuthn request-options JSON.
    ///
    /// Returns raw UTF-8 credential JSON, including extension outputs. Keep local PRF results
    /// off the wire. Use `PrfCryptoClient` for local key derivation.
    public func getAssertion(optionsJSON: Data) async throws -> Data {
        let request = try Self.utf8String(from: optionsJSON)
        let result = try await withPresentation { window in
            try await bridge.getAssertion(optionsJSON: request, presentationAnchor: window)
        }
        return try Self.responseData(from: result)
    }

    /// Returns the platform's current passkey capability snapshot.
    public func capabilities() async throws -> PasskeyCapabilities {
        try await bridge.capabilities()
    }

    func authenticateWithPrf(
        optionsJSON: Data,
        firstSalt: Data,
        secondSalt: Data?
    ) async throws -> BridgePrfAuthenticationResult {
        let request = try Self.utf8String(from: optionsJSON)
        return try await withPresentation { window in
            try await bridge.authenticateWithPrf(
                optionsJSON: request,
                firstSalt: firstSalt.base64URLEncodedString(),
                secondSalt: secondSalt?.base64URLEncodedString(),
                presentationAnchor: window
            )
        }
    }

    // Reserve the window before crossing the first suspension point into Kotlin.
    private func withPresentation<T>(_ operation: @MainActor (UIWindow) async throws -> T) async throws -> T {
        try Task.checkCancellation()
        guard !isPresenting else { throw PasskeyClientError.operationInProgress }
        guard let window = presentationAnchorProvider() else {
            throw PasskeyClientError.unavailablePresentationAnchor
        }
        isPresenting = true
        defer { isPresenting = false }
        let result = try await operation(window)
        try Task.checkCancellation()
        return result
    }

    private static func utf8String(from data: Data) throws -> String {
        guard let value = String(data: data, encoding: .utf8) else {
            throw PasskeyClientError.invalidUTF8
        }
        return value
    }

    private static func responseData(from result: BridgePasskeyResult) throws -> Data {
        if let response = result.responseJSON,
           result.errorCode == nil,
           result.errorMessage == nil,
           let data = response.data(using: .utf8) {
            return data
        }
        throw PasskeyClientError.bridge(code: result.errorCode, message: result.errorMessage)
    }
}

extension PasskeyClient: PasskeyClientProtocol {}
