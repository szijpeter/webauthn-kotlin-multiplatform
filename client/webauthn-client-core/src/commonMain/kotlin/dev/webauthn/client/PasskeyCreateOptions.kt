package dev.webauthn.client

/** How a passkey creation request should be presented to the credential provider. */
public enum class PasskeyCreateOptions {
    /** Explicit, user-initiated registration. */
    Default,

    /** A best-effort upgrade immediately after password sign-in. Never opens an explicit fallback. */
    Conditional,
}
