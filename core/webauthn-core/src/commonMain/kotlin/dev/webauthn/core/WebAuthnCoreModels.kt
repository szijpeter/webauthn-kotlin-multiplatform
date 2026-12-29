package dev.webauthn.core

import dev.webauthn.model.AuthenticationExtensionsClientInputs
import dev.webauthn.model.AuthenticationExtensionsClientOutputs
import dev.webauthn.model.AuthenticationResponse
import dev.webauthn.model.Challenge
import dev.webauthn.model.CollectedClientData
import dev.webauthn.model.CredentialId
import dev.webauthn.model.ExperimentalWebAuthnL3Api
import dev.webauthn.model.Origin
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.PublicKeyCredentialRequestOptions
import dev.webauthn.model.RegistrationResponse
import dev.webauthn.model.RpId
import dev.webauthn.model.UserVerificationRequirement
import dev.webauthn.model.ValidationResult
import dev.webauthn.model.WebAuthnExtension

/** WebAuthn ceremony discriminator used for challenge lifecycle management. */
public enum class CeremonyType {
    REGISTRATION,
    AUTHENTICATION,
    /** One-use registration issued after the RP authenticated the account by another method. */
    CONDITIONAL_REGISTRATION,
}

/**
 * Represents the state required to bridge WebAuthn Level 3 Registration/Authentication
 * ceremonies across disparate request lifecycles.
 */
public data class ChallengeSession(
    public val challenge: Challenge,
    public val rpId: RpId,
    public val origin: Origin,
    public val userName: String?,
    public val createdAtEpochMs: Long,
    public val expiresAtEpochMs: Long,
    public val type: CeremonyType,
    public val extensions: AuthenticationExtensionsClientInputs? = null,
    public val userVerification: UserVerificationRequirement? = null,
)

/** Input contract for W3C WebAuthn L3 §7.1 registration validation steps. */
public data class RegistrationValidationInput(
    public val options: PublicKeyCredentialCreationOptions,
    public val response: RegistrationResponse,
    public val clientData: CollectedClientData,
    public val expectedOrigin: Origin,
    public val allowedOrigins: Set<Origin> = [],
    public val userVerificationPolicy: UserVerificationPolicy = UserVerificationPolicy.PREFERRED,
)

/** Input contract for W3C WebAuthn L3 §7.2 authentication validation steps. */
public data class AuthenticationValidationInput(
    public val options: PublicKeyCredentialRequestOptions,
    public val response: AuthenticationResponse,
    public val clientData: CollectedClientData,
    public val expectedOrigin: Origin,
    public val allowedOrigins: Set<Origin> = [],
    public val previousSignCount: Long,
    public val userVerificationPolicy: UserVerificationPolicy = UserVerificationPolicy.PREFERRED,
)

/** Output model produced by successful registration validation. */
public data class RegistrationValidationOutput(
    public val credentialId: CredentialId,
    public val signCount: Long,
    public val extensions: AuthenticationExtensionsClientOutputs? = null,
)

/** Output model produced by successful authentication validation. */
public data class AuthenticationValidationOutput(
    public val credentialId: CredentialId,
    public val signCount: Long,
    public val extensions: AuthenticationExtensionsClientOutputs? = null,
)

/** Extension validation hook for optional WebAuthn Level 3 client extension processing. */
@ExperimentalWebAuthnL3Api
@MustUseReturnValues
public interface WebAuthnExtensionHook {
    /** Validates extension input/output consistency for registration ceremonies. */
    public fun validateRegistrationExtensions(
        inputs: AuthenticationExtensionsClientInputs?,
        outputs: AuthenticationExtensionsClientOutputs?,
    ): ValidationResult<Unit>

    /** Validates extension input/output consistency for authentication ceremonies. */
    public fun validateAuthenticationExtensions(
        inputs: AuthenticationExtensionsClientInputs?,
        outputs: AuthenticationExtensionsClientOutputs?,
    ): ValidationResult<Unit>
}

/** 
 * Extension validation hook that maps explicitly to a single W3C WebAuthn protocol extension. 
 *
 * Use this interface when implementing logic targeting exactly one extension 
 * (e.g. `PrfExtensionHook`, `LargeBlobExtensionHook`). 
 * For structural/composite hooks, implement [WebAuthnExtensionHook] directly.
 */
@ExperimentalWebAuthnL3Api
public interface TargetedExtensionHook : WebAuthnExtensionHook {
    /** The specific W3C protocol extension this hook targets. */
    public val extension: WebAuthnExtension
}
