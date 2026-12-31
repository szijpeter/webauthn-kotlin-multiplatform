package dev.webauthn.samples.composepasskey.domain.passkey

import dev.webauthn.model.AuthenticationExtensionsClientOutputs
import dev.webauthn.model.Base64UrlBytes
import dev.webauthn.model.RawAuthenticationResponse
import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.model.UserHandle
import dev.webauthn.model.ValidationResult
import dev.webauthn.network.kotlinx.AuthenticationStartPayload
import dev.webauthn.network.kotlinx.RegistrationStartPayload
import dev.webauthn.serialization.AuthenticationExtensionsClientInputsDto
import dev.webauthn.serialization.PrfExtensionInputDto
import dev.webauthn.serialization.PrfValuesDto

private const val DEMO_RP_NAME: String = "WebAuthn Kotlin MPP Sample Backend"

internal fun PasskeyDemoConfig.toRegistrationStartPayload(): RegistrationStartPayload {
    val stableUserHandle = normalizedUserHandle(userHandle)
    return RegistrationStartPayload(
        rpId = rpId,
        rpName = DEMO_RP_NAME,
        origin = origin,
        userName = userName,
        userDisplayName = userName,
        userHandle = stableUserHandle,
        residentKey = "required",
    )
}

internal fun PasskeyDemoConfig.toAuthenticationStartPayload(
    prfSalt: Base64UrlBytes? = null,
): AuthenticationStartPayload {
    return AuthenticationStartPayload(
        rpId = rpId,
        origin = origin,
        userName = null,
        extensions = prfSalt?.let { salt ->
            AuthenticationExtensionsClientInputsDto(
                prf = PrfExtensionInputDto(
                    eval = PrfValuesDto(first = salt.encoded()),
                ),
            )
        },
    )
}

// Keep local key material out of every finish request, including optional HTTP body logs.
private fun AuthenticationExtensionsClientOutputs.forServer() = copy(prf = prf?.copy(results = null))

internal fun RawAuthenticationResponse.withoutPrfResults() = copy(extensions = extensions?.forServer())

internal fun RawRegistrationResponse.withoutPrfResults() = copy(extensions = extensions?.forServer())

private fun normalizedUserHandle(configured: String): String {
    val candidate = configured.trim()
    if (candidate.isEmpty()) {
        return Base64UrlBytes.fromBytes("demo-user".encodeToByteArray()).encoded()
    }
    return when (UserHandle.parse(candidate)) {
        is ValidationResult.Valid -> candidate
        is ValidationResult.Invalid -> Base64UrlBytes.fromBytes(candidate.encodeToByteArray()).encoded()
    }
}
