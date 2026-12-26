@file:OptIn(dev.webauthn.model.ExperimentalWebAuthnL3Api::class)

package dev.webauthn.client.swift

import dev.webauthn.client.PasskeyClient
import dev.webauthn.client.PasskeyResult
import dev.webauthn.json.WebAuthnJsonCodec
import dev.webauthn.model.AuthenticationExtensionsClientInputs
import dev.webauthn.model.AuthenticationExtensionsPRFValues
import dev.webauthn.model.Base64UrlBytes
import dev.webauthn.model.PrfExtensionInput
import dev.webauthn.model.RawAuthenticationResponse
import dev.webauthn.model.ValidationResult
import dev.webauthn.model.getOrNull
import dev.webauthn.runtime.rethrowCancellationOrFatal
import dev.webauthn.serialization.KotlinxWebAuthnJsonCodec

/** Stable PRF authentication result exported only to the internal Swift adapter. */
public class SwiftPrfAuthenticationBridgeResult internal constructor(
    public val responseJson: String?,
    public val firstResultBase64Url: String?,
    public val secondResultBase64Url: String?,
    public val errorCode: String?,
    public val errorMessage: String?,
) {
    public val isSuccess: Boolean
        get() = responseJson != null && firstResultBase64Url != null &&
            errorCode == null && errorMessage == null
}

private const val PRF_OUTPUT_BYTES = 32

internal class SwiftPrfBridge(
    private val passkeyClient: PasskeyClient,
    private val codec: WebAuthnJsonCodec = KotlinxWebAuthnJsonCodec(),
) {
    suspend fun authenticate(
        requestJson: String,
        firstSaltBase64Url: String,
        secondSaltBase64Url: String?,
    ): SwiftPrfAuthenticationBridgeResult {
        val options = when (val decoded = codec.decodeRequestOptions(requestJson)) {
            is ValidationResult.Valid -> decoded.value
            is ValidationResult.Invalid -> {
                return prfFailure("invalidOptions", "Authentication options JSON is invalid.")
            }
        }
        val first = Base64UrlBytes.parse(firstSaltBase64Url).getOrNull()
            ?: return prfFailure("invalidOptions", "The first PRF salt is invalid.")
        val second = secondSaltBase64Url?.let {
            Base64UrlBytes.parse(it).getOrNull()
                ?: return prfFailure("invalidOptions", "The second PRF salt is invalid.")
        }
        val salts = AuthenticationExtensionsPRFValues(first, second)
        val extensions = options.extensions ?: AuthenticationExtensionsClientInputs()
        val existing = extensions.prf
        if (existing?.evalByCredential != null || (existing?.eval != null && existing.eval != salts)) {
            return prfFailure("invalidOptions", "Options conflict with the caller's PRF salts.")
        }
        val optionsWithPrf = options.copy(extensions = extensions.copy(prf = PrfExtensionInput(eval = salts)))

        return when (val result = passkeyClient.getAssertion(optionsWithPrf)) {
            is PasskeyResult.Failure -> result.error.toSwiftBridgeFailure().let { failure ->
                prfFailure(failure.code, failure.message)
            }

            is PasskeyResult.Success -> encodeResponse(result.value, second != null)
        }
    }

    @Suppress("TooGenericExceptionCaught")
    private fun encodeResponse(
        response: RawAuthenticationResponse,
        secondRequested: Boolean,
    ): SwiftPrfAuthenticationBridgeResult {
        val outputs = response.extensions
        val prfResults = outputs?.prf?.results
            ?: return prfFailure("invalidOptions", "The authenticator returned no PRF results.")
        if (prfResults.first.bytes().size != PRF_OUTPUT_BYTES ||
            (prfResults.second != null) != secondRequested ||
            prfResults.second?.let { it.bytes().size != PRF_OUTPUT_BYTES } == true
        ) {
            return prfFailure("bridgeContract", "The authenticator returned unexpected PRF output.")
        }
        return try {
            // WebAuthn §9.2.1: keep local key material out of the server-bound assertion.
            val assertion = response.copy(extensions = outputs.copy(prf = null))
            SwiftPrfAuthenticationBridgeResult(
                responseJson = codec.encodeAuthenticationResponse(assertion),
                firstResultBase64Url = prfResults.first.encoded(),
                secondResultBase64Url = prfResults.second?.encoded(),
                errorCode = null,
                errorMessage = null,
            )
        } catch (error: Throwable) {
            error.rethrowCancellationOrFatal()
            prfFailure("codec", "Failed to encode authentication response JSON.")
        }
    }
}

internal fun prfFailure(code: String, message: String): SwiftPrfAuthenticationBridgeResult =
    SwiftPrfAuthenticationBridgeResult(
        responseJson = null,
        firstResultBase64Url = null,
        secondResultBase64Url = null,
        errorCode = code,
        errorMessage = message,
    )
