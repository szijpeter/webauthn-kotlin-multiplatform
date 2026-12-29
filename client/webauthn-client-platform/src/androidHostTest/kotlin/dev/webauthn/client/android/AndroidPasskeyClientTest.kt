package dev.webauthn.client.android

import android.app.Activity
import android.content.Context
import android.os.Bundle
import androidx.credentials.CredentialManager
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.GetCredentialRequest
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialNoCreateOptionException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.exceptions.CreateCredentialInterruptedException
import dev.webauthn.client.PasskeyClientError
import dev.webauthn.client.CapabilitySupport
import dev.webauthn.client.PasskeyCapability
import dev.webauthn.client.PasskeyCreateOptions
import dev.webauthn.client.PasskeyResult
import dev.webauthn.client.PlatformCapability
import dev.webauthn.json.WebAuthnJsonCodec
import dev.webauthn.serialization.KotlinxWebAuthnJsonCodec
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.PublicKeyCredentialRequestOptions
import dev.webauthn.model.PublicKeyCredentialRpEntity
import dev.webauthn.model.PublicKeyCredentialUserEntity
import dev.webauthn.model.RpId
import dev.webauthn.model.Challenge
import dev.webauthn.model.UserHandle
import dev.webauthn.model.PublicKeyCredentialParameters
import dev.webauthn.model.PublicKeyCredentialType
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.PublicKeyCredential
import androidx.credentials.CustomCredential
import dev.webauthn.model.CredentialId
import dev.webauthn.model.PublicKeyCredentialDescriptor
import kotlinx.coroutines.runBlocking
import io.mockk.mockk
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.slot
import org.junit.Assert.assertTrue
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class AndroidPasskeyClientTest {
    private fun testClient(
        context: Context = mockk<Activity>(relaxed = true),
        credentialManager: CredentialManager = mockk(relaxed = true),
        codec: WebAuthnJsonCodec = KotlinxWebAuthnJsonCodec(),
    ): AndroidPasskeyClient = AndroidPasskeyClient(
        contextProvider = PasskeyPromptContextProvider { context },
        credentialManagerFactory = { credentialManager },
        codec = codec,
    )

    private fun validCreationOptions(): PublicKeyCredentialCreationOptions =
        PublicKeyCredentialCreationOptions(
            rp = PublicKeyCredentialRpEntity(RpId.parseOrThrow("example.com"), "name"),
            user = PublicKeyCredentialUserEntity(
                UserHandle.fromBytes(byteArrayOf(1)),
                "name",
                "display",
            ),
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            pubKeyCredParams = [
                PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, -7),
            ],
        )

    @Test
    fun capabilities_reports_conditional_create_as_supported() = runBlocking {
        val capabilities = testClient().capabilities()

        assertEquals(
            CapabilitySupport.SUPPORTED,
            capabilities.supportOf(PasskeyCapability.Platform(PlatformCapability.ConditionalCreate)),
        )
    }

    @Test
    fun createCredential_returns_InvalidOptions_when_pubKeyCredParams_is_empty() = runBlocking {
        val client = testClient()
        val options = PublicKeyCredentialCreationOptions(
            rp = PublicKeyCredentialRpEntity(RpId.parseOrThrow("example.com"), "name"),
            user = PublicKeyCredentialUserEntity(UserHandle.fromBytes(byteArrayOf(1)), "name", "display"),
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            pubKeyCredParams = emptyList()
        )
        val result = client.createCredential(options)
        assertTrue(result is PasskeyResult.Failure)
        assertTrue((result as PasskeyResult.Failure).error is PasskeyClientError.InvalidOptions)
    }

    @Test
    fun createCredential_returns_UserCancelled_on_cancellation_exception() = runBlocking {
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)

        coEvery { mockCredentialManager.createCredential(any<Context>(), any<CreatePublicKeyCredentialRequest>()) } throws CreateCredentialCancellationException("Cancelled")

        val options = PublicKeyCredentialCreationOptions(
            rp = PublicKeyCredentialRpEntity(RpId.parseOrThrow("example.com"), "name"),
            user = PublicKeyCredentialUserEntity(UserHandle.fromBytes(byteArrayOf(1)), "name", "display"),
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            pubKeyCredParams = listOf(PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, -7))
        )

        val result = client.createCredential(options)
        assertTrue("Result should be Failure but was $result", result is PasskeyResult.Failure)
        val failure = result as PasskeyResult.Failure
        assertTrue("Error should be UserCancelled but was ${failure.error}", failure.error is PasskeyClientError.UserCancelled)
    }

    @Test
    fun createCredential_returns_Platform_error_on_other_exception() = runBlocking {
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)

        coEvery { mockCredentialManager.createCredential(any<Context>(), any<CreatePublicKeyCredentialRequest>()) } throws CreateCredentialInterruptedException("Interrupted")

        val options = PublicKeyCredentialCreationOptions(
            rp = PublicKeyCredentialRpEntity(RpId.parseOrThrow("example.com"), "name"),
            user = PublicKeyCredentialUserEntity(UserHandle.fromBytes(byteArrayOf(1)), "name", "display"),
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            pubKeyCredParams = listOf(PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, -7))
        )

        val result = client.createCredential(options)
        assertTrue(result is PasskeyResult.Failure)
        val failure = result as PasskeyResult.Failure
        assertTrue(failure.error is PasskeyClientError.Platform)
        assertTrue(failure.error.message.contains("Interrupted"))
    }

    @Test
    fun getAssertion_allows_empty_allowCredentials() = runBlocking {
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)
        coEvery { mockCredentialManager.getCredential(any<Context>(), any<GetCredentialRequest>()) } throws GetCredentialCancellationException("Cancelled")

        val options = PublicKeyCredentialRequestOptions(
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            rpId = RpId.parseOrThrow("example.com"),
            allowCredentials = emptyList(),
        )
        val result = client.getAssertion(options)
        assertTrue(result is PasskeyResult.Failure)
        assertTrue((result as PasskeyResult.Failure).error is PasskeyClientError.UserCancelled)
    }

    @Test
    fun getAssertion_returns_UserCancelled_on_cancellation_exception() = runBlocking {
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)

        coEvery { mockCredentialManager.getCredential(any<Context>(), any<GetCredentialRequest>()) } throws GetCredentialCancellationException("Cancelled")

        val options = PublicKeyCredentialRequestOptions(
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            rpId = RpId.parseOrThrow("example.com"),
            allowCredentials = listOf(
                PublicKeyCredentialDescriptor(PublicKeyCredentialType.PUBLIC_KEY, CredentialId.fromBytes(byteArrayOf(1)))
            ),
        )

        val result = client.getAssertion(options)
        assertTrue(result is PasskeyResult.Failure)
        val failure = result as PasskeyResult.Failure
        assertTrue(failure.error is PasskeyClientError.UserCancelled)
    }

    @Test
    fun getAssertion_returns_NoCredential_on_NoCredentialException() = runBlocking {
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)

        coEvery { mockCredentialManager.getCredential(any<Context>(), any<GetCredentialRequest>()) } throws NoCredentialException("No creds")

        val options = PublicKeyCredentialRequestOptions(
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            rpId = RpId.parseOrThrow("example.com"),
            allowCredentials = listOf(
                PublicKeyCredentialDescriptor(PublicKeyCredentialType.PUBLIC_KEY, CredentialId.fromBytes(byteArrayOf(1)))
            ),
        )

        val result = client.getAssertion(options)
        assertTrue(result is PasskeyResult.Failure)
        val failure = result as PasskeyResult.Failure
        assertTrue(failure.error is PasskeyClientError.NoCredential)
        assertEquals("No passkey credential was available", failure.error.message)
    }

    @Test
    fun createCredential_returns_Success_on_valid_registration_response_json() = runBlocking {
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)

        coEvery {
            mockCredentialManager.createCredential(any<Context>(), any<CreatePublicKeyCredentialRequest>())
        } returns CreatePublicKeyCredentialResponse(VALID_REGISTRATION_RESPONSE_JSON)

        val options = PublicKeyCredentialCreationOptions(
            rp = PublicKeyCredentialRpEntity(RpId.parseOrThrow("example.com"), "name"),
            user = PublicKeyCredentialUserEntity(UserHandle.fromBytes(byteArrayOf(1)), "name", "display"),
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            pubKeyCredParams = listOf(PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, -7))
        )

        val result = client.createCredential(options)
        assertTrue(result is PasskeyResult.Success)
        val success = result as PasskeyResult.Success
        assertEquals("MzMzMzMzMzMzMzMzMzMzMw", success.value.credentialId.value.encoded())
    }

    @Test
    fun createCredential_with_conditional_options_forwards_request_flags() = runBlocking {
        val request = slot<CreatePublicKeyCredentialRequest>()
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)
        coEvery {
            mockCredentialManager.createCredential(any<Context>(), capture(request))
        } returns CreatePublicKeyCredentialResponse(VALID_REGISTRATION_RESPONSE_JSON)

        val result = client.createCredential(
            options = validCreationOptions(),
            createOptions = PasskeyCreateOptions.Conditional,
        )

        assertTrue("Result should be Success but was $result", result is PasskeyResult.Success)
        coVerify {
            mockCredentialManager.createCredential(any<Context>(), any<CreatePublicKeyCredentialRequest>())
        }
        assertTrue(request.captured.isConditional)
        assertTrue(request.captured.preferImmediatelyAvailableCredentials)
    }

    @Test
    fun createCredential_maps_missing_conditional_option_to_no_credential() = runBlocking {
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)
        coEvery {
            mockCredentialManager.createCredential(any<Context>(), any<CreatePublicKeyCredentialRequest>())
        } throws CreateCredentialNoCreateOptionException("No create option")

        val result = client.createCredential(
            options = validCreationOptions(),
            createOptions = PasskeyCreateOptions.Conditional,
        )

        assertTrue("Result should be Failure but was $result", result is PasskeyResult.Failure)
        val failure = result as PasskeyResult.Failure
        assertTrue(failure.error is PasskeyClientError.NoCredential)
        assertTrue(failure.error.message.contains("No credential creation option"))
    }

    @Test
    fun getAssertion_returns_Success_on_valid_authentication_response_json() = runBlocking {
        val validAuthJson = """{
          "id": "MzMzMzMzMzMzMzMzMzMzMw",
          "rawId": "MzMzMzMzMzMzMzMzMzMzMw",
          "response": {
            "clientDataJSON": "AQID",
            "authenticatorData": "REREREREREREREREREREREREREREREREREREREREREQFAAAAKg",
            "signature": "CQkJ"
          }
        }"""
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)

        coEvery { mockCredentialManager.getCredential(any<Context>(), any<GetCredentialRequest>()) } returns GetCredentialResponse(PublicKeyCredential(validAuthJson))

        val options = PublicKeyCredentialRequestOptions(
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            rpId = RpId.parseOrThrow("example.com"),
        )

        val result = client.getAssertion(options)
        assertTrue(result is PasskeyResult.Success)
        val success = result as PasskeyResult.Success
        assertEquals("MzMzMzMzMzMzMzMzMzMzMw", success.value.credentialId.value.encoded())
    }

    @Test
    fun createCredential_returns_Codec_error_on_malformed_json() = runBlocking {
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)

        coEvery { mockCredentialManager.createCredential(any<Context>(), any<CreatePublicKeyCredentialRequest>()) } returns CreatePublicKeyCredentialResponse("{}")

        val options = PublicKeyCredentialCreationOptions(
            rp = PublicKeyCredentialRpEntity(RpId.parseOrThrow("example.com"), "name"),
            user = PublicKeyCredentialUserEntity(UserHandle.fromBytes(byteArrayOf(1)), "name", "display"),
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            pubKeyCredParams = listOf(PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, -7))
        )

        val result = client.createCredential(options)
        assertTrue(result is PasskeyResult.Failure)
        val failure = result as PasskeyResult.Failure
        assertTrue(failure.error is PasskeyClientError.Codec)
        assertTrue(failure.error.message.contains("Failed to parse registration response JSON"))
    }

    @Test
    fun getAssertion_returns_Codec_error_on_malformed_json() = runBlocking {
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)

        coEvery { mockCredentialManager.getCredential(any<Context>(), any<GetCredentialRequest>()) } returns GetCredentialResponse(PublicKeyCredential("{}"))

        val options = PublicKeyCredentialRequestOptions(
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            rpId = RpId.parseOrThrow("example.com"),
        )

        val result = client.getAssertion(options)
        assertTrue(result is PasskeyResult.Failure)
        val failure = result as PasskeyResult.Failure
        assertTrue(failure.error is PasskeyClientError.Codec)
        assertTrue(failure.error.message.contains("Failed to parse authentication response JSON"))
    }

    @Test
    fun createCredential_returns_Codec_error_when_option_encoding_fails() = runBlocking {
        val codec = mockk<WebAuthnJsonCodec>(relaxed = true)
        every { codec.encodeCreationOptions(any()) } throws IllegalStateException("encoder failed")
        val client = testClient(codec = codec)
        val options = PublicKeyCredentialCreationOptions(
            rp = PublicKeyCredentialRpEntity(RpId.parseOrThrow("example.com"), "name"),
            user = PublicKeyCredentialUserEntity(UserHandle.fromBytes(byteArrayOf(1)), "name", "display"),
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            pubKeyCredParams = listOf(PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, -7)),
        )

        val result = client.createCredential(options)

        val failure = result as PasskeyResult.Failure
        assertTrue(failure.error is PasskeyClientError.Codec)
        assertTrue(failure.error.message.contains("encode"))
    }

    @Test
    fun createCredential_returns_Codec_error_when_response_decoding_fails() = runBlocking {
        val codec = mockk<WebAuthnJsonCodec>(relaxed = true)
        val realCodec = KotlinxWebAuthnJsonCodec()
        every { codec.encodeCreationOptions(any()) } answers {
            realCodec.encodeCreationOptions(args[0] as PublicKeyCredentialCreationOptions)
        }
        every { codec.decodeRegistrationResponse(any()) } throws IllegalStateException("decoder failed")
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        coEvery {
            mockCredentialManager.createCredential(any<Context>(), any<CreatePublicKeyCredentialRequest>())
        } returns CreatePublicKeyCredentialResponse("{}")
        val client = testClient(credentialManager = mockCredentialManager, codec = codec)
        val options = PublicKeyCredentialCreationOptions(
            rp = PublicKeyCredentialRpEntity(RpId.parseOrThrow("example.com"), "name"),
            user = PublicKeyCredentialUserEntity(UserHandle.fromBytes(byteArrayOf(1)), "name", "display"),
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            pubKeyCredParams = listOf(PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, -7)),
        )

        val result = client.createCredential(options)

        val failure = result as PasskeyResult.Failure
        assertTrue(failure.error is PasskeyClientError.Codec)
        assertTrue(failure.error.message.isNotBlank())
    }

    @Test
    fun getAssertion_returns_Platform_error_on_wrong_credential_type() = runBlocking {
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)

        coEvery { mockCredentialManager.getCredential(any<Context>(), any<GetCredentialRequest>()) } returns GetCredentialResponse(CustomCredential("type", Bundle()))

        val options = PublicKeyCredentialRequestOptions(
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            rpId = RpId.parseOrThrow("example.com"),
        )

        val result = client.getAssertion(options)
        assertTrue(result is PasskeyResult.Failure)
        val failure = result as PasskeyResult.Failure
        assertTrue(failure.error is PasskeyClientError.Platform)
        assertTrue(failure.error.message.contains("Unexpected credential type"))
    }

    @Test
    fun mapPlatformError_appends_rp_id_troubleshooting_hint_for_known_validation_failure() {
        val bridge = AndroidPasskeyPlatformBridge(
            contextProvider = PasskeyPromptContextProvider { mockk(relaxed = true) },
            credentialManagerFactory = { mockk(relaxed = true) },
            codec = KotlinxWebAuthnJsonCodec(),
        )

        val error = bridge.mapPlatformError(
            IllegalStateException("RP ID cannot be validated"),
        )

        assertTrue(error is PasskeyClientError.Platform)
        assertTrue(error.message.contains("assetlinks.json"))
        assertTrue(error.message.contains("SHA-256"))
    }

    @Test
    fun createCredential_returns_InvalidOptions_with_hint_for_known_validation_failure() = runBlocking {
        val mockCredentialManager = mockk<CredentialManager>(relaxed = true)
        val client = testClient(credentialManager = mockCredentialManager)

        coEvery { mockCredentialManager.createCredential(any<Context>(), any<CreatePublicKeyCredentialRequest>()) } throws
            IllegalArgumentException("RP ID cannot be validated")

        val options = PublicKeyCredentialCreationOptions(
            rp = PublicKeyCredentialRpEntity(RpId.parseOrThrow("example.com"), "name"),
            user = PublicKeyCredentialUserEntity(UserHandle.fromBytes(byteArrayOf(1)), "name", "display"),
            challenge = Challenge.fromBytes(ByteArray(32) { 0 }),
            pubKeyCredParams = listOf(PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, -7)),
        )

        val result = client.createCredential(options)
        assertTrue(result is PasskeyResult.Failure)
        val failure = result as PasskeyResult.Failure
        assertTrue(failure.error is PasskeyClientError.InvalidOptions)
        assertTrue(failure.error.message.contains("assetlinks.json"))
        assertTrue(failure.error.message.contains("SHA-256"))
    }

    @Test
    fun mapPlatformError_keeps_message_unchanged_when_not_rp_id_validation_failure() {
        val bridge = AndroidPasskeyPlatformBridge(
            contextProvider = PasskeyPromptContextProvider { mockk(relaxed = true) },
            credentialManagerFactory = { mockk(relaxed = true) },
            codec = KotlinxWebAuthnJsonCodec(),
        )

        val error = bridge.mapPlatformError(
            IllegalStateException("Service temporarily unavailable"),
        )

        assertTrue(error is PasskeyClientError.Platform)
        assertTrue(error.message.contains("Service temporarily unavailable"))
        assertFalse(error.message.contains("assetlinks.json"))
    }

    private companion object {
        const val VALID_REGISTRATION_RESPONSE_JSON: String = """{
          "id": "MzMzMzMzMzMzMzMzMzMzMw",
          "rawId": "MzMzMzMzMzMzMzMzMzMzMw",
          "response": {
            "clientDataJSON": "BAUG",
            "attestationObject": "o2NmbXRkbm9uZWhhdXRoRGF0YVhKRERERERERERERERERERERERERERERERERERERERERERBAAAACVVVVVVVVVVVVVVVVVVVVVUAEDMzMzMzMzMzMzMzMzMzMzOhAQJnYXR0U3RtdKA"
          }
        }"""
    }
}
