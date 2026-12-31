package dev.webauthn.samples.backend

import dev.webauthn.client.CeremonyResult
import dev.webauthn.client.DefaultJsonPasskeyClient
import dev.webauthn.client.DefaultPasskeyClient
import dev.webauthn.client.PasskeyCapabilities
import dev.webauthn.client.PasskeyClientError
import dev.webauthn.client.PasskeyFlow
import dev.webauthn.client.PasskeyPlatformBridge
import dev.webauthn.client.PasskeyResult
import dev.webauthn.model.AuthenticatorAttachment
import dev.webauthn.model.Base64UrlBytes
import dev.webauthn.model.Origin
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.PublicKeyCredentialRequestOptions
import dev.webauthn.model.RawAuthenticationResponse
import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.model.ResidentKeyRequirement
import dev.webauthn.model.RpId
import dev.webauthn.model.ValidationResult
import dev.webauthn.model.getOrThrow
import dev.webauthn.network.KtorPasskeyRoutes
import dev.webauthn.network.kotlinx.DefaultPasskeyFinishResult
import dev.webauthn.network.kotlinx.KotlinxKtorPasskeyBackend
import dev.webauthn.network.kotlinx.KotlinxKtorPasskeyContractCodec
import dev.webauthn.network.kotlinx.RegistrationStartPayload
import dev.webauthn.serialization.KotlinxWebAuthnJsonCodec
import dev.webauthn.serialization.RegistrationResponseDto
import dev.webauthn.serialization.RegistrationResponsePayloadDto
import dev.webauthn.serialization.WebAuthnDtoMapper
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put

class CommunityConformanceE2eTest {
    private val codec = KotlinxWebAuthnJsonCodec()

    @Test
    fun attestationOptionsUseAuthoritativeServerConfiguration() = canary {
        val request = communityOptionsRequest(
            username = "2cKNGn1rOXC5_C0yR08W",
            displayName = "Lakeesha Hemstreet",
            attestation = "direct",
        )
        val response = postJson("/attestation/options", request)
        val body = response.bodyAsText()
        assertEquals(HttpStatusCode.OK, response.status)
        val responseBody = Json.parseToJsonElement(body).jsonObject
        assertEquals("ok", responseBody.getValue("status").jsonPrimitive.content)
        assertEquals("", responseBody.getValue("errorMessage").jsonPrimitive.content)
        val decoded = codec.decodeCreationOptions(body).getOrThrow()
        assertEquals("2cKNGn1rOXC5_C0yR08W", decoded.user.name)
        assertEquals("Lakeesha Hemstreet", decoded.user.displayName)
        assertEquals(64, decoded.user.id.value.bytes().size)
        assertEquals(FIXTURE_RP_ID, decoded.rp.id.value)
        assertEquals(FIXTURE_RP_NAME, decoded.rp.name)
        assertTrue(decoded.pubKeyCredParams.isNotEmpty())
        assertEquals("direct", responseBody.getValue("attestation").jsonPrimitive.content)
        assertEquals(ResidentKeyRequirement.DISCOURAGED, decoded.residentKey)
        assertEquals(AuthenticatorAttachment.CROSS_PLATFORM, decoded.authenticatorAttachment)
        val selection = responseBody.getValue("authenticatorSelection").jsonObject
        assertEquals("preferred", selection.getValue("userVerification").jsonPrimitive.content)
        assertFalse("untrusted" in selection)
        assertFalse("extensions" in responseBody)

        val secondResponse = postJson("/attestation/options", request)
        val second = codec.decodeCreationOptions(secondResponse.bodyAsText()).getOrThrow()
        assertEquals(decoded.user.id, second.user.id)
        assertNotEquals(decoded.challenge, second.challenge)
    }

    @Test
    fun rejectsMalformedOptionValuesBeforeRegistration() = canary {
        val payloads = [
            """{"username":42}""",
            """{"username":"arthur","userName":"ford"}""",
            """{"username":"arthur","displayName":"Arthur","userDisplayName":"Ford"}""",
            """{"username":"arthur","residentKey":false}""",
            """{"username":"arthur","authenticatorSelection":{"residentKey":"preferred","requireResidentKey":true}}""",
            """{"username":"arthur","residentKey":"required","authenticatorSelection":{"residentKey":"preferred"}}""",
            """{"username":"arthur","displayName":false}""",
            """{"username":"arthur","userName":0}""",
            """{"username":"arthur","attestation":"invalid"}""",
            """{"username":"arthur","authenticatorSelection":{"requireResidentKey":"true"}}""",
            """{"username":"arthur","authenticatorSelection":{"authenticatorAttachment":false}}""",
            """{"username":"arthur","authenticatorSelection":{"residentKey":"invalid"}}""",
            """{"username":"arthur","authenticatorSelection":{"userVerification":"invalid"}}""",
            """{"username":"arthur","attestation":true}""",
            """{"username":"arthur","authenticatorSelection":{"userVerification":42}}""",
        ]
        for (payload in payloads) {
            assertEquals(HttpStatusCode.BadRequest, postJson("/attestation/options", payload).status, payload)
        }
    }

    @Test
    fun malformedRegistrationRequestsReturnClientErrors() = canary {
        val payloads = [
            "{}",
            """{"username":{}}""",
            """{"username":"arthur","attestation":{}}""",
            """["unexpected"]""",
            "{",
            """{"username":"arthur","authenticatorSelection":[]}""",
            """{"username":"arthur","authenticatorSelection":{"userVerification":{}}}""",
        ]
        for (route in ["/attestation/options", "/attestation/result"]) {
            for (payload in payloads) {
                val response = postJson(route, payload)
                assertEquals(HttpStatusCode.BadRequest, response.status, "$route $payload: ${response.bodyAsText()}")
                val body = Json.parseToJsonElement(response.bodyAsText()).jsonObject
                assertEquals("failed", body.getValue("status").jsonPrimitive.content)
            }
        }
    }

    @Test
    fun directRegistrationE2eUsesSharedClientAndJsonFacade() = canary {
        val request = communityOptionsRequest("arthur", "Arthur Dent", "none", useLegacyResidentKey = false)
        val optionsResponse = postJson("/attestation/options", request)
        val optionsJson = optionsResponse.bodyAsText()
        val jsonClient = DefaultJsonPasskeyClient(
            passkeyClient = DefaultPasskeyClient(FixtureRegistrationBridge(FIXTURE_ORIGIN)),
            codec = codec,
        )
        val credentialJson = when (val result = jsonClient.createCredentialJson(optionsJson)) {
            is PasskeyResult.Success -> result.value
            is PasskeyResult.Failure -> error("Client registration failed: ${result.error.message}")
        }

        val credentialPayload = Json.parseToJsonElement(credentialJson).jsonObject
        val incomplete = JsonObject(credentialPayload - "type")
        assertEquals(HttpStatusCode.BadRequest, postJson("/attestation/result", incomplete.toString()).status)
        val idOnlyCredentialPayload = buildJsonObject {
            put("id", credentialPayload.getValue("id"))
            put("type", credentialPayload.getValue("type"))
            put("response", credentialPayload.getValue("response"))
        }
        assertEquals(setOf("id", "type", "response"), idOnlyCredentialPayload.keys)

        val mixed = postJson("/attestation/result", """{"id":"ambiguous","response":$credentialPayload}""")
        assertEquals(HttpStatusCode.BadRequest, mixed.status)
        val finishResponse = postJson("/attestation/result", idOnlyCredentialPayload.toString())
        val finishBody = Json.parseToJsonElement(finishResponse.bodyAsText()).jsonObject

        assertEquals(HttpStatusCode.OK, finishResponse.status)
        assertEquals("ok", finishBody.getValue("status").jsonPrimitive.content)
        assertEquals(FIXTURE_CREDENTIAL_ID, finishBody.getValue("credentialId").jsonPrimitive.content)
        val replay = postJson("/attestation/result", idOnlyCredentialPayload.toString())
        assertEquals(HttpStatusCode.BadRequest, replay.status)
    }

    @Test
    fun freshChallengeCannotReassignAnExistingCredential() = canary {
        suspend fun options(name: String) = codec.decodeCreationOptions(
            postJson("/attestation/options", """{"username":"$name"}""").bodyAsText(),
        ).getOrThrow()

        val bridge = FixtureRegistrationBridge(FIXTURE_ORIGIN)
        suspend fun register(name: String): HttpStatusCode {
            val response = bridge.createCredential(options(name))
            val body = KotlinxKtorPasskeyContractCodec().encodeRegistrationFinish(Unit, response)
            return postJson("/attestation/result", body).status
        }

        assertEquals(HttpStatusCode.OK, register("arthur"))
        assertEquals(HttpStatusCode.BadRequest, register("ford"))
        assertEquals(FIXTURE_CREDENTIAL_ID, options("arthur").excludeCredentials.single().id.value.encoded())
        assertTrue(options("ford").excludeCredentials.isEmpty())
    }

    @Test
    fun passkeyFlowCanRunRegistrationThroughConformanceRouteOverrides() = canary {
        val backend = KotlinxKtorPasskeyBackend(
            httpClient = client,
            endpointBase = "",
            routes = KtorPasskeyRoutes(
                registerOptionsPath = "/attestation/options",
                registerFinishPath = "/attestation/result",
            ),
        )
        val startPayload = RegistrationStartPayload(
            rpId = FIXTURE_RP_ID,
            rpName = FIXTURE_RP_ID,
            origin = FIXTURE_ORIGIN,
            userName = "ford",
            userDisplayName = "Ford Prefect",
            userHandle = Base64UrlBytes.fromBytes("ford".encodeToByteArray()).encoded(),
        )
        val flow = PasskeyFlow(
            DefaultPasskeyClient(FixtureRegistrationBridge(FIXTURE_ORIGIN)),
        )
        val result = flow.register(startPayload, backend.registrationBackend())

        assertEquals(
            CeremonyResult.Success(DefaultPasskeyFinishResult.Verified),
            result,
        )
    }

    @Test
    fun bothRequestFormatsReturnModernResidentKeyOptions() = canary {
        val forms = listOf(
            """{"username":"ford","authenticatorSelection":{"requireResidentKey":true}}""",
            """{"userName":"ford","residentKey":"required"}""",
            """{"username":"ford","authenticatorSelection":{"residentKey":"required","requireResidentKey":true}}""",
        )
        for (form in forms) {
            val result = postJson("/attestation/options", form)
            assertEquals(HttpStatusCode.OK, result.status)
            val options = codec.decodeCreationOptions(result.bodyAsText()).getOrThrow()
            assertEquals(ResidentKeyRequirement.REQUIRED, options.residentKey)
        }
    }

    @Test
    fun canaryAndDemoChallengesAreIndependent() = canary {
        val codec = KotlinxKtorPasskeyContractCodec()
        val options = postJson("/attestation/options", """{"username":"ford"}""")
        val decoded = codec.decodeRegistrationStart(options.bodyAsText()).getOrThrow().options
        val response = FixtureRegistrationBridge(FIXTURE_ORIGIN).createCredential(decoded)
        val body = codec.encodeRegistrationFinish(Unit, response)
        assertEquals(HttpStatusCode.BadRequest, postJson("/webauthn/registration/finish", body).status)
        assertEquals(HttpStatusCode.OK, postJson("/attestation/result", body).status)

        val input = RegistrationStartPayload(FIXTURE_RP_ID, FIXTURE_RP_NAME, FIXTURE_ORIGIN, "ford", "Ford", "AQID")
        val start = postJson("/webauthn/registration/start", codec.encodeRegistrationStart(input))
        val ordinary = codec.decodeRegistrationStart(start.bodyAsText()).getOrThrow().options
        val other = FixtureRegistrationBridge(FIXTURE_ORIGIN).createCredential(ordinary)
        val normalBody = codec.encodeRegistrationFinish(Unit, other)
        assertEquals(HttpStatusCode.BadRequest, postJson("/attestation/result", normalBody).status)
        assertEquals(HttpStatusCode.OK, postJson("/webauthn/registration/finish", normalBody).status)
    }

    @Test
    fun wrongOriginAndMismatchedIdsAreRejected() = canary {
        val start = postJson("/attestation/options", """{"username":"ford"}""")
        val options = codec.decodeCreationOptions(start.bodyAsText()).getOrThrow()
        val other = FixtureRegistrationBridge("https://other.test").createCredential(options)
        val body = KotlinxKtorPasskeyContractCodec().encodeRegistrationFinish(Unit, other)
        val mismatched = body.replaceFirst(FIXTURE_CREDENTIAL_ID, "AQID")
        assertNotEquals(body, mismatched)
        val cases = listOf(mismatched to "Invalid registration request", body to "Registration verification failed")
        for ((request, message) in cases) {
            val result = postJson("/attestation/result", request)
            assertEquals(HttpStatusCode.BadRequest, result.status)
            val error = Json.parseToJsonElement(result.bodyAsText()).jsonObject
            assertEquals("failed", error.getValue("status").jsonPrimitive.content)
            assertEquals(message, error.getValue("errorMessage").jsonPrimitive.content)
        }
    }

    private suspend fun ApplicationTestBuilder.postJson(path: String, body: String) = client.post(path) {
        contentType(ContentType.Application.Json)
        setBody(body)
    }

    private fun canary(block: suspend ApplicationTestBuilder.() -> Unit) = testApplication {
        application { installSampleBackend(registrationService(), authenticationService(), sampleConfig()) }
        block()
    }

    private fun sampleConfig(): SampleBackendConfig = SampleBackendConfig(
        communityConformance = CommunityConformanceConfig(
            rpId = RpId.parseOrThrow(FIXTURE_RP_ID),
            rpName = FIXTURE_RP_NAME,
            origin = Origin.parseOrThrow(FIXTURE_ORIGIN),
        ),
    )

    private fun communityOptionsRequest(
        username: String,
        displayName: String,
        attestation: String,
        useLegacyResidentKey: Boolean = true,
    ): String =
        buildJsonObject {
            put("username", username)
            put("displayName", displayName)
            put("attestation", attestation)
            put("rpId", "client-controlled.invalid")
            put("rpName", "Client-controlled RP")
            put("origin", "https://client-controlled.invalid")
            put(
                "authenticatorSelection",
                buildJsonObject {
                    if (useLegacyResidentKey) {
                        put("requireResidentKey", false)
                        put("untrusted", "drop me")
                        put("authenticatorAttachment", "cross-platform")
                    } else {
                        put("residentKey", "preferred")
                    }
                    put("userVerification", "preferred")
                },
            )
            put(
                "extensions",
                buildJsonObject {
                    put("example.extension", true)
                },
            )
        }.toString()

    private inner class FixtureRegistrationBridge(
        private val origin: String,
    ) : PasskeyPlatformBridge {
        override suspend fun createCredential(options: PublicKeyCredentialCreationOptions): RawRegistrationResponse {
            val dto = RegistrationResponseDto(
                id = FIXTURE_CREDENTIAL_ID,
                rawId = FIXTURE_CREDENTIAL_ID,
                response = RegistrationResponsePayloadDto(
                    clientDataJson = clientDataJson(
                        type = "webauthn.create",
                        challenge = options.challenge.value.encoded(),
                        origin = origin,
                    ),
                    attestationObject = FIXTURE_ATTESTATION_OBJECT,
                ),
            )
            return when (val result = WebAuthnDtoMapper.toRawModel(dto)) {
                is ValidationResult.Valid -> result.value
                is ValidationResult.Invalid -> error("Fixture registration response is invalid: ${result.errors}")
            }
        }

        override suspend fun getAssertion(options: PublicKeyCredentialRequestOptions): RawAuthenticationResponse {
            error("Assertion generation needs a signing software authenticator and is intentionally outside this first CI slice.")
        }

        override fun mapPlatformError(throwable: Throwable): PasskeyClientError =
            PasskeyClientError.Platform(throwable.message ?: "fixture bridge failure")

        override suspend fun capabilities(): PasskeyCapabilities =
            PasskeyCapabilities()

        private fun clientDataJson(
            type: String,
            challenge: String,
            origin: String,
        ): String {
            val rawJson = Json.encodeToString(
                buildJsonObject {
                    put("type", type)
                    put("challenge", challenge)
                    put("origin", origin)
                },
            )
            return Base64UrlBytes.fromBytes(rawJson.encodeToByteArray()).encoded()
        }
    }

    private companion object {
        private const val FIXTURE_RP_ID = "localhost"
        private const val FIXTURE_RP_NAME = "WebAuthn Kotlin registration canary"
        private const val FIXTURE_ORIGIN = "https://localhost:8080"
        private const val FIXTURE_CREDENTIAL_ID = "adnJdzQQOzHT8aobzfRCfA"
        private const val FIXTURE_ATTESTATION_OBJECT =
            "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YViUSZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2NdAAAAAOqbjWZNAR0hPOS2tIy1ddQAEGnZyXc0EDsx0_GqG830QnylAQIDJiABIVggd-XJL5odWHADN7Ayg5vk1LfCsAGqC9gpXHMtgtehFjoiWCAnkr58JQNicaTRIf7zALTm0G5Jh1BSTjlfi0HE05IyDA"
    }
}
