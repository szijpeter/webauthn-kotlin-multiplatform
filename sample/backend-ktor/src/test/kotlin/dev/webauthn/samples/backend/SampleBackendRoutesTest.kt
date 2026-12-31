package dev.webauthn.samples.backend

import dev.webauthn.model.Base64UrlBytes
import dev.webauthn.model.CosePublicKey
import dev.webauthn.model.CredentialId
import dev.webauthn.model.Origin
import dev.webauthn.model.RpId
import dev.webauthn.model.UserHandle
import dev.webauthn.model.getOrThrow
import dev.webauthn.serialization.KotlinxWebAuthnJsonCodec
import dev.webauthn.server.AttestationPolicy
import dev.webauthn.server.AuthenticationService
import dev.webauthn.server.AuthenticationStartRequest
import dev.webauthn.server.InMemoryChallengeStore
import dev.webauthn.server.InMemoryCredentialStore
import dev.webauthn.server.InMemoryUserAccountStore
import dev.webauthn.server.RegistrationService
import dev.webauthn.server.StoredCredential
import dev.webauthn.server.crypto.JvmRpIdHasher
import dev.webauthn.server.crypto.JvmSignatureVerifier
import dev.webauthn.server.crypto.StrictAttestationVerifier
import io.ktor.client.request.basicAuth
import io.ktor.client.request.bearerAuth
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.server.testing.testApplication
import java.util.UUID
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class SampleBackendRoutesTest {
    @Test
    fun sampleBackendRoutesExposeHealthAndAssociationFiles() = testApplication {
        application {
            installSampleBackend(
                registrationService = registrationService(),
                authenticationService = authenticationService(),
                config = SampleBackendConfig(
                    port = 8080,
                    androidPackageName = "dev.webauthn.samples.composepasskey.android",
                    androidSha256 = "AB:CD",
                    iosAppId = "TEAMID.dev.webauthn.samples.composepasskey",
                    attestationPolicy = AttestationPolicy.None,
                ),
            )
        }

        assertEquals(HttpStatusCode.NotFound, client.post("/webauthn/upgrade/start").status)
        val healthPayload = Json.parseToJsonElement(client.get("/health").bodyAsText()).jsonObject
        assertEquals("ok", healthPayload.getValue("status").jsonPrimitive.content)

        val assetLinksPayload = Json.parseToJsonElement(
            client.get("/.well-known/assetlinks.json").bodyAsText(),
        ).jsonArray
        assertEquals(1, assetLinksPayload.size)
        val relation = assetLinksPayload[0].jsonObject.getValue("relation").jsonArray.map { it.jsonPrimitive.content }
        assertTrue(relation.contains("delegate_permission/common.handle_all_urls"))
        assertTrue(relation.contains("delegate_permission/common.get_login_creds"))
        assertEquals(
            "dev.webauthn.samples.composepasskey.android",
            assetLinksPayload[0].jsonObject
                .getValue("target").jsonObject
                .getValue("package_name").jsonPrimitive.content,
        )

        val wellKnownAasa = Json.parseToJsonElement(
            client.get("/.well-known/apple-app-site-association").bodyAsText(),
        ).jsonObject
        assertEquals(
            "TEAMID.dev.webauthn.samples.composepasskey",
            wellKnownAasa.getValue("webcredentials").jsonObject
                .getValue("apps").jsonArray
                .first()
                .jsonPrimitive.content,
        )

        val rootAasa = Json.parseToJsonElement(
            client.get("/apple-app-site-association").bodyAsText(),
        ).jsonObject
        assertEquals(
            "TEAMID.dev.webauthn.samples.composepasskey",
            rootAasa.getValue("webcredentials").jsonObject
                .getValue("apps").jsonArray
                .first()
                .jsonPrimitive.content,
        )

        val cliBrowserPage = client.get("/webauthn/cli/browser").bodyAsText()
        assertTrue(cliBrowserPage.contains("Passkey CLI Browser Handoff"))
        assertTrue(cliBrowserPage.contains("navigator.credentials.create"))
        assertTrue(cliBrowserPage.contains("navigator.credentials.get"))

        assertEquals(HttpStatusCode.NotFound, client.post("/attestation/options").status)
        assertEquals(HttpStatusCode.NotFound, client.post("/attestation/result").status)
    }

    @Test
    fun passwordUpgradeBindsTheConfiguredAccountAndConsumesOnlyTheLatestSession() = testApplication {
        val secret = UUID.randomUUID().toString()
        val config = SampleBackendConfig(upgradeUser = "alice", upgradeRpId = "example.test")
        application { installSampleBackend(registrationService(), authenticationService(), config, secret) }

        suspend fun start(password: String = secret, origin: String = "https://example.test") =
            client.post("/webauthn/upgrade/start") {
                basicAuth("alice", password)
                header("X-WebAuthn-Origin", origin)
            }

        suspend fun finish(token: String) = client.post("/webauthn/upgrade/finish") {
            bearerAuth(token)
            contentType(ContentType.Application.Json)
            setBody("""{"response":{"id":"AQ","rawId":"AQ","type":"public-key",
                "response":{"clientDataJSON":"AA","attestationObject":"AA"}}}""")
        }

        assertEquals(HttpStatusCode.Unauthorized, start(password = "wrong").status)
        assertEquals(HttpStatusCode.Forbidden, start(origin = "https://other.test").status)
        val first = start()
        assertEquals(HttpStatusCode.OK, first.status)
        assertEquals("no-store", first.headers[HttpHeaders.CacheControl])
        val options = Json.parseToJsonElement(first.bodyAsText()).jsonObject
        assertEquals("alice", options.getValue("user").jsonObject.getValue("name").jsonPrimitive.content)
        assertEquals("example.test", options.getValue("rp").jsonObject.getValue("id").jsonPrimitive.content)
        val token = checkNotNull(start().headers["X-Upgrade-Session"])
        assertEquals(HttpStatusCode.Unauthorized, finish(checkNotNull(first.headers["X-Upgrade-Session"])).status)
        assertEquals(HttpStatusCode.BadRequest, finish(token).status)
        assertEquals(HttpStatusCode.Unauthorized, finish(token).status)
    }

    @Test
    fun restoreSessionUsesSelectedPasskeyOwnerEvenWhenDemoProfileIsAlice() = testApplication {
        val config = SampleBackendConfig(androidSha256 = "01".repeat(32), upgradeUser = "alice")
        val rp = RpId.parseOrThrow(config.upgradeRpId)
        val origin = checkNotNull(RestoreSessions(config).androidOrigin)
        val passkeys = InMemoryCredentialStore()
        val bob = UserHandle.fromBytes("bob".encodeToByteArray())
        val id = CredentialId.fromBytes(byteArrayOf(1, 2))
        passkeys.save(StoredCredential(id, bob, rp, CosePublicKey.fromBytes(byteArrayOf(1)), 0))
        val auth = AuthenticationService(
            InMemoryChallengeStore(), passkeys, InMemoryUserAccountStore(),
            signatureVerifier = { _, _, _, _ -> true },
            rpIdHasher = JvmRpIdHasher(),
            clientDataDecoder = KotlinxWebAuthnJsonCodec(),
        )
        application { installSampleBackend(registrationService(), auth, config, passkeys = passkeys) }
        val start = auth.start(AuthenticationStartRequest(rp, origin)).getOrThrow()
        val response = demoAssertion(id, rp, origin, start.challenge.value.encoded())
        suspend fun login() = client.post("/webauthn/restore/session") {
            contentType(ContentType.Application.Json)
            setBody(response)
        }
        val path = "/webauthn/restore/registration/start"
        assertEquals(HttpStatusCode.Unauthorized, client.post(path).status)
        val token = checkNotNull(login().headers["X-Restore-Session"])
        assertEquals(HttpStatusCode.Unauthorized, login().status)
        suspend fun create() = client.post(path) {
            bearerAuth(token)
            contentType(ContentType.Application.Json)
            setBody("""{"userName":"alice","userHandle":"AQID"}""")
        }
        val options = KotlinxWebAuthnJsonCodec().decodeCreationOptions(create().bodyAsText()).getOrThrow()
        assertEquals(bob, options.user.id)
        assertTrue(options.excludeCredentials.isEmpty())
        assertEquals(HttpStatusCode.NoContent, client.post("/webauthn/restore/logout") { bearerAuth(token) }.status)
        assertEquals(HttpStatusCode.Unauthorized, create().status)
    }

    @Test
    fun registrationStartAcceptsSwiftSamplesEncodedDefaultUserHandle() = testApplication {
        application {
            installSampleBackend(
                registrationService = registrationService(),
                authenticationService = authenticationService(),
                config = SampleBackendConfig(attestationPolicy = AttestationPolicy.None),
            )
        }

        val response = client.post("/webauthn/registration/start") {
            contentType(ContentType.Application.Json)
            setBody(
                """{
                    "rpId":"example.test",
                    "rpName":"Sample",
                    "origin":"https://example.test",
                    "userName":"Sample User",
                    "userDisplayName":"Sample User",
                    "userHandle":"NDI",
                    "residentKey":"required"
                }""".trimIndent(),
            )
        }

        assertEquals(HttpStatusCode.OK, response.status)
    }

    @Test
    fun sampleBackendConfigDefaultsToAttestationStrictAndSupportsExplicitNone() {
        val defaultConfig = SampleBackendConfig.fromEnvironment(
            mapOf(
                "PORT" to "9090",
            ),
        )
        assertEquals(9090, defaultConfig.port)
        assertEquals(AttestationPolicy.Strict, defaultConfig.attestationPolicy)
        assertNull(defaultConfig.communityConformance)
        assertEquals("TEAMID.com.example.app", defaultConfig.iosAppId)
        assertTrue(defaultConfig.iosAppIdWarning?.contains("placeholder") == true)

        val strictConfig = SampleBackendConfig.fromEnvironment(
            mapOf(
                "WEBAUTHN_SAMPLE_ATTESTATION" to "STRICT",
            ),
        )
        assertEquals(AttestationPolicy.Strict, strictConfig.attestationPolicy)

        val noneConfig = SampleBackendConfig.fromEnvironment(
            mapOf(
                "WEBAUTHN_SAMPLE_ATTESTATION" to "NONE",
            ),
        )
        assertEquals(AttestationPolicy.None, noneConfig.attestationPolicy)

        val conformanceConfig = SampleBackendConfig.fromEnvironment(
            mapOf(
                "WEBAUTHN_CONFORMANCE_ENABLED" to "true",
                "WEBAUTHN_CONFORMANCE_RP_ID" to "example.test",
                "WEBAUTHN_CONFORMANCE_RP_NAME" to "Example Test RP",
                "WEBAUTHN_CONFORMANCE_ORIGIN" to "https://example.test",
            ),
        )
        val canary = requireNotNull(conformanceConfig.communityConformance)
        assertEquals("example.test", canary.rpId.value)
        assertEquals("Example Test RP", canary.rpName)
        assertEquals("https://example.test", canary.origin.value)

        assertFailsWith<IllegalStateException> {
            SampleBackendConfig.fromEnvironment(
                mapOf("WEBAUTHN_CONFORMANCE_ENABLED" to "true", "WEBAUTHN_CONFORMANCE_RP_ID" to "invalid host"),
            )
        }

        val unknownConfig = SampleBackendConfig.fromEnvironment(
            mapOf(
                "WEBAUTHN_SAMPLE_ATTESTATION" to "oops",
            ),
        )
        assertEquals(AttestationPolicy.Strict, unknownConfig.attestationPolicy)

        val explicitIosAppId = SampleBackendConfig.fromEnvironment(
            mapOf(
                "IOS_APP_ID" to "ABCD1234.com.example.demo",
            ),
        )
        assertEquals("ABCD1234.com.example.demo", explicitIosAppId.iosAppId)
        assertNull(explicitIosAppId.iosAppIdWarning)

        val derivedIosAppId = SampleBackendConfig.fromEnvironment(
            mapOf(
                "IOS_TEAM_ID" to "ABCD1234",
                "IOS_BUNDLE_ID" to "com.example.demo",
            ),
        )
        assertEquals("ABCD1234.com.example.demo", derivedIosAppId.iosAppId)
        assertNull(derivedIosAppId.iosAppIdWarning)

        val canonicalPrecedenceConfig = SampleBackendConfig.fromEnvironment(
            mapOf(
                "IOS_APP_ID" to "ZZZZ9999.com.example.canonical",
                "IOS_TEAM_ID" to "ABCD1234",
                "IOS_BUNDLE_ID" to "com.example.derived",
            ),
        )
        assertEquals("ZZZZ9999.com.example.canonical", canonicalPrecedenceConfig.iosAppId)
        assertNull(canonicalPrecedenceConfig.iosAppIdWarning)

        val partiallyConfiguredIosAppId = SampleBackendConfig.fromEnvironment(
            mapOf(
                "IOS_TEAM_ID" to "ABCD1234",
            ),
        )
        assertEquals("TEAMID.com.example.app", partiallyConfiguredIosAppId.iosAppId)
        assertTrue(partiallyConfiguredIosAppId.iosAppIdWarning?.contains("both IOS_TEAM_ID and IOS_BUNDLE_ID") == true)
    }

    @Test
    fun qualificationRejectionConfigIsExplicitAndStrictlyParsed() {
        assertNull(SampleBackendConfig.fromEnvironment(emptyMap()).qualificationRejectAuthenticationFinishAttempt)
        assertEquals(
            3,
            SampleBackendConfig.fromEnvironment(
                mapOf(
                    "WEBAUTHN_SAMPLE_QUALIFICATION_REJECT_AUTHENTICATION_FINISH_ATTEMPT" to "3",
                ),
            ).qualificationRejectAuthenticationFinishAttempt,
        )
        assertFailsWith<IllegalArgumentException> {
            SampleBackendConfig.fromEnvironment(
                mapOf(
                    "WEBAUTHN_SAMPLE_QUALIFICATION_REJECT_AUTHENTICATION_FINISH_ATTEMPT" to "0",
                ),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            SampleBackendConfig.fromEnvironment(
                mapOf(
                    "WEBAUTHN_SAMPLE_QUALIFICATION_REJECT_AUTHENTICATION_FINISH_ATTEMPT" to "later",
                ),
            )
        }
    }

    @Test
    fun qualificationFixtureRejectsOnlyConfiguredAuthenticationFinishAttempt() = testApplication {
        application {
            installSampleBackend(
                registrationService = registrationService(),
                authenticationService = authenticationService(),
                config = SampleBackendConfig(
                    attestationPolicy = AttestationPolicy.None,
                    qualificationRejectAuthenticationFinishAttempt = 2,
                ),
            )
        }

        client.post("/webauthn/registration/finish") {
            contentType(ContentType.Application.Json)
            setBody("{}")
        }
        val first = client.post("/webauthn/authentication/finish") {
            contentType(ContentType.Application.Json)
            setBody("{}")
        }
        val second = client.post("/webauthn/authentication/finish") {
            contentType(ContentType.Application.Json)
            setBody("{}")
        }

        assertFalse(first.bodyAsText().contains("qualification: controlled authentication rejection"))
        assertEquals(HttpStatusCode.BadRequest, second.status)
        assertTrue(second.bodyAsText().contains("qualification: controlled authentication rejection"))
        val third = client.post("/webauthn/authentication/finish") {
            contentType(ContentType.Application.Json)
            setBody("{}")
        }
        assertFalse(third.bodyAsText().contains("qualification: controlled authentication rejection"))
    }
}

internal fun registrationService(): RegistrationService {
    val challengeStore = InMemoryChallengeStore()
    val credentialStore = InMemoryCredentialStore()
    val userStore = InMemoryUserAccountStore()
    return RegistrationService(
        challengeStore = challengeStore,
        credentialStore = credentialStore,
        userAccountStore = userStore,
        attestationVerifier = StrictAttestationVerifier(),
        rpIdHasher = JvmRpIdHasher(),
        clientDataDecoder = KotlinxWebAuthnJsonCodec(),
        attestationPolicy = AttestationPolicy.None,
    )
}

internal fun authenticationService(): AuthenticationService {
    val challengeStore = InMemoryChallengeStore()
    val credentialStore = InMemoryCredentialStore()
    val userStore = InMemoryUserAccountStore()
    return AuthenticationService(
        challengeStore = challengeStore,
        credentialStore = credentialStore,
        userAccountStore = userStore,
        signatureVerifier = JvmSignatureVerifier(),
        rpIdHasher = JvmRpIdHasher(),
        clientDataDecoder = KotlinxWebAuthnJsonCodec(),
    )
}

private fun demoAssertion(id: CredentialId, rp: RpId, origin: Origin, challenge: String): String {
    val data = """{"type":"webauthn.get","challenge":"$challenge","origin":"${origin.value}"}"""
    val client = Base64UrlBytes.fromBytes(data.encodeToByteArray()).encoded()
    val bytes = JvmRpIdHasher().hashRpId(rp.value).bytes() + byteArrayOf(1, 0, 0, 0, 1)
    val auth = Base64UrlBytes.fromBytes(bytes).encoded()
    val rawId = id.value.encoded()
    return """{"response":{"type":"public-key","id":"$rawId","rawId":"$rawId",
        "response":{"clientDataJSON":"$client","authenticatorData":"$auth","signature":"AQ"}}}"""
}
