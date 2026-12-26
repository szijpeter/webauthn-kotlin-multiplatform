package dev.webauthn.samples.composepasskey

import dev.webauthn.client.AuthenticationBackend
import dev.webauthn.client.CeremonyFailure
import dev.webauthn.client.CeremonyResult
import dev.webauthn.client.CeremonyStart
import dev.webauthn.client.PasskeyClient
import dev.webauthn.client.PasskeyClientError
import dev.webauthn.client.PasskeyCreateOptions
import dev.webauthn.client.PasskeyFlow
import dev.webauthn.client.PasskeyPhase
import dev.webauthn.client.PasskeyResult
import dev.webauthn.client.RegistrationBackend
import dev.webauthn.model.Base64UrlBytes
import dev.webauthn.model.Challenge
import dev.webauthn.model.CredentialId
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.PublicKeyCredentialParameters
import dev.webauthn.model.PublicKeyCredentialRequestOptions
import dev.webauthn.model.PublicKeyCredentialRpEntity
import dev.webauthn.model.PublicKeyCredentialType
import dev.webauthn.model.PublicKeyCredentialUserEntity
import dev.webauthn.model.RawAuthenticationResponse
import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.model.RpId
import dev.webauthn.model.UserHandle
import dev.webauthn.network.kotlinx.DefaultPasskeyFinishResult
import dev.webauthn.network.kotlinx.RegistrationStartPayload
import dev.webauthn.samples.composepasskey.app.auth.AuthDemoCoordinator
import dev.webauthn.samples.composepasskey.data.logging.DebugLogStore
import dev.webauthn.samples.composepasskey.data.network.PasswordUpgradeBackend
import dev.webauthn.samples.composepasskey.data.session.AppSessionState
import dev.webauthn.samples.composepasskey.data.session.AppSessionStore
import dev.webauthn.samples.composepasskey.domain.passkey.DemoCeremonyState
import dev.webauthn.samples.composepasskey.domain.passkey.PasskeyDemoConfig
import dev.webauthn.samples.composepasskey.domain.passkey.ProfileRegistrationBackend
import dev.webauthn.samples.composepasskey.domain.passkey.SavedPassword
import dev.webauthn.samples.composepasskey.domain.passkey.UpgradeOutcome
import dev.webauthn.samples.composepasskey.domain.passkey.signInAndUpgrade
import dev.webauthn.samples.composepasskey.domain.passkey.toRegistrationStartPayload
import dev.webauthn.samples.composepasskey.domain.signals.UnsupportedCredentialSignalDemoClient
import dev.webauthn.serialization.KotlinxWebAuthnJsonCodec
import io.ktor.client.HttpClient
import io.ktor.client.engine.mock.MockEngine
import io.ktor.client.engine.mock.respond
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.http.headersOf
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.yield

class PasskeyDemoFlowIntegrationTest {
    @Test
    fun onlyVerifiedFinishReturnsTheServerProfileForThisRegistration() = runTest {
        val options = validCreationOptions()
        var finish: DefaultPasskeyFinishResult = DefaultPasskeyFinishResult.Verified
        val backend = object : RegistrationBackend<RegistrationStartPayload, Unit, DefaultPasskeyFinishResult> {
            override suspend fun start(input: RegistrationStartPayload) = CeremonyStart(Unit, options)

            override suspend fun finish(state: Unit, response: RawRegistrationResponse) = finish
        }
        val input = PasskeyDemoConfig(userHandle = "bob", userName = "Bob").toRegistrationStartPayload()
        val flow = PasskeyFlow(FakePasskeyClient())
        val registration = ProfileRegistrationBackend(backend)
        assertEquals(
            CeremonyResult.Success(DemoCeremonyState.Registered(options.rp.id, options.user)),
            flow.register(input, registration),
        )
        finish = DefaultPasskeyFinishResult.Rejected("declined")
        val result = assertIs<CeremonyResult.Success<*>>(flow.register(input, registration))
        assertIs<DemoCeremonyState.Failure>(result.value)
    }

    @Test
    fun registration_carries_opaque_state_to_typed_finish_output() = runTest {
        val client = FakePasskeyClient()
        val flow = PasskeyFlow(client)
        val phases = mutableListOf<PasskeyPhase>()
        val backend = object : RegistrationBackend<Unit, String, String> {
            override suspend fun start(input: Unit): CeremonyStart<String, PublicKeyCredentialCreationOptions> =
                CeremonyStart("continuation-42", validCreationOptions())

            override suspend fun finish(state: String, response: RawRegistrationResponse): String {
                assertEquals("continuation-42", state)
                assertEquals(client.registrationResponse, response)
                return "application-output"
            }
        }

        val result = flow.register(Unit, backend, onPhaseChanged = phases::add)

        assertEquals(CeremonyResult.Success("application-output"), result)
        assertEquals(
            listOf(
                PasskeyPhase.STARTING,
                PasskeyPhase.PLATFORM_PROMPT,
                PasskeyPhase.FINISHING,
            ),
            phases,
        )
    }

    @Test
    fun platform_failure_is_classified_without_collapsing_backend_errors() = runTest {
        val flow = PasskeyFlow(FakePasskeyClient(
            registrationResult = PasskeyResult.Failure(PasskeyClientError.UserCancelled()),
        ))
        val backend = object : RegistrationBackend<Unit, Unit, String> {
            override suspend fun start(input: Unit): CeremonyStart<Unit, PublicKeyCredentialCreationOptions> =
                CeremonyStart(Unit, validCreationOptions())

            override suspend fun finish(state: Unit, response: RawRegistrationResponse): String = "unused"
        }

        val result = flow.register(Unit, backend)

        val failure = assertIs<CeremonyResult.Failure>(result)
        assertEquals(CeremonyFailure.Platform(PasskeyClientError.UserCancelled()), failure.error)
    }

    @Test
    fun concurrent_ceremony_is_rejected_while_first_backend_is_running() = runTest {
        val flow = PasskeyFlow(FakePasskeyClient())
        val backend = object : AuthenticationBackend<Unit, Unit, String> {
            override suspend fun start(input: Unit): CeremonyStart<Unit, PublicKeyCredentialRequestOptions> {
                delay(100)
                return CeremonyStart(Unit, validRequestOptions())
            }

            override suspend fun finish(state: Unit, response: RawAuthenticationResponse): String = "ok"
        }

        val first = async { flow.signIn(Unit, backend) }
        yield()
        val second = flow.signIn(Unit, backend)

        assertEquals(CeremonyResult.Failure(CeremonyFailure.AlreadyInProgress), second)
        assertEquals(CeremonyResult.Success("ok"), first.await())
    }
}

class PasswordUpgradeIntegrationTest {
    private val config = PasskeyDemoConfig(
        endpointBase = "https://example.test",
        rpId = "example.test",
        origin = "https://example.test",
        userName = "alice",
    )
    private val password = SavedPassword("alice", "test-only")
    private val platform = FakePasskeyClient()
    private var startStatus = HttpStatusCode.OK
    private var finishStatus = HttpStatusCode.OK
    private val engine = MockEngine { request ->
        when (request.url.encodedPath) {
            "/webauthn/upgrade/start" -> respond(
                KotlinxWebAuthnJsonCodec().encodeCreationOptions(validCreationOptions()),
                startStatus,
                headersOf("X-Upgrade-Session", "one-use"),
            )
            "/webauthn/upgrade/finish" -> respond("""{"status":"ok"}""", finishStatus)
            else -> error("Unexpected route")
        }
    }

    private suspend fun upgrade(
        client: FakePasskeyClient = platform,
        settings: PasskeyDemoConfig = config,
        pick: suspend () -> SavedPassword? = { password },
    ): DemoCeremonyState = HttpClient(engine).use { http ->
        signInAndUpgrade(PasskeyFlow(client), PasswordUpgradeBackend(http, settings), pick) {}
    }

    @Test
    fun verifiedPasswordStartsOnlyConditionalCreationAndUsesTheSessionAtFinish() = runTest {
        assertEquals(DemoCeremonyState.PasswordSignedIn("alice", UpgradeOutcome.CREATED), upgrade())
        assertEquals(listOf(PasskeyCreateOptions.Conditional), platform.modes)
        val (start, finish) = engine.requestHistory
        assertTrue(start.headers[HttpHeaders.Authorization].orEmpty().startsWith("Basic "))
        assertEquals(config.origin, start.headers["X-WebAuthn-Origin"])
        assertEquals("Bearer one-use", finish.headers[HttpHeaders.Authorization])
    }

    @Test
    fun noCreateOptionKeepsPasswordSessionWithoutExplicitFallbackOrFinish() = runTest {
        val unavailable = FakePasskeyClient(
            registrationResult = PasskeyResult.Failure(PasskeyClientError.NoCredential()),
        )
        val state = upgrade(unavailable)
        assertEquals(DemoCeremonyState.PasswordSignedIn("alice", UpgradeOutcome.SKIPPED), state)
        assertEquals(listOf(PasskeyCreateOptions.Conditional), unavailable.modes)
        assertEquals(1, engine.requestHistory.size)
        val sessions = AppSessionStore()
        AuthDemoCoordinator(config, DebugLogStore(), sessions, UnsupportedCredentialSignalDemoClient())
            .onCeremonyStateChanged(state)
        assertEquals(AppSessionState.SignedIn("alice", UpgradeOutcome.SKIPPED.message), sessions.state.value)
    }

    @Test
    fun finishErrorKeepsPasswordSessionWithoutClaimingSuccess() = runTest {
        finishStatus = HttpStatusCode.BadRequest
        assertEquals(DemoCeremonyState.PasswordSignedIn("alice", UpgradeOutcome.FAILED), upgrade())
        assertEquals(2, engine.requestHistory.size)
    }

    @Test
    fun rejectedPasswordDoesNotReachTheProvider() = runTest {
        startStatus = HttpStatusCode.Unauthorized
        assertIs<DemoCeremonyState.Failure>(upgrade())
        assertTrue(platform.modes.isEmpty())
        assertEquals(1, engine.requestHistory.size)
    }

    @Test
    fun invalidAccountEndpointOrCancelledPickerNeverSendsCredentials() = runTest {
        assertIs<DemoCeremonyState.Failure>(upgrade { null })
        assertFailsWith<CancellationException> { upgrade { throw CancellationException() } }
        assertIs<DemoCeremonyState.Failure>(upgrade(settings = config.copy(userName = "bob")))
        assertIs<DemoCeremonyState.Failure>(upgrade(settings = config.copy(endpointBase = "http://example.test")))
        assertIs<DemoCeremonyState.Failure>(upgrade(settings = config.copy(endpointBase = "https://other.test")))
        assertTrue(engine.requestHistory.isEmpty())
        assertTrue(platform.modes.isEmpty())
    }
}

private class FakePasskeyClient(
    val registrationResponse: RawRegistrationResponse = validRegistrationResponse(),
    private val registrationResult: PasskeyResult<RawRegistrationResponse> =
        PasskeyResult.Success(registrationResponse),
) : PasskeyClient {
    val modes = mutableListOf<PasskeyCreateOptions>()

    override suspend fun createCredential(
        options: PublicKeyCredentialCreationOptions,
    ): PasskeyResult<RawRegistrationResponse> = createCredential(options, PasskeyCreateOptions.Default)

    override suspend fun createCredential(
        options: PublicKeyCredentialCreationOptions,
        createOptions: PasskeyCreateOptions,
    ): PasskeyResult<RawRegistrationResponse> {
        modes += createOptions
        return registrationResult
    }

    override suspend fun getAssertion(options: PublicKeyCredentialRequestOptions): PasskeyResult<RawAuthenticationResponse> =
        PasskeyResult.Success(validAuthenticationResponse())
}

private fun validCreationOptions(): PublicKeyCredentialCreationOptions = PublicKeyCredentialCreationOptions(
    rp = PublicKeyCredentialRpEntity(RpId.parseOrThrow("example.test"), "Example"),
    user = PublicKeyCredentialUserEntity(UserHandle.fromBytes(byteArrayOf(1, 2, 3)), "alice", "Alice"),
    challenge = Challenge.fromBytes(ByteArray(32) { 1 }),
    pubKeyCredParams = listOf(
        PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, -7),
    ),
)

private fun validRequestOptions(): PublicKeyCredentialRequestOptions = PublicKeyCredentialRequestOptions(
    challenge = Challenge.fromBytes(ByteArray(32) { 2 }),
    rpId = RpId.parseOrThrow("example.test"),
)

private fun validRegistrationResponse(): RawRegistrationResponse = RawRegistrationResponse(
    credentialId = CredentialId.fromBytes(byteArrayOf(7, 7, 7)),
    clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)),
    attestationObject = Base64UrlBytes.fromBytes(byteArrayOf(4, 5, 6)),
)

private fun validAuthenticationResponse(): RawAuthenticationResponse = RawAuthenticationResponse(
    credentialId = CredentialId.fromBytes(byteArrayOf(7, 7, 7)),
    clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)),
    authenticatorData = Base64UrlBytes.fromBytes(byteArrayOf(4, 5, 6)),
    signature = Base64UrlBytes.fromBytes(byteArrayOf(9, 9, 9)),
)
