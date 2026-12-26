package dev.webauthn.samples.composepasskey

import dev.webauthn.client.CapabilitySupport
import dev.webauthn.client.PasskeyCapabilities
import dev.webauthn.client.PasskeyCapability
import dev.webauthn.client.PasskeyClientError
import dev.webauthn.client.PasskeyPhase
import dev.webauthn.client.PasskeyResult
import dev.webauthn.client.PlatformCapability
import dev.webauthn.model.PublicKeyCredentialUserEntity
import dev.webauthn.model.RpId
import dev.webauthn.model.UserHandle
import dev.webauthn.samples.composepasskey.app.auth.AuthDemoCoordinator
import dev.webauthn.samples.composepasskey.data.logging.DebugLogStore
import dev.webauthn.samples.composepasskey.data.session.AppSessionState
import dev.webauthn.samples.composepasskey.data.session.AppSessionStore
import dev.webauthn.samples.composepasskey.domain.model.DebugLogLevel
import dev.webauthn.samples.composepasskey.domain.model.StatusTone
import dev.webauthn.samples.composepasskey.domain.passkey.DemoCeremonyError
import dev.webauthn.samples.composepasskey.domain.passkey.DemoCeremonyState
import dev.webauthn.samples.composepasskey.data.network.endpointHost
import dev.webauthn.samples.composepasskey.domain.passkey.DemoPasskeyAction
import dev.webauthn.samples.composepasskey.domain.passkey.PasskeyDemoConfig
import dev.webauthn.samples.composepasskey.domain.passkey.areCeremonyActionsEnabled
import dev.webauthn.samples.composepasskey.domain.passkey.demoTransitionEvent
import dev.webauthn.samples.composepasskey.domain.passkey.toDemoStatus
import dev.webauthn.samples.composepasskey.domain.signals.CredentialSignalDemoClient
import dev.webauthn.samples.composepasskey.ui.screens.auth.canStartConditionalRegistration
import dev.webauthn.samples.composepasskey.ui.screens.auth.canStartExplicitRegistration
import dev.webauthn.samples.composepasskey.ui.screens.auth.supportsConditionalCreate
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.test.runTest

class PasskeyDemoStateTest {
    private val registered = DemoCeremonyState.Registered(
        RpId.parseOrThrow("server.test"),
        PublicKeyCredentialUserEntity(UserHandle.fromBytes(byteArrayOf(1, 2, 3)), "alice", "Alice"),
    )

    private fun coordinator(
        signals: CredentialSignalDemoClient,
        logs: DebugLogStore = DebugLogStore(),
        sessions: AppSessionStore = AppSessionStore(),
    ) = AuthDemoCoordinator(
        config = PasskeyDemoConfig("https://example.test", "example.test", "https://example.test", "bob", "Bob"),
        debugLogs = logs,
        sessionStore = sessions,
        credentialSignalClient = signals,
    )

    @Test
    fun configurationShowsOnlyTheEndpointHost() {
        assertEquals("rp.example", "https://demo@rp.example:1234/private?name=account#part".endpointHost())
        assertEquals("127.0.0.1", "http://127.0.0.1:8080".endpointHost())
    }

    @Test
    fun explicit_registration_does_not_require_conditional_create_support() {
        assertTrue(canStartExplicitRegistration(actionsEnabled = true, canRegister = true))
        assertFalse(canStartExplicitRegistration(actionsEnabled = false, canRegister = true))
        assertFalse(canStartExplicitRegistration(actionsEnabled = true, canRegister = false))

        assertTrue(
            canStartConditionalRegistration(
                actionsEnabled = true,
                canRegister = true,
                conditionalCreateAvailable = true,
            ),
        )
        assertFalse(
            canStartConditionalRegistration(
                actionsEnabled = true,
                canRegister = true,
                conditionalCreateAvailable = false,
            ),
        )
    }

    @Test
    fun conditional_create_action_requires_a_supported_platform_capability() {
        val capability = PasskeyCapability.Platform(PlatformCapability.ConditionalCreate)

        assertTrue(
            PasskeyCapabilities(mapOf(capability to CapabilitySupport.SUPPORTED))
                .supportsConditionalCreate(),
        )
        assertFalse(
            PasskeyCapabilities(mapOf(capability to CapabilitySupport.UNSUPPORTED))
                .supportsConditionalCreate(),
        )
        assertFalse(PasskeyCapabilities().supportsConditionalCreate())
    }

    @Test
    fun actions_are_disabled_only_while_a_ceremony_is_in_progress() {
        assertTrue(areCeremonyActionsEnabled(DemoCeremonyState.Idle))
        assertFalse(
            areCeremonyActionsEnabled(
                DemoCeremonyState.InProgress(DemoPasskeyAction.REGISTER, PasskeyPhase.STARTING),
            ),
        )
        assertTrue(areCeremonyActionsEnabled(DemoCeremonyState.SignedIn))
    }

    @Test
    fun transitions_log_start_success_and_cancel_as_warning() {
        val started = demoTransitionEvent(
            DemoCeremonyState.Idle,
            DemoCeremonyState.InProgress(DemoPasskeyAction.REGISTER, PasskeyPhase.STARTING),
        )
        val completed = demoTransitionEvent(
            DemoCeremonyState.InProgress(DemoPasskeyAction.REGISTER, PasskeyPhase.FINISHING),
            registered,
        )
        val cancelled = demoTransitionEvent(
            DemoCeremonyState.InProgress(DemoPasskeyAction.SIGN_IN, PasskeyPhase.PLATFORM_PROMPT),
            DemoCeremonyState.Failure(
                DemoPasskeyAction.SIGN_IN,
                DemoCeremonyError.Platform(PasskeyClientError.UserCancelled("cancelled")),
            ),
        )

        assertEquals(DebugLogLevel.INFO, started?.level)
        assertTrue(started?.message.orEmpty().contains("starting"))
        assertEquals(DebugLogLevel.INFO, completed?.level)
        assertEquals(DebugLogLevel.WARN, cancelled?.level)
    }

    @Test
    fun status_preserves_failure_category_and_cancel_warning() {
        val cancelled = DemoCeremonyState.Failure(
            DemoPasskeyAction.SIGN_IN,
            DemoCeremonyError.Platform(PasskeyClientError.UserCancelled("cancelled")),
        ).toDemoStatus()
        val rejected = DemoCeremonyState.Failure(
            DemoPasskeyAction.REGISTER,
            DemoCeremonyError.Rejected("invalid response"),
        ).toDemoStatus()

        assertEquals(StatusTone.WARNING, cancelled.tone)
        assertEquals(StatusTone.ERROR, rejected.tone)
        assertEquals("Rejected", rejected.headline)
        assertTrue(rejected.detail.orEmpty().contains("Start a new request"))
        assertTrue("invalid response" !in rejected.detail.orEmpty())
    }

    @Test
    fun coordinator_signals_only_the_verified_registration_profile() = runTest {
        val logs = DebugLogStore()
        val sessions = AppSessionStore()
        val credentialSignals = FakeCredentialSignalDemoClient()
        val coordinator = coordinator(credentialSignals, logs, sessions)

        coordinator.onCeremonyStateChanged(registered)
        coordinator.onCeremonyStateChanged(registered)
        assertEquals(1, credentialSignals.currentUserDetailsCalls)
        coordinator.onSignInClicked()
        coordinator.onCeremonyStateChanged(DemoCeremonyState.SignedIn)

        assertEquals(AppSessionState.SignedIn("Passkey user"), sessions.state.value)
        assertTrue(logs.entries.any { it.source == "action" && it.message.contains("Sign In tapped") })
        assertTrue(logs.entries.any { it.source == "flow" && it.message.contains("Sign In success") })
        assertTrue(logs.entries.any { it.source == "signals" && it.message.contains("accepted") })
        assertEquals(1, credentialSignals.currentUserDetailsCalls)
        assertEquals(registered.rpId, credentialSignals.lastRpId)
        assertEquals(registered.user, credentialSignals.lastUser)
    }

    @Test
    fun failedHintLeavesVerifiedRegistrationIntact() = runTest {
        val failures = listOf(
            FakeCredentialSignalDemoClient { PasskeyResult.Failure(PasskeyClientError.Platform("private")) },
            FakeCredentialSignalDemoClient { error("private") },
        )
        for (signals in failures) {
            val logs = DebugLogStore()
            val coordinator = coordinator(signals, logs)
            coordinator.onCeremonyStateChanged(registered)
            assertFalse(coordinator.canRegister.value)
            assertTrue(logs.entries.any { it.source == "flow" && it.message.contains("Register success") })
            assertTrue(logs.entries.any { it.source == "signals" && it.level == DebugLogLevel.WARN })
            assertTrue(logs.entries.none { it.message.contains("private") })
        }
    }

    @Test
    fun rejectedRegistrationAndUnavailableProvidersDoNotSendHints() = runTest {
        val signals = FakeCredentialSignalDemoClient()
        val coordinator = coordinator(signals)
        coordinator.onCeremonyStateChanged(
            DemoCeremonyState.Failure(DemoPasskeyAction.REGISTER, DemoCeremonyError.Rejected("rejected")),
        )
        assertTrue(coordinator.canRegister.value)
        assertEquals(0, signals.currentUserDetailsCalls)
        val unavailable = FakeCredentialSignalDemoClient(isAvailable = false)
        val other = coordinator(unavailable)
        other.onCeremonyStateChanged(registered)
        assertFalse(other.canRegister.value)
        assertEquals(0, unavailable.currentUserDetailsCalls)
    }

    @Test
    fun stalledHintTimesOutWithoutRepeatingTheRegistration() = runTest {
        val signals = FakeCredentialSignalDemoClient { awaitCancellation() }
        val logs = DebugLogStore()
        val coordinator = coordinator(signals, logs)
        coordinator.onCeremonyStateChanged(registered)
        coordinator.onCeremonyStateChanged(registered)
        assertEquals(1, signals.currentUserDetailsCalls)
        assertFalse(coordinator.canRegister.value)
        assertTrue(logs.entries.any { it.source == "signals" && it.message.contains("timed out") })
    }

    @Test
    fun cancellingHintStillPropagates() = runTest {
        val signals = FakeCredentialSignalDemoClient { throw CancellationException() }
        val coordinator = coordinator(signals)
        assertFailsWith<CancellationException> { coordinator.onCeremonyStateChanged(registered) }
        assertFalse(coordinator.canRegister.value)
    }

    @Test
    fun discoverableSignInNeverSignalsEitherConfiguredUserOnSharedRp() = runTest {
        val signals = FakeCredentialSignalDemoClient()
        for (user in listOf("alice", "bob")) {
            val session = AppSessionStore()
            val coordinator = AuthDemoCoordinator(
                config = PasskeyDemoConfig(
                    endpointBase = "https://example.test",
                    rpId = "example.test",
                    origin = "https://example.test",
                    userHandle = "$user-handle",
                    userName = "$user@local",
                ),
                debugLogs = DebugLogStore(),
                sessionStore = session,
                credentialSignalClient = signals,
            )
            coordinator.onCeremonyStateChanged(DemoCeremonyState.SignedIn)
            assertEquals(AppSessionState.SignedIn("Passkey user"), session.state.value)
        }
        assertEquals(0, signals.currentUserDetailsCalls)
    }
}

private class FakeCredentialSignalDemoClient(
    override val isAvailable: Boolean = true,
    private val respond: suspend () -> PasskeyResult<Unit> = { PasskeyResult.Success(Unit) },
) : CredentialSignalDemoClient {
    var currentUserDetailsCalls: Int = 0
    var lastRpId: RpId? = null
    var lastUser: PublicKeyCredentialUserEntity? = null

    override suspend fun signalCurrentUserDetails(
        rpId: RpId,
        userId: UserHandle,
        name: String,
        displayName: String,
    ): PasskeyResult<Unit> {
        currentUserDetailsCalls += 1
        lastRpId = rpId
        lastUser = PublicKeyCredentialUserEntity(userId, name, displayName)
        return respond()
    }
}
