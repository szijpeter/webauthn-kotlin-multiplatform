package dev.webauthn.samples.composepasskey.app.auth

import dev.webauthn.client.PasskeyResult
import dev.webauthn.runtime.suspendCatchingNonCancellation
import dev.webauthn.samples.composepasskey.data.logging.DebugLogStore
import dev.webauthn.samples.composepasskey.data.network.endpointHost
import dev.webauthn.samples.composepasskey.data.session.AppSessionStore
import dev.webauthn.samples.composepasskey.domain.model.DebugLogLevel
import dev.webauthn.samples.composepasskey.domain.passkey.DemoCeremonyState
import dev.webauthn.samples.composepasskey.domain.passkey.PasskeyDemoConfig
import dev.webauthn.samples.composepasskey.domain.passkey.demoTransitionEvent
import dev.webauthn.samples.composepasskey.domain.signals.CredentialSignalDemoClient
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withTimeoutOrNull

private const val SIGNAL_TIMEOUT_MS = 5_000L

internal class AuthDemoCoordinator(
    private val config: PasskeyDemoConfig,
    private val debugLogs: DebugLogStore,
    private val sessionStore: AppSessionStore,
    private val credentialSignalClient: CredentialSignalDemoClient,
) {
    val canRegister: StateFlow<Boolean> field = MutableStateFlow<Boolean>(true)

    private val endpointHost = config.endpointBase.endpointHost() ?: "unavailable"

    private var previousState: DemoCeremonyState = DemoCeremonyState.Idle

    init {
        debugLogs.i(
            source = "app",
            message = "Config endpointHost=$endpointHost rpId=${config.rpId} " +
                "originHost=${config.origin.endpointHost() ?: "unavailable"}",
        )
    }

    fun onRegisterClicked() {
        debugLogs.i(
            source = "action",
            message = "Register tapped endpointHost=$endpointHost rpId=${config.rpId}",
        )
    }

    fun onAutoCreateClicked() {
        debugLogs.i(
            source = "action",
            message = "Password sign-in tapped endpointHost=$endpointHost rpId=${config.rpId}",
        )
    }

    fun onSignInClicked() {
        debugLogs.i(
            source = "action",
            message = "Sign In tapped endpointHost=$endpointHost rpId=${config.rpId}",
        )
    }

    suspend fun onCeremonyStateChanged(current: DemoCeremonyState) {
        demoTransitionEvent(previous = previousState, current = current)?.let { event ->
            when (event.level) {
                DebugLogLevel.DEBUG -> debugLogs.d(source = "flow", message = event.message)
                DebugLogLevel.INFO -> debugLogs.i(source = "flow", message = event.message)
                DebugLogLevel.WARN -> debugLogs.w(source = "flow", message = event.message)
                DebugLogLevel.ERROR -> debugLogs.e(source = "flow", message = event.message)
            }
        }

        if (previousState == current) return
        previousState = current
        when (current) {
            is DemoCeremonyState.PasswordSignedIn -> {
                debugLogs.i(source = "upgrade", message = current.outcome.message)
                sessionStore.signIn(current.userName, current.outcome.message)
            }

            is DemoCeremonyState.Registered -> {
                canRegister.value = false
                signalCurrentUserDetails(current)
            }

            // A discoverable passkey can belong to any account on this RP.
            DemoCeremonyState.SignedIn -> sessionStore.signIn("Passkey user")
            else -> Unit
        }
    }

    private suspend fun signalCurrentUserDetails(registration: DemoCeremonyState.Registered) {
        if (!credentialSignalClient.isAvailable) return
        val result = withTimeoutOrNull(SIGNAL_TIMEOUT_MS) {
            suspendCatchingNonCancellation {
                credentialSignalClient.signalCurrentUserDetails(
                    rpId = registration.rpId,
                    userId = registration.user.id,
                    name = registration.user.name,
                    displayName = registration.user.displayName,
                )
            }
        }
        when {
            result == null -> debugLogs.w("signals", "Current user details signal timed out")
            result.getOrNull() is PasskeyResult.Success ->
                debugLogs.i("signals", "Current user details signal accepted")
            else -> debugLogs.w("signals", "Current user details signal failed")
        }
    }
}
