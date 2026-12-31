package dev.webauthn.samples.composepasskey.ui.screens.auth

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import dev.webauthn.client.CeremonyFailure
import dev.webauthn.client.CeremonyResult
import dev.webauthn.client.PasskeyCapabilities
import dev.webauthn.client.PasskeyCapability
import dev.webauthn.client.PasskeyClient
import dev.webauthn.client.PasskeyFlow
import dev.webauthn.client.PasskeyPhase
import dev.webauthn.client.PlatformCapability
import dev.webauthn.client.compose.rememberPasskeyFlow
import dev.webauthn.samples.composepasskey.app.LocalShowDebugLogs
import dev.webauthn.samples.composepasskey.app.auth.AuthDemoCoordinator
import dev.webauthn.samples.composepasskey.data.logging.DebugLogStore
import dev.webauthn.samples.composepasskey.data.network.DemoLoginBackend
import dev.webauthn.samples.composepasskey.data.network.DemoPasskeyBackend
import dev.webauthn.samples.composepasskey.data.network.PasswordUpgradeBackend
import dev.webauthn.samples.composepasskey.data.session.AppSessionStore
import dev.webauthn.samples.composepasskey.domain.passkey.DemoCeremonyError
import dev.webauthn.samples.composepasskey.domain.passkey.DemoCeremonyState
import dev.webauthn.samples.composepasskey.domain.passkey.DemoPasskeyAction
import dev.webauthn.samples.composepasskey.domain.passkey.PasskeyDemoConfig
import dev.webauthn.samples.composepasskey.domain.passkey.ProfileRegistrationBackend
import dev.webauthn.samples.composepasskey.domain.passkey.areCeremonyActionsEnabled
import dev.webauthn.samples.composepasskey.domain.passkey.rememberPasswordPicker
import dev.webauthn.samples.composepasskey.domain.passkey.signInAndUpgrade
import dev.webauthn.samples.composepasskey.domain.passkey.toAuthenticationStartPayload
import dev.webauthn.samples.composepasskey.domain.passkey.toDemoStatus
import dev.webauthn.samples.composepasskey.domain.passkey.toRegistrationStartPayload
import dev.webauthn.samples.composepasskey.domain.passkey.toState
import dev.webauthn.samples.composepasskey.domain.signals.CredentialSignalDemoClient
import kotlinx.coroutines.launch
import org.koin.compose.koinInject

@Composable
internal fun AuthRoute() {
    val showDebugLogs = LocalShowDebugLogs.current
    val config: PasskeyDemoConfig = koinInject()
    val debugLogs: DebugLogStore = koinInject()
    val sessionStore: AppSessionStore = koinInject()
    val passkeyClient: PasskeyClient = koinInject()
    val credentialSignalClient: CredentialSignalDemoClient = koinInject()
    val backend: DemoPasskeyBackend = koinInject()
    val login: DemoLoginBackend = koinInject()
    val upgradeBackend: PasswordUpgradeBackend = koinInject()
    val pickPassword = rememberPasswordPicker()
    // docs-region compose-sample-auth-route
    val flow = rememberPasskeyFlow(passkeyClient)
    val scope = rememberCoroutineScope()
    val coordinator = remember(config, debugLogs, sessionStore, credentialSignalClient) {
        AuthDemoCoordinator(
            config = config,
            debugLogs = debugLogs,
            sessionStore = sessionStore,
            credentialSignalClient = credentialSignalClient,
        )
    }
    var state by remember { mutableStateOf<DemoCeremonyState>(DemoCeremonyState.Idle) }
    val canRegister by coordinator.canRegister.collectAsState()
    val actionsEnabled = areCeremonyActionsEnabled(state)
    // docs-endregion compose-sample-auth-route
    var conditionalCreateAvailable by remember { mutableStateOf(false) }

    // A late effect must not consume a newer result and then cancel its provider report.
    val observedState = state
    LaunchedEffect(observedState) {
        coordinator.onCeremonyStateChanged(observedState)
    }

    LaunchedEffect(passkeyClient) {
        conditionalCreateAvailable = passkeyClient.capabilities().supportsConditionalCreate()
    }

    AuthScreen(
        config = config,
        status = state.toDemoStatus(),
        actionsEnabled = actionsEnabled,
        canRegister = canRegister,
        conditionalCreateAvailable = conditionalCreateAvailable,
        onShowLogs = showDebugLogs,
        onRegister = {
            if (canStartExplicitRegistration(actionsEnabled, canRegister)) {
                coordinator.onRegisterClicked()
                scope.launch {
                    state = runRegistration(flow, backend, config) { state = it }
                }
            }
        },
        onAutoCreate = {
            if (canStartConditionalRegistration(actionsEnabled, canRegister, conditionalCreateAvailable)) {
                coordinator.onAutoCreateClicked()
                val action = DemoPasskeyAction.PASSWORD_UPGRADE
                state = DemoCeremonyState.InProgress(action, PasskeyPhase.STARTING)
                scope.launch {
                    state = signInAndUpgrade(flow, upgradeBackend, pickPassword) {
                        state = DemoCeremonyState.InProgress(action, it)
                    }
                }
            }
        },
        onSignIn = {
            if (actionsEnabled) {
                coordinator.onSignInClicked()
                scope.launch {
                    state = runAuthentication(flow, login, config) { state = it }
                }
            }
        },
    )
}

internal fun PasskeyCapabilities.supportsConditionalCreate(): Boolean = supports(
    PasskeyCapability.Platform(PlatformCapability.ConditionalCreate),
)

internal fun canStartExplicitRegistration(actionsEnabled: Boolean, canRegister: Boolean): Boolean =
    actionsEnabled && canRegister

internal fun canStartConditionalRegistration(
    actionsEnabled: Boolean,
    canRegister: Boolean,
    conditionalCreateAvailable: Boolean,
): Boolean = canStartExplicitRegistration(actionsEnabled, canRegister) && conditionalCreateAvailable

@Suppress("TooGenericExceptionCaught")
private suspend fun runRegistration(
    flow: PasskeyFlow,
    backend: DemoPasskeyBackend,
    config: PasskeyDemoConfig,
    onPhaseChanged: (DemoCeremonyState) -> Unit,
): DemoCeremonyState {
    val action = DemoPasskeyAction.REGISTER
    return try {
        when (
            val result = flow.register(
                input = config.toRegistrationStartPayload(),
                backend = ProfileRegistrationBackend(backend.registration),
                onPhaseChanged = { onPhaseChanged(DemoCeremonyState.InProgress(action, it)) },
            )
        ) {
            is CeremonyResult.Success -> result.value
            is CeremonyResult.Failure -> result.error.toState(action)
        }
    } catch (error: Exception) {
        error.rethrowCancellation()
        DemoCeremonyState.Failure(action, DemoCeremonyError.Backend(error.message ?: "Registration failed."))
    }
}

@Suppress("TooGenericExceptionCaught")
private suspend fun runAuthentication(
    flow: PasskeyFlow,
    backend: DemoLoginBackend,
    config: PasskeyDemoConfig,
    onPhaseChanged: (DemoCeremonyState) -> Unit,
): DemoCeremonyState {
    val action = DemoPasskeyAction.SIGN_IN
    return try {
        when (val result = flow.signIn(config.toAuthenticationStartPayload(), backend) {
            onPhaseChanged(DemoCeremonyState.InProgress(action, it))
        }) {
            is CeremonyResult.Success -> result.value.toState(action) { DemoCeremonyState.SignedIn }
            is CeremonyResult.Failure -> result.error.toState(action)
        }
    } catch (error: Exception) {
        error.rethrowCancellation()
        DemoCeremonyState.Failure(action, DemoCeremonyError.Backend(error.message ?: "Authentication failed."))
    }
}

private fun CeremonyFailure.toState(action: DemoPasskeyAction): DemoCeremonyState = when (this) {
    CeremonyFailure.AlreadyInProgress -> DemoCeremonyState.Failure(action, DemoCeremonyError.AlreadyInProgress)
    is CeremonyFailure.Platform -> DemoCeremonyState.Failure(action, DemoCeremonyError.Platform(error))
}

private fun Exception.rethrowCancellation() {
    if (this is kotlinx.coroutines.CancellationException) throw this
}
