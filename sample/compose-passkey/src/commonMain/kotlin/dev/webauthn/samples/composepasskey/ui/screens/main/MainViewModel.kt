package dev.webauthn.samples.composepasskey.ui.screens.main

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dev.webauthn.client.PasskeyCapabilities
import dev.webauthn.client.PasskeyCapability
import dev.webauthn.client.PasskeyClient
import dev.webauthn.model.WebAuthnExtension
import dev.webauthn.runtime.runSuspendCatching
import dev.webauthn.samples.composepasskey.data.logging.DebugLogStore
import dev.webauthn.samples.composepasskey.data.network.DemoPasskeyBackend
import dev.webauthn.samples.composepasskey.data.session.AppSessionState
import dev.webauthn.samples.composepasskey.data.session.AppSessionStore
import dev.webauthn.samples.composepasskey.domain.passkey.PasskeyDemoConfig
import dev.webauthn.samples.composepasskey.domain.prf.PrfCryptoDemoController
import dev.webauthn.samples.composepasskey.domain.prf.PrfCryptoDemoSessionState
import dev.webauthn.samples.composepasskey.domain.prf.PrfDemoResult
import dev.webauthn.samples.composepasskey.domain.prf.PrfSaltStore
import dev.webauthn.samples.composepasskey.domain.restore.RestoreCredentialDemoClient
import dev.webauthn.samples.composepasskey.domain.restore.RestoreCredentialDemoController
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

internal class MainViewModel(
    private val config: PasskeyDemoConfig,
    private val debugLogs: DebugLogStore,
    private val sessionStore: AppSessionStore,
    private val saltStore: PrfSaltStore,
    passkeyClient: PasskeyClient,
    restoreCredentialClient: RestoreCredentialDemoClient,
    backend: DemoPasskeyBackend,
) : ViewModel() {
    val uiState: StateFlow<MainUiState> field =
        MutableStateFlow<MainUiState>(MainUiState())

    private var foreground: Boolean = true
    private var actionJob: Job? = null
    private var actionGeneration: Long = 0

    private val prfCapability = PasskeyCapability.Extension(WebAuthnExtension.Prf)
    private val prfDemoController = PrfCryptoDemoController(
        passkeyClient = passkeyClient,
        backend = backend,
        saltStore = saltStore,
        isForeground = { foreground },
    )
    val restoreCredentialActions = RestoreCredentialUiActions(
        debugLogs = debugLogs,
        controller = RestoreCredentialDemoController(
            restoreCredentialClient = restoreCredentialClient,
            backend = sessionStore.restore,
        ),
        uiState = uiState,
        scope = viewModelScope,
        setBusy = { busy -> uiState.update { it.copy(busy = busy) } },
    )

    init {
        observeSession()
        uiState.update {
            it.copy(
                sessionState = PrfCryptoDemoSessionState.NoSession,
                decryptedText = null,
                restoreCredentialAvailable = restoreCredentialActions.isAvailable,
                restoreSessionVerified = sessionStore.restore != null,
                restoreStatusMessage = restoreCredentialActions.initialStatus(),
            )
        }
        loadCapabilities(passkeyClient)
    }

    fun onSignInWithPrfClicked() {
        runBusyAction {
            debugLogs.i(source = "prf", message = "Sign In + PRF tapped")
            prfDemoController.signInWithPrf(
                config = config,
                supportsPrf = uiState.value.supportsPrf,
            )
        }
    }

    fun onEncryptClicked() {
        runBusyAction { prfDemoController.encrypt(uiState.value.plaintext) }
    }

    fun onDecryptClicked() {
        runBusyAction { prfDemoController.decrypt() }
    }

    fun onClearSessionClicked() {
        actionGeneration += 1
        actionJob?.cancel()
        actionJob = null
        applyPrfResult(prfDemoController.clearSession())
        uiState.update { it.copy(busy = restoreCredentialActions.isRunning, plaintext = "", decryptedText = null) }
    }

    fun onVisibilityChanged(isForeground: Boolean, mayBeSystemPrompt: Boolean = false) {
        foreground = isForeground
        if (isForeground) return
        if (mayBeSystemPrompt && prfDemoController.isPlatformPromptInProgress) {
            applyPrfResult(prfDemoController.lockCurrentSession())
            uiState.update { it.copy(plaintext = "", decryptedText = null) }
        } else {
            onClearSessionClicked()
        }
    }

    override fun onCleared() {
        foreground = false
        onClearSessionClicked()
        super.onCleared()
    }

    fun onPlaintextChanged(value: String) {
        if (foreground) uiState.update { it.copy(plaintext = value) }
    }

    fun onLogoutClicked() {
        onClearSessionClicked()
        restoreCredentialActions.clearForLogout()
        sessionStore.signOut()
        uiState.update {
            it.copy(decryptedText = null, sessionState = PrfCryptoDemoSessionState.NoSession, busy = false)
        }
    }

    private fun observeSession() {
        viewModelScope.launch {
            sessionStore.state.collect { state ->
                when (state) {
                    AppSessionState.SignedOut -> {
                        uiState.update { it.copy(userName = "", upgradeMessage = null) }
                    }

                    is AppSessionState.SignedIn -> {
                        uiState.update { it.copy(userName = state.userName, upgradeMessage = state.upgradeMessage) }
                    }
                }
            }
        }
    }

    private fun loadCapabilities(passkeyClient: PasskeyClient) {
        viewModelScope.launch {
            debugLogs.i(source = "capabilities", message = "Loading capability hints")
            runSuspendCatching(passkeyClient::capabilities)
                .onSuccess { loaded ->
                    uiState.update {
                        it.copy(
                            capabilities = loaded,
                            supportsPrf = loaded.supports(prfCapability),
                        )
                    }
                    debugLogs.i(
                        source = "capabilities",
                        message = "Loaded PRF=${loaded.supports(prfCapability)}",
                    )
                }
                .onFailure { _ ->
                    uiState.update {
                        it.copy(
                            capabilities = PasskeyCapabilities(),
                            supportsPrf = false,
                        )
                    }
                    debugLogs.e(
                        source = "capabilities",
                        message = "Failed to load capabilities; using defaults.",
                    )
                }
        }
    }

    private fun runBusyAction(action: suspend () -> PrfDemoResult) {
        if (!foreground || uiState.value.busy) return
        val generation = ++actionGeneration
        uiState.update { it.copy(busy = true) }
        actionJob = viewModelScope.launch {
            try {
                val result = action()
                if (generation == actionGeneration) applyPrfResult(result)
            } finally {
                if (generation == actionGeneration) {
                    actionJob = null
                    uiState.update { it.copy(busy = false) }
                }
            }
        }
    }

    private fun applyPrfResult(result: PrfDemoResult) {
        uiState.update {
            it.copy(
                statusMessage = result.message,
                decryptedText = if (result is PrfDemoResult.Success) result.plaintext else it.decryptedText,
                sessionState = prfDemoController.sessionState,
            )
        }
        when (result) {
            is PrfDemoResult.Success -> debugLogs.i(source = "prf", message = result.message)
            is PrfDemoResult.Failure -> debugLogs.w(source = "prf", message = result.message)
        }
    }
}
