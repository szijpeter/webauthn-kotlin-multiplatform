package dev.webauthn.samples.composepasskey.ui.screens.main

import dev.webauthn.runtime.runSuspendCatching
import dev.webauthn.samples.composepasskey.data.logging.DebugLogStore
import dev.webauthn.samples.composepasskey.domain.restore.RestoreCredentialDemoController
import dev.webauthn.samples.composepasskey.domain.restore.RestoreCredentialDemoResult
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

private const val LOGOUT_CLEAR_TIMEOUT_MS = 5_000L

internal class RestoreCredentialUiActions(
    private val debugLogs: DebugLogStore,
    private val controller: RestoreCredentialDemoController,
    private val uiState: MutableStateFlow<MainUiState>,
    private val scope: CoroutineScope,
    private val setBusy: (Boolean) -> Unit,
) {
    private var running: Job? = null
    val isRunning: Boolean
        get() = running?.isActive == true

    val isAvailable: Boolean
        get() = controller.isAvailable

    fun createRestoreCredential(cloudBackup: Boolean) {
        runAction(
            logMessage = "Create restore key tapped",
            action = { controller.createRestoreCredential(cloudBackup) },
        )
    }

    fun getRestoreCredential() {
        runAction(
            logMessage = "Restore sign-in tapped",
            action = { controller.getRestoreCredential() },
        )
    }

    fun clearRestoreCredential() {
        runAction(
            logMessage = "Clear restore key tapped",
            action = { controller.clearRestoreCredential() },
        )
    }

    fun clearForLogout() {
        running?.cancel()
        if (!controller.isAvailable) return
        // Queue the clear under the shared provider lock before the next screen can
        // create a key. Navigation may dispose this scope while the provider responds.
        scope.launch(start = CoroutineStart.UNDISPATCHED) {
            withContext(NonCancellable) {
                launch {
                    val closed = withTimeoutOrNull(LOGOUT_CLEAR_TIMEOUT_MS) {
                        runSuspendCatching { controller.endSession() }
                    }
                    if (closed?.isSuccess != true) debugLogs.w("restore", "Restore session closure unconfirmed.")
                }
                val result = withTimeoutOrNull(LOGOUT_CLEAR_TIMEOUT_MS) { controller.clearRestoreCredential() }
                if (result !is RestoreCredentialDemoResult.Success) {
                    debugLogs.w(source = "restore", message = "Could not confirm restore key removal.")
                }
            }
        }
    }

    fun initialStatus(): String {
        return when {
            !controller.isAvailable -> "Requires Android 9 or later and Google Play services 24.22 or later."
            !controller.hasSession -> "No verified restore session. Check the signing certificate and server RP."
            else -> "Choose encrypted backup or device transfer only."
        }
    }

    private fun runAction(
        logMessage: String,
        action: suspend () -> RestoreCredentialDemoResult,
    ) {
        if (uiState.value.busy) return
        uiState.update { it.copy(restoreRunning = true) }
        setBusy(true)
        running = scope.launch {
            try {
                debugLogs.i(source = "restore", message = logMessage)
                applyResult(action())
            } finally {
                uiState.update { it.copy(restoreRunning = false) }
                setBusy(false)
            }
        }
    }

    private fun applyResult(result: RestoreCredentialDemoResult) {
        when (result) {
            is RestoreCredentialDemoResult.Success -> {
                updateUi(result.message)
                debugLogs.i(source = "restore", message = result.message)
            }

            is RestoreCredentialDemoResult.Failure -> {
                updateUi(result.guidance)
                debugLogs.w(source = "restore", message = result.guidance)
            }
        }
    }

    private fun updateUi(statusMessage: String) {
        uiState.update { it.copy(restoreStatusMessage = statusMessage) }
    }
}
