package dev.webauthn.samples.composepasskey.ui.screens.main

import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import dev.webauthn.samples.composepasskey.domain.passkey.PasskeyDemoConfig
import dev.webauthn.samples.composepasskey.ui.components.AdaptivePanels
import dev.webauthn.samples.composepasskey.ui.components.CapabilitiesCard
import dev.webauthn.samples.composepasskey.ui.components.ConfigurationCard
import dev.webauthn.samples.composepasskey.ui.components.DemoScreen
import dev.webauthn.samples.composepasskey.ui.components.Intro
import dev.webauthn.samples.composepasskey.ui.components.PrfCryptoCard
import dev.webauthn.samples.composepasskey.ui.components.RestoreCredentialCard
import dev.webauthn.samples.composepasskey.ui.components.SessionActionsCard

@Composable
internal fun MainScreen(
    state: MainUiState,
    onShowLogs: () -> Unit,
    onSignInWithPrf: () -> Unit,
    onEncrypt: () -> Unit,
    onDecrypt: () -> Unit,
    onClearPrfSession: () -> Unit,
    onCreateRestoreCredential: (Boolean) -> Unit,
    onGetRestoreCredential: () -> Unit,
    onClearRestoreCredential: () -> Unit,
    onPlaintextChange: (String) -> Unit,
    onLogout: () -> Unit,
    config: PasskeyDemoConfig = PasskeyDemoConfig(),
) {
    DemoScreen(onShowLogs) {
        Intro("Signed in", state.userName)
        state.upgradeMessage?.let { Text(it) }
        AdaptivePanels(
            primary = {
                PrfCryptoCard(
                    supportsPrf = state.supportsPrf,
                    actionsEnabled = !state.busy,
                    prfRunning = state.busy && !state.restoreRunning,
                    sessionState = state.sessionState,
                    plaintext = state.plaintext,
                    decryptedText = state.decryptedText,
                    statusMessage = state.statusMessage,
                    onPlaintextChange = onPlaintextChange,
                    onSignInWithPrf = onSignInWithPrf,
                    onEncrypt = onEncrypt,
                    onDecrypt = onDecrypt,
                    onClearSession = onClearPrfSession,
                )
            },
            secondary = {
                CapabilitiesCard(state.capabilities)
                RestoreCredentialCard(
                    available = state.restoreCredentialAvailable,
                    verified = state.restoreSessionVerified,
                    actionsEnabled = !state.busy,
                    statusMessage = state.restoreStatusMessage,
                    onCreateRestoreCredential = onCreateRestoreCredential,
                    onGetRestoreCredential = onGetRestoreCredential,
                    onClearRestoreCredential = onClearRestoreCredential,
                )
                ConfigurationCard(config)
                SessionActionsCard(onLogout = onLogout)
            },
        )
    }
}
