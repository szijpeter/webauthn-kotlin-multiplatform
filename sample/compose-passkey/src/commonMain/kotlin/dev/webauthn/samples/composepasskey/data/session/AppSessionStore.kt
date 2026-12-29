package dev.webauthn.samples.composepasskey.data.session

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

internal sealed interface AppSessionState {
    data object SignedOut : AppSessionState

    data class SignedIn(
        val userName: String,
        val upgradeMessage: String? = null,
    ) : AppSessionState
}

internal class AppSessionStore {
    val state: StateFlow<AppSessionState> field =
        MutableStateFlow<AppSessionState>(AppSessionState.SignedOut)

    fun signIn(userName: String, upgradeMessage: String? = null) {
        state.value = AppSessionState.SignedIn(userName, upgradeMessage)
    }

    fun signOut() {
        state.value = AppSessionState.SignedOut
    }
}
