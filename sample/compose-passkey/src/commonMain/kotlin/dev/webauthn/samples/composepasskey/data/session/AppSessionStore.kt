package dev.webauthn.samples.composepasskey.data.session

import dev.webauthn.samples.composepasskey.data.network.RestoreBackend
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
    var restore: RestoreBackend? = null
    val state: StateFlow<AppSessionState> field =
        MutableStateFlow<AppSessionState>(AppSessionState.SignedOut)

    fun signIn(userName: String, upgradeMessage: String? = null) {
        state.value = AppSessionState.SignedIn(userName, upgradeMessage)
    }

    fun signOut() {
        restore = null
        state.value = AppSessionState.SignedOut
    }
}
