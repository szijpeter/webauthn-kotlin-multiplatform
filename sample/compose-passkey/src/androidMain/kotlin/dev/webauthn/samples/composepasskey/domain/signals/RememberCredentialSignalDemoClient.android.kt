package dev.webauthn.samples.composepasskey.domain.signals

import android.os.Build
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import dev.webauthn.client.PasskeyResult
import dev.webauthn.client.android.AndroidCredentialSignalClient
import dev.webauthn.model.RpId
import dev.webauthn.model.UserHandle
import dev.webauthn.samples.composepasskey.domain.hasPlayServices

@Composable
internal actual fun rememberCredentialSignalDemoClient(): CredentialSignalDemoClient {
    val context = LocalContext.current
    return remember(context) {
        // AndroidX credentials-play-services-auth 1.6.0, MIN_GMS_APK_VERSION_SIGNAL_API.
        val minApi = Build.VERSION_CODES.VANILLA_ICE_CREAM
        if (!context.hasPlayServices(minApi = minApi, minVersion = 254_625_000L)) {
            return@remember UnsupportedCredentialSignalDemoClient()
        }
        AndroidCredentialSignalDemoClient(AndroidCredentialSignalClient(context))
    }
}

private class AndroidCredentialSignalDemoClient(
    private val delegate: AndroidCredentialSignalClient,
) : CredentialSignalDemoClient {
    override val isAvailable: Boolean = true

    override suspend fun signalCurrentUserDetails(
        rpId: RpId,
        userId: UserHandle,
        name: String,
        displayName: String,
    ): PasskeyResult<Unit> {
        return delegate.signalCurrentUserDetails(
            rpId = rpId,
            userId = userId,
            name = name,
            displayName = displayName,
        )
    }
}
