package dev.webauthn.samples.composepasskey.domain.restore

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalContext
import dev.webauthn.client.PasskeyResult
import dev.webauthn.client.android.AndroidRestoreCredentialClient
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.PublicKeyCredentialRequestOptions
import dev.webauthn.model.RawAuthenticationResponse
import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.samples.composepasskey.domain.hasPlayServices
import dev.webauthn.serialization.KotlinxWebAuthnJsonCodec

@Composable
internal actual fun rememberRestoreCredentialDemoClient(): RestoreCredentialDemoClient {
    val context = LocalContext.current
    return remember(context) {
        if (!context.hasPlayServices(minApi = 28, minVersion = 242_200_000L)) {
            return@remember UnsupportedRestoreCredentialDemoClient()
        }
        AndroidRestoreCredentialDemoClient(
            AndroidRestoreCredentialClient(
                context = context,
                codec = KotlinxWebAuthnJsonCodec(),
            ),
        )
    }
}

private class AndroidRestoreCredentialDemoClient(
    private val delegate: AndroidRestoreCredentialClient,
) : RestoreCredentialDemoClient {
    override val isAvailable: Boolean = true

    override suspend fun createRestoreCredential(
        options: PublicKeyCredentialCreationOptions,
        isCloudBackupEnabled: Boolean,
    ): PasskeyResult<RawRegistrationResponse> {
        return delegate.createRestoreCredential(
            options = options,
            isCloudBackupEnabled = isCloudBackupEnabled,
        )
    }

    override suspend fun getRestoreCredential(
        options: PublicKeyCredentialRequestOptions,
    ): PasskeyResult<RawAuthenticationResponse> {
        return delegate.getRestoreCredential(options)
    }

    override suspend fun clearRestoreCredential(): PasskeyResult<Unit> {
        return delegate.clearRestoreCredential()
    }
}
