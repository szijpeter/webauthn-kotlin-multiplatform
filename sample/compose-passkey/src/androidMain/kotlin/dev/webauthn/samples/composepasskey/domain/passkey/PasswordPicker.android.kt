package dev.webauthn.samples.composepasskey.domain.passkey

import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalContext
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPasswordOption
import androidx.credentials.PasswordCredential
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.NoCredentialException

@Composable
internal actual fun rememberPasswordPicker(): suspend () -> SavedPassword? {
    val context = LocalContext.current
    return {
        try {
            val result = CredentialManager.create(context).getCredential(
                context,
                GetCredentialRequest(listOf(GetPasswordOption())),
            )
            (result.credential as? PasswordCredential)?.let { SavedPassword(it.id, it.password) }
        } catch (_: NoCredentialException) {
            null
        } catch (_: GetCredentialCancellationException) {
            null
        }
    }
}
