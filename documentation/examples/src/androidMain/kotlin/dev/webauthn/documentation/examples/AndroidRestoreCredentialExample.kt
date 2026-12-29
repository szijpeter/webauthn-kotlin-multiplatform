package dev.webauthn.documentation.examples

// docs-region android-restore-client
import android.app.Activity
import dev.webauthn.client.PasskeyResult
import dev.webauthn.client.android.AndroidRestoreCredentialClient
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.PublicKeyCredentialRequestOptions
import dev.webauthn.model.RawAuthenticationResponse
import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.serialization.KotlinxWebAuthnJsonCodec

/** Handle creation, restored launch and logout as separate events for the signed-in account. */
class RestoreEvents(activity: Activity) {
    private val keys = AndroidRestoreCredentialClient(activity.applicationContext, KotlinxWebAuthnJsonCodec())

    // Request options from the authenticated restore endpoint and verify the response there.
    suspend fun afterSignIn(
        options: PublicKeyCredentialCreationOptions,
        cloudBackup: Boolean,
    ): PasskeyResult<RawRegistrationResponse> = keys.createRestoreCredential(options, cloudBackup)

    // Only a successful server verification of this assertion can establish a new session.
    suspend fun onRestoredLaunch(
        options: PublicKeyCredentialRequestOptions,
    ): PasskeyResult<RawAuthenticationResponse> = keys.getRestoreCredential(options)

    suspend fun onSignOut(): PasskeyResult<Unit> = keys.clearRestoreCredential()
}
// docs-endregion android-restore-client
