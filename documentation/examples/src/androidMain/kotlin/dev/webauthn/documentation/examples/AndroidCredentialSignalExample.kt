package dev.webauthn.documentation.examples

// docs-region android-credential-signals
import dev.webauthn.client.PasskeyResult
import dev.webauthn.client.android.AndroidCredentialSignalClient
import dev.webauthn.model.CredentialId
import dev.webauthn.model.RpId
import dev.webauthn.model.UserHandle

// Use independently, only after the server confirms the corresponding event.
suspend fun onAuthenticatedPasskeyInventory(
    signals: AndroidCredentialSignalClient,
    rpId: RpId,
    user: UserHandle,
    allAcceptedPasskeyIds: List<CredentialId>,
): PasskeyResult<Unit> = signals.signalAllAcceptedCredentialIds(rpId, user, allAcceptedPasskeyIds)

suspend fun onConfirmedUnknownCredential(
    signals: AndroidCredentialSignalClient,
    rpId: RpId,
    unknownId: CredentialId,
): PasskeyResult<Unit> = signals.signalUnknownCredential(rpId, unknownId)

suspend fun onConfirmedProfileChange(
    signals: AndroidCredentialSignalClient,
    rpId: RpId,
    user: UserHandle,
    name: String,
    displayName: String,
): PasskeyResult<Unit> = signals.signalCurrentUserDetails(rpId, user, name, displayName)
// docs-endregion android-credential-signals
