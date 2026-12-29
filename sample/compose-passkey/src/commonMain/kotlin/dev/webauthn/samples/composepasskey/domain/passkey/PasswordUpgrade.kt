package dev.webauthn.samples.composepasskey.domain.passkey

import androidx.compose.runtime.Composable
import dev.webauthn.client.CeremonyFailure
import dev.webauthn.client.CeremonyResult
import dev.webauthn.client.PasskeyClientError
import dev.webauthn.client.PasskeyCreateOptions
import dev.webauthn.client.PasskeyFlow
import dev.webauthn.client.PasskeyPhase
import dev.webauthn.client.RegistrationBackend
import dev.webauthn.runtime.runSuspendCatching

// Deliberately no data-class toString, UI persistence or logging.
internal class SavedPassword(val name: String, val password: String)

@Composable
internal expect fun rememberPasswordPicker(): suspend () -> SavedPassword?

internal enum class UpgradeOutcome(val message: String) {
    CREATED("Passkey added. Log out and choose Sign In to try it."),
    SKIPPED("Your password worked. No automatic passkey upgrade was available."),
    FAILED("Your password worked. Passkey registration could not be confirmed."),
}

internal suspend fun signInAndUpgrade(
    flow: PasskeyFlow,
    backend: RegistrationBackend<SavedPassword, String, Boolean>,
    pickPassword: suspend () -> SavedPassword?,
    onPhase: (PasskeyPhase) -> Unit,
): DemoCeremonyState {
    val action = DemoPasskeyAction.PASSWORD_UPGRADE
    val login = runSuspendCatching { pickPassword() }.getOrElse {
        return DemoCeremonyState.Failure(
            action,
            DemoCeremonyError.Platform(
                PasskeyClientError.Platform("Could not get a saved password. Check the app association."),
            ),
        )
    } ?: return DemoCeremonyState.Failure(
        action,
        DemoCeremonyError.Platform(PasskeyClientError.NoCredential("Select a saved demo password to try an upgrade.")),
    )
    var signedIn = false
    val result = runSuspendCatching {
        flow.register(login, backend, PasskeyCreateOptions.Conditional) { phase ->
            // Only the authenticated start endpoint can return options for this account.
            if (phase == PasskeyPhase.PLATFORM_PROMPT) signedIn = true
            onPhase(phase)
        }
    }.getOrNull()
    if (!signedIn) {
        return DemoCeremonyState.Failure(
            action,
            DemoCeremonyError.Backend("Password sign-in failed. Check the demo account, server and app association."),
        )
    }
    val outcome = when {
        result is CeremonyResult.Success && result.value -> UpgradeOutcome.CREATED
        result is CeremonyResult.Failure && result.error.isSkippedUpgrade() -> UpgradeOutcome.SKIPPED
        else -> UpgradeOutcome.FAILED
    }
    return DemoCeremonyState.PasswordSignedIn(login.name, outcome)
}

private fun CeremonyFailure.isSkippedUpgrade(): Boolean = this is CeremonyFailure.Platform &&
    (error is PasskeyClientError.NoCredential || error is PasskeyClientError.UserCancelled)
