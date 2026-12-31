package dev.webauthn.samples.composepasskey.domain.passkey

import dev.webauthn.client.CeremonyStart
import dev.webauthn.client.RegistrationBackend
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.network.kotlinx.DefaultPasskeyFinishResult
import dev.webauthn.network.kotlinx.RegistrationStartPayload

// Keep the server's profile scoped to this ceremony. A rejected finish must never trigger a report.
internal class ProfileRegistrationBackend(
    private val delegate: RegistrationBackend<RegistrationStartPayload, Unit, DefaultPasskeyFinishResult>,
) : RegistrationBackend<RegistrationStartPayload, PublicKeyCredentialCreationOptions, DemoCeremonyState> {
    override suspend fun start(input: RegistrationStartPayload) = delegate.start(input).options.let { options ->
        CeremonyStart(state = options, options = options)
    }

    override suspend fun finish(
        state: PublicKeyCredentialCreationOptions,
        response: RawRegistrationResponse,
    ): DemoCeremonyState = delegate.finish(Unit, response.withoutPrfResults()).toState(DemoPasskeyAction.REGISTER) {
        DemoCeremonyState.Registered(state.rp.id, state.user)
    }
}

internal fun DefaultPasskeyFinishResult.toState(
    action: DemoPasskeyAction,
    onVerified: () -> DemoCeremonyState.Success,
): DemoCeremonyState = when (this) {
    DefaultPasskeyFinishResult.Verified -> onVerified()
    is DefaultPasskeyFinishResult.Rejected -> DemoCeremonyState.Failure(
        action,
        DemoCeremonyError.Rejected(message ?: "The server rejected the response."),
    )
}
