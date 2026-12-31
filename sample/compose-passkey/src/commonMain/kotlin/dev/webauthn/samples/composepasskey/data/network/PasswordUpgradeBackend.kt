package dev.webauthn.samples.composepasskey.data.network

import dev.webauthn.client.CeremonyStart
import dev.webauthn.client.RegistrationBackend
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.model.getOrThrow
import dev.webauthn.network.kotlinx.DefaultPasskeyFinishResult
import dev.webauthn.network.kotlinx.KotlinxKtorPasskeyContractCodec
import dev.webauthn.samples.composepasskey.domain.passkey.PasskeyDemoConfig
import dev.webauthn.samples.composepasskey.domain.passkey.withoutPrfResults
import dev.webauthn.samples.composepasskey.domain.passkey.SavedPassword
import io.ktor.client.HttpClient
import io.ktor.client.request.basicAuth
import io.ktor.client.request.bearerAuth
import io.ktor.client.request.header
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.URLProtocol
import io.ktor.http.Url
import io.ktor.http.contentType

internal class PasswordUpgradeBackend(
    private val client: HttpClient,
    private val config: PasskeyDemoConfig,
    private val onVerified: (HttpResponse) -> Unit = {},
) : RegistrationBackend<SavedPassword, String, Boolean> {
    private val base = config.endpointBase.normalizedEndpoint() + "/webauthn/upgrade"
    private val codec = KotlinxKtorPasskeyContractCodec()

    override suspend fun start(input: SavedPassword): CeremonyStart<String, PublicKeyCredentialCreationOptions> {
        require(config.allowsCredentials())
        require(input.name == config.userName)
        val result = client.post("$base/start") {
            basicAuth(input.name, input.password)
            header("X-WebAuthn-Origin", config.origin)
        }
        check(result.status == HttpStatusCode.OK)
        val token = checkNotNull(result.headers["X-Upgrade-Session"])
        val options = codec.decodeRegistrationStart(result.bodyAsText()).getOrThrow().options
        check(options.rp.id.value == config.rpId && options.user.name == input.name)
        onVerified(result)
        return CeremonyStart(token, options)
    }

    override suspend fun finish(state: String, response: RawRegistrationResponse): Boolean {
        val result = client.post("$base/finish") {
            bearerAuth(state)
            contentType(ContentType.Application.Json)
            setBody(codec.encodeRegistrationFinish(Unit, response.withoutPrfResults()))
        }
        return result.status == HttpStatusCode.OK &&
            codec.decodeRegistrationFinish(result.bodyAsText()) == DefaultPasskeyFinishResult.Verified
    }
}

internal fun PasskeyDemoConfig.allowsCredentials(): Boolean {
    val url = Url(endpointBase.normalizedEndpoint())
    val local = url.protocol == URLProtocol.HTTP && rpId == "localhost" &&
        (url.host == "localhost" || url.host == "127.0.0.1")
    return local || (url.protocol == URLProtocol.HTTPS && url.host == rpId)
}
