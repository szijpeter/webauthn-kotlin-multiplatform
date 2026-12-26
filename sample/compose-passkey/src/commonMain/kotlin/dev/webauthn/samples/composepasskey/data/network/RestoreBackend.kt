package dev.webauthn.samples.composepasskey.data.network

import dev.webauthn.client.AuthenticationBackend
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.PublicKeyCredentialRequestOptions
import dev.webauthn.model.RawAuthenticationResponse
import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.model.getOrThrow
import dev.webauthn.network.kotlinx.AuthenticationStartPayload
import dev.webauthn.network.kotlinx.DefaultPasskeyFinishResult
import dev.webauthn.network.kotlinx.KotlinxKtorPasskeyContractCodec
import dev.webauthn.samples.composepasskey.data.session.AppSessionStore
import dev.webauthn.samples.composepasskey.domain.passkey.PasskeyDemoConfig
import dev.webauthn.samples.composepasskey.domain.passkey.withoutPrfResults
import io.ktor.client.HttpClient
import io.ktor.client.request.bearerAuth
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.http.isSuccess

internal interface RestoreBackend {
    suspend fun startRegistration(): PublicKeyCredentialCreationOptions
    suspend fun finishRegistration(response: RawRegistrationResponse): DefaultPasskeyFinishResult
    suspend fun startAuthentication(): PublicKeyCredentialRequestOptions
    suspend fun finishAuthentication(response: RawAuthenticationResponse): DefaultPasskeyFinishResult
    suspend fun logout()
}

private val codec = KotlinxKtorPasskeyContractCodec()

internal class DemoLoginBackend(
    private val backend: DemoPasskeyBackend,
    private val http: HttpClient,
    config: PasskeyDemoConfig,
    private val sessions: AppSessionStore,
    restoreAvailable: Boolean,
) : AuthenticationBackend<AuthenticationStartPayload, Unit, DefaultPasskeyFinishResult> by backend.authentication {
    private val base = config.endpointBase.normalizedEndpoint() + "/webauthn/restore"
    private val enabled = restoreAvailable && config.allowsCredentials()

    override suspend fun finish(state: Unit, response: RawAuthenticationResponse): DefaultPasskeyFinishResult {
        val assertion = response.withoutPrfResults()
        if (!enabled) return backend.authentication.finish(state, assertion)
        val result = http.post("$base/session") {
            contentType(ContentType.Application.Json)
            setBody(codec.encodeAuthenticationFinish(state, assertion))
        }
        if (result.status != HttpStatusCode.OK) return DefaultPasskeyFinishResult.Rejected("Sign-in failed.")
        val verified = codec.decodeAuthenticationFinish(result.bodyAsText())
        if (verified == DefaultPasskeyFinishResult.Verified) bindRestoreSession(result)
        return verified
    }

    fun bindRestoreSession(response: HttpResponse) {
        if (!enabled) return
        sessions.restore = response.headers["X-Restore-Session"]?.let { HttpRestoreBackend(http, base, it) }
    }
}

// Never send the configured username, handle or an ordinary passkey allow/exclude list.
private class HttpRestoreBackend(
    private val http: HttpClient,
    private val base: String,
    private val token: String,
) : RestoreBackend {
    override suspend fun startRegistration(): PublicKeyCredentialCreationOptions =
        codec.decodeRegistrationStart(post("registration/start")).getOrThrow().options

    override suspend fun finishRegistration(response: RawRegistrationResponse): DefaultPasskeyFinishResult =
        codec.decodeRegistrationFinish(
            post("registration/finish", codec.encodeRegistrationFinish(Unit, response.withoutPrfResults())),
        )

    override suspend fun startAuthentication(): PublicKeyCredentialRequestOptions =
        codec.decodeAuthenticationStart(post("authentication/start")).getOrThrow().options

    override suspend fun finishAuthentication(response: RawAuthenticationResponse): DefaultPasskeyFinishResult =
        codec.decodeAuthenticationFinish(
            post("authentication/finish", codec.encodeAuthenticationFinish(Unit, response.withoutPrfResults())),
        )

    override suspend fun logout() {
        post("logout")
    }

    private suspend fun post(path: String, body: String? = null): String {
        val response = http.post("$base/$path") {
            bearerAuth(token)
            if (body != null) {
                contentType(ContentType.Application.Json)
                setBody(body)
            }
        }
        check(response.status.isSuccess()) { "Restore request rejected. Sign in again and retry." }
        return response.bodyAsText()
    }
}
