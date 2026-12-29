package dev.webauthn.samples.backend

import dev.webauthn.model.Origin
import dev.webauthn.model.RpId
import dev.webauthn.model.UserHandle
import dev.webauthn.model.UserVerificationRequirement
import dev.webauthn.model.ValidationResult
import dev.webauthn.serialization.KotlinxWebAuthnJsonCodec
import dev.webauthn.serialization.WebAuthnDtoMapper
import dev.webauthn.server.AuthenticationFinishRequest
import dev.webauthn.server.AuthenticationService
import dev.webauthn.server.AuthenticationStartRequest
import dev.webauthn.server.CredentialStore
import dev.webauthn.server.InMemoryChallengeStore
import dev.webauthn.server.InMemoryCredentialStore
import dev.webauthn.server.InMemoryUserAccountStore
import dev.webauthn.server.RegistrationFinishRequest
import dev.webauthn.server.RegistrationService
import dev.webauthn.server.RegistrationStartRequest
import dev.webauthn.server.crypto.JvmRpIdHasher
import dev.webauthn.server.crypto.JvmSignatureVerifier
import dev.webauthn.server.crypto.StrictAttestationVerifier
import dev.webauthn.server.ktor.AuthenticationFinishPayload
import dev.webauthn.server.ktor.RegistrationFinishPayload
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.request.header
import io.ktor.server.request.receive
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

private const val SESSION_LIFETIME_MS = 600_000L
private val codec = KotlinxWebAuthnJsonCodec()

// Each authenticated account has its own restore-only keys. Challenges live in one login session.
internal class RestoreSessions(private val config: SampleBackendConfig) {
    val rp = RpId.parseOrThrow(config.upgradeRpId)
    val androidOrigin = config.androidSha256.replace(":", "").takeIf { it.matches(Regex("[0-9a-fA-F]{64}")) }
        ?.let { Origin.parseOrThrow("android:apk-key-hash:" + Base64.getUrlEncoder().withoutPadding()
            .encodeToString(it.hexToByteArray())) }
    private val keys = ConcurrentHashMap<UserHandle, InMemoryCredentialStore>()
    private val sessions = ConcurrentHashMap<String, RestoreSession>()

    fun issue(call: ApplicationCall, user: UserHandle) {
        val origin = androidOrigin ?: return
        val token = UUID.randomUUID().toString()
        sessions.entries.removeIf { it.value.expired }
        sessions["Bearer $token"] = RestoreSession(
            user, rp, origin, keys.computeIfAbsent(user) { InMemoryCredentialStore() },
        )
        call.response.header(HttpHeaders.CacheControl, "no-store")
        call.response.header("X-Restore-Session", token)
    }

    fun resolve(call: ApplicationCall): RestoreSession? {
        val authorization = call.request.header(HttpHeaders.Authorization) ?: return null
        return sessions[authorization]?.takeUnless { it.expired }
    }

    fun logout(call: ApplicationCall) {
        call.request.header(HttpHeaders.Authorization)?.let { sessions.remove(it) }
    }
}

internal class RestoreSession(
    private val user: UserHandle,
    private val rp: RpId,
    private val origin: Origin,
    keys: CredentialStore,
) {
    private val expiresAt = System.currentTimeMillis() + SESSION_LIFETIME_MS
    val expired: Boolean get() = System.currentTimeMillis() >= expiresAt
    private val challenges = InMemoryChallengeStore()
    private val users = InMemoryUserAccountStore()
    val registrations = RegistrationService(
        challenges, keys, users, StrictAttestationVerifier(), JvmRpIdHasher(), codec,
    )
    val assertions = AuthenticationService(challenges, keys, users, JvmSignatureVerifier(), JvmRpIdHasher(), codec)

    suspend fun creationOptions() = registrations.start(
        RegistrationStartRequest(
            rpId = rp,
            rpName = "WebAuthn Restore Demo",
            origin = origin,
            userName = user.value.encoded(),
            userDisplayName = "Signed-in account",
            userHandle = user,
            userVerification = UserVerificationRequirement.DISCOURAGED,
        ),
    ).copy(excludeCredentials = [])

    suspend fun requestOptions() = assertions.start(
        AuthenticationStartRequest(rp, origin, userVerification = UserVerificationRequirement.DISCOURAGED),
    )
}

internal fun Route.restoreRoutes(
    sessions: RestoreSessions,
    authentication: AuthenticationService,
    passkeys: CredentialStore,
) {
    route("/webauthn/restore") {
        // Use the verified credential's stored owner, never a username or handle from the app.
        post("/session") {
            val request = call.assertion() ?: return@post call.respond(HttpStatusCode.BadRequest)
            val result = authentication.finish(request)
            if (result !is ValidationResult.Valid) return@post call.respond(HttpStatusCode.Unauthorized)
            val key = passkeys.findById(result.value.credentialId)
            val data = codec.decodeCollectedClientData(request.response.clientDataJson)
            if (key != null && key.rpId == sessions.rp &&
                data is ValidationResult.Valid && data.value.origin == sessions.androidOrigin
            ) {
                sessions.issue(call, key.userId)
            }
            call.respond(mapOf("status" to "ok"))
        }
        post("/logout") {
            sessions.logout(call)
            call.respond(HttpStatusCode.NoContent)
        }
        post("/registration/start") {
            val session = sessions.resolve(call) ?: return@post call.respond(HttpStatusCode.Unauthorized)
            call.respond(WebAuthnDtoMapper.fromModel(session.creationOptions()))
        }
        post("/registration/finish") {
            val session = sessions.resolve(call) ?: return@post call.respond(HttpStatusCode.Unauthorized)
            val response = call.receive<RegistrationFinishPayload>().response
            val raw = WebAuthnDtoMapper.toRawModel(response)
            if (raw !is ValidationResult.Valid) return@post call.respond(HttpStatusCode.BadRequest)
            call.finishRestore(session.registrations.finish(RegistrationFinishRequest(raw.value)))
        }
        post("/authentication/start") {
            val session = sessions.resolve(call) ?: return@post call.respond(HttpStatusCode.Unauthorized)
            val options = session.requestOptions()
            if (options !is ValidationResult.Valid) return@post call.respond(HttpStatusCode.BadRequest)
            call.respond(WebAuthnDtoMapper.fromModel(options.value))
        }
        post("/authentication/finish") {
            val session = sessions.resolve(call) ?: return@post call.respond(HttpStatusCode.Unauthorized)
            val request = call.assertion() ?: return@post call.respond(HttpStatusCode.BadRequest)
            call.finishRestore(session.assertions.finish(request))
        }
    }
}

private suspend fun ApplicationCall.assertion(): AuthenticationFinishRequest? {
    val raw = WebAuthnDtoMapper.toRawModel(receive<AuthenticationFinishPayload>().response)
    return if (raw is ValidationResult.Valid) AuthenticationFinishRequest(raw.value) else null
}

private suspend fun ApplicationCall.finishRestore(result: ValidationResult<*>) {
    if (result is ValidationResult.Valid) respond(mapOf("status" to "ok")) else respond(HttpStatusCode.BadRequest)
}
