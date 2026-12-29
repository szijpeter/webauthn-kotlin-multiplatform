package dev.webauthn.samples.backend

import dev.webauthn.model.Origin
import dev.webauthn.model.ResidentKeyRequirement
import dev.webauthn.model.RpId
import dev.webauthn.model.UserHandle
import dev.webauthn.model.ValidationResult
import dev.webauthn.serialization.WebAuthnDtoMapper
import dev.webauthn.server.ConditionalRegistration
import dev.webauthn.server.RegistrationFinishRequest
import dev.webauthn.server.RegistrationService
import dev.webauthn.server.RegistrationStartRequest
import dev.webauthn.server.ktor.RegistrationFinishPayload
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.request.header
import io.ktor.server.request.receive
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.post
import io.ktor.server.routing.route
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference

private class PendingUpgrade(val token: String, val registration: ConditionalRegistration)

// This opt-in sample has one password account. A new login replaces the previous pending upgrade.
internal fun Route.passwordUpgradeRoutes(
    registrations: RegistrationService,
    config: SampleBackendConfig,
    password: String,
) {
    val rpId = RpId.parseOrThrow(config.upgradeRpId)
    val user = UserHandle.fromBytes(SecureRandom().generateSeed(32))
    val credentials = Base64.getEncoder().encodeToString("${config.upgradeUser}:$password".encodeToByteArray())
    val expected = "Basic $credentials".encodeToByteArray()
    val pending = AtomicReference<PendingUpgrade?>()
    val allowedOrigins = buildSet {
        add("https://${rpId.value}")
        val sha256 = config.androidSha256.replace(":", "")
        if (sha256.matches(Regex("[0-9a-fA-F]{64}"))) {
            val hash = Base64.getUrlEncoder().withoutPadding().encodeToString(sha256.hexToByteArray())
            add("android:apk-key-hash:$hash")
        }
    }

    route("/webauthn/upgrade") {
        post("/start") {
            val auth = call.request.header(HttpHeaders.Authorization).orEmpty()
            if (!MessageDigest.isEqual(expected, auth.encodeToByteArray())) {
                return@post call.respond(HttpStatusCode.Unauthorized)
            }
            val origin = call.request.header("X-WebAuthn-Origin")
            if (origin == null || origin !in allowedOrigins) return@post call.respond(HttpStatusCode.Forbidden)
            val registration = registrations.startConditional(
                RegistrationStartRequest(
                    rpId = rpId,
                    rpName = "WebAuthn Kotlin Demo",
                    origin = Origin.parseOrThrow(origin),
                    userName = config.upgradeUser,
                    userDisplayName = config.upgradeUser,
                    userHandle = user,
                    residentKey = ResidentKeyRequirement.REQUIRED,
                ),
            )
            val login = PendingUpgrade(UUID.randomUUID().toString(), registration)
            pending.set(login)
            call.response.header(HttpHeaders.CacheControl, "no-store")
            call.response.header("X-Upgrade-Session", login.token)
            call.respond(WebAuthnDtoMapper.fromModel(registration.options))
        }

        post("/finish") {
            val login = pending.get()
            if (login == null || call.request.header(HttpHeaders.Authorization) != "Bearer ${login.token}" ||
                !pending.compareAndSet(login, null)
            ) {
                return@post call.respond(HttpStatusCode.Unauthorized)
            }
            val payload = call.receive<RegistrationFinishPayload>()
            val raw = WebAuthnDtoMapper.toRawModel(payload.response)
            if (raw !is ValidationResult.Valid) return@post call.respond(HttpStatusCode.BadRequest)
            when (registrations.finishConditional(RegistrationFinishRequest(raw.value), login.registration)) {
                is ValidationResult.Valid -> call.respond(mapOf("status" to "ok"))
                is ValidationResult.Invalid -> call.respond(HttpStatusCode.BadRequest)
            }
        }
    }
}
