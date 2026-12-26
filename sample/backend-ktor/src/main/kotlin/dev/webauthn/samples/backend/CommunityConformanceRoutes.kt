package dev.webauthn.samples.backend

import dev.webauthn.model.Origin
import dev.webauthn.model.RegistrationResponse
import dev.webauthn.model.RpId
import dev.webauthn.model.UserHandle
import dev.webauthn.model.ValidationResult
import dev.webauthn.serialization.KotlinxWebAuthnJsonCodec
import dev.webauthn.serialization.PublicKeyCredentialCreationOptionsDto
import dev.webauthn.serialization.WebAuthnDtoMapper
import dev.webauthn.server.InMemoryChallengeStore
import dev.webauthn.server.InMemoryCredentialStore
import dev.webauthn.server.InMemoryUserAccountStore
import dev.webauthn.server.RegistrationFinishRequest
import dev.webauthn.server.RegistrationService
import dev.webauthn.server.crypto.JvmRpIdHasher
import dev.webauthn.server.crypto.StrictAttestationVerifier
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.call
import io.ktor.server.plugins.BadRequestException
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.encodeToJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

/** RP settings for the optional, isolated registration test routes. */
public data class CommunityConformanceConfig(
    val rpId: RpId,
    val rpName: String,
    val origin: Origin,
)

private const val USER_HANDLE_BYTES = 64

internal fun Application.installCommunityConformanceRoutes(config: CommunityConformanceConfig) {
    // Test registrations and ordinary demo registrations cannot complete each other's challenges.
    val registrationService = RegistrationService(
        InMemoryChallengeStore(), InMemoryCredentialStore(), InMemoryUserAccountStore(),
        StrictAttestationVerifier(), JvmRpIdHasher(), KotlinxWebAuthnJsonCodec(),
    )
    val handles = ConcurrentHashMap<String, UserHandle>()
    val random = SecureRandom()
    fun handleFor(name: String): UserHandle = handles.computeIfAbsent(name) {
        UserHandle.fromBytes(random.generateSeed(USER_HANDLE_BYTES))
    }
    routing {
        post("/attestation/options") {
            val payload = call.readRegistration { it.communityOptions(config, ::handleFor) } ?: return@post
            val options = registrationService.start(payload.request).copy(
                attestation = payload.attestation,
                authenticatorAttachment = payload.attachment,
            )
            val fields = conformanceJson.encodeToJsonElement(
                PublicKeyCredentialCreationOptionsDto.serializer(),
                WebAuthnDtoMapper.fromModel(options),
            ).jsonObject
            call.respond(buildJsonObject {
                put("status", "ok")
                put("errorMessage", "")
                fields.forEach { (key, value) -> put(key, value) }
            })
        }
        post("/attestation/result") {
            val response = call.readRegistration { it.parseRawRegistrationResponse() } ?: return@post
            when (val result = registrationService.finish(RegistrationFinishRequest(response))) {
                is ValidationResult.Valid -> call.respondConformanceRegistrationSuccess(result)
                is ValidationResult.Invalid -> call.respondConformanceError("Registration verification failed")
            }
        }
    }
}

private suspend fun <T : Any> ApplicationCall.readRegistration(parse: (JsonObject) -> T?): T? {
    val request = try {
        parse(receive<JsonObject>())
    } catch (_: BadRequestException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    }
    if (request == null) respondConformanceError("Invalid registration request")
    return request
}

private suspend fun ApplicationCall.respondConformanceRegistrationSuccess(
    result: ValidationResult.Valid<RegistrationResponse>,
) {
    respond(
        HttpStatusCode.OK,
        mapOf(
            "status" to "ok",
            "errorMessage" to "",
            "credentialId" to result.value.credentialId.value.encoded(),
        ),
    )
}

private suspend fun ApplicationCall.respondConformanceError(message: String) {
    respond(
        HttpStatusCode.BadRequest,
        buildJsonObject {
            put("status", "failed")
            put("errorMessage", message)
            put("errors", buildJsonArray { add(message) })
        },
    )
}
