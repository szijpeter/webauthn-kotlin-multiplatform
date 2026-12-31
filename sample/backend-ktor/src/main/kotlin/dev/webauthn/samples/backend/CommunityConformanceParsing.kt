package dev.webauthn.samples.backend

import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.model.ValidationResult
import dev.webauthn.serialization.RegistrationResponseDto
import dev.webauthn.serialization.WebAuthnDtoMapper
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.put

internal val conformanceJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = false
}

internal fun JsonObject.parseRawRegistrationResponse(): RawRegistrationResponse? {
    val nested = this["response"]?.jsonObject
    val credential = if (nested?.get("response") is JsonObject) {
        // A Ktor envelope must not compete with a second credential at the root.
        require(keys.none { it == "id" || it == "rawId" || it == "type" })
        nested
    } else {
        this
    }
    requireNotNull(credential.stringValue("type"))
    val id = requireNotNull(credential.stringValue("id"))
    val normalized = if ("rawId" in credential) credential else buildJsonObject {
        credential.forEach { (key, value) -> put(key, value) }
        put("rawId", id)
    }
    val dto = conformanceJson.decodeFromJsonElement(RegistrationResponseDto.serializer(), normalized)
    return when (val result = WebAuthnDtoMapper.toRawModel(dto)) {
        is ValidationResult.Valid -> result.value
        is ValidationResult.Invalid -> null
    }
}
