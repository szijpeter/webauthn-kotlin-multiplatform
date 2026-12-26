package dev.webauthn.samples.backend

import dev.webauthn.model.AttestationConveyancePreference
import dev.webauthn.model.AuthenticatorAttachment
import dev.webauthn.model.ResidentKeyRequirement
import dev.webauthn.model.UserHandle
import dev.webauthn.model.UserVerificationRequirement
import dev.webauthn.server.RegistrationStartRequest
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

internal data class CommunityOptions(
    val request: RegistrationStartRequest,
    val attestation: AttestationConveyancePreference?,
    val attachment: AuthenticatorAttachment?,
)

internal fun JsonObject.communityOptions(
    config: CommunityConformanceConfig,
    handleFor: (String) -> UserHandle,
): CommunityOptions {
    val username = requireNotNull(alias("username", "userName"))
    val displayName = alias("displayName", "userDisplayName") ?: username
    val selection = this["authenticatorSelection"]?.jsonObject
    val residentKey = residentKey(selection)
    val verification = selection?.enumValue<UserVerificationRequirement>("userVerification")
        ?: UserVerificationRequirement.PREFERRED
    val attachment = selection?.enumValue<AuthenticatorAttachment>("authenticatorAttachment")
    val attestation = enumValue<AttestationConveyancePreference>("attestation")
    return CommunityOptions(
        request = RegistrationStartRequest(
            rpId = config.rpId,
            rpName = config.rpName,
            origin = config.origin,
            userName = username,
            userDisplayName = displayName,
            userHandle = handleFor(username),
            residentKey = residentKey,
            userVerification = verification,
        ),
        attestation = attestation,
        attachment = attachment,
    )
}

private fun JsonObject.residentKey(selection: JsonObject?): ResidentKeyRequirement {
    val nested = selection?.enumValue<ResidentKeyRequirement>("residentKey")
    // The sample's Ktor start payload puts residentKey at the top level.
    val top = enumValue<ResidentKeyRequirement>("residentKey")
    require(nested == null || top == null || nested == top)
    val legacy = selection?.get("requireResidentKey")?.jsonPrimitive?.let {
        require(!it.isString)
        requireNotNull(it.booleanOrNull)
    }
    val value = nested ?: top ?: if (legacy == true) {
        ResidentKeyRequirement.REQUIRED
    } else {
        ResidentKeyRequirement.DISCOURAGED
    }
    require(legacy == null || legacy == (value == ResidentKeyRequirement.REQUIRED))
    return value
}

private inline fun <reified T : Enum<T>> JsonObject.enumValue(key: String): T? =
    stringValue(key)?.let { value ->
        requireNotNull(enumValues<T>().firstOrNull { it.name.lowercase().replace('_', '-') == value })
    }

private fun JsonObject.alias(primary: String, alternate: String): String? {
    val first = stringValue(primary)
    val second = stringValue(alternate)
    require(first == null || second == null || first == second)
    return first ?: second
}

internal fun JsonObject.stringValue(key: String): String? = this[key]?.jsonPrimitive?.let {
    require(it.isString && it.content.isNotBlank())
    it.content
}
