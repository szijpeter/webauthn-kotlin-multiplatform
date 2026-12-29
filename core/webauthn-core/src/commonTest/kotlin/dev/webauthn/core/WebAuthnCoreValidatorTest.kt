package dev.webauthn.core

import dev.webauthn.model.AttestedCredentialData
import dev.webauthn.model.AuthenticationResponse
import dev.webauthn.model.AuthenticatorData
import dev.webauthn.model.Aaguid
import dev.webauthn.model.Base64UrlBytes
import dev.webauthn.model.Challenge
import dev.webauthn.model.CollectedClientData
import dev.webauthn.model.CosePublicKey
import dev.webauthn.model.CredentialId
import dev.webauthn.model.Origin
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.PublicKeyCredentialParameters
import dev.webauthn.model.PublicKeyCredentialRequestOptions
import dev.webauthn.model.PublicKeyCredentialRpEntity
import dev.webauthn.model.PublicKeyCredentialType
import dev.webauthn.model.PublicKeyCredentialUserEntity
import dev.webauthn.model.RegistrationResponse
import dev.webauthn.model.RpIdHash
import dev.webauthn.model.RpId
import dev.webauthn.model.UserHandle
import dev.webauthn.model.ValidationResult
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class WebAuthnCoreValidatorTest {
    @Test
    fun clientDataFailsForTypeMismatch() {
        val challenge = sampleChallenge(1)
        val result = WebAuthnCoreValidator.validateClientData(
            clientData = CollectedClientData(
                type = "webauthn.get",
                challenge = challenge,
                origin = sampleOrigin(),
            ),
            expectedType = WebAuthnClientDataType.CREATE,
            expectedChallenge = challenge,
            expectedOrigin = sampleOrigin(),
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun clientDataFailsForChallengeMismatch() {
        val result = WebAuthnCoreValidator.validateClientData(
            clientData = CollectedClientData(
                type = "webauthn.get",
                challenge = sampleChallenge(2),
                origin = sampleOrigin(),
            ),
            expectedType = WebAuthnClientDataType.GET,
            expectedChallenge = sampleChallenge(3),
            expectedOrigin = sampleOrigin(),
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun clientDataFailsForOriginMismatch() {
        val result = WebAuthnCoreValidator.validateClientData(
            clientData = CollectedClientData(
                type = "webauthn.get",
                challenge = sampleChallenge(4),
                origin = Origin.parseOrThrow("https://example.com"),
            ),
            expectedType = WebAuthnClientDataType.GET,
            expectedChallenge = sampleChallenge(4),
            expectedOrigin = Origin.parseOrThrow("https://login.example.com"),
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun clientDataPassesForExactMatch() {
        val challenge = sampleChallenge(5)
        val result = WebAuthnCoreValidator.validateClientData(
            clientData = CollectedClientData(
                type = "webauthn.get",
                challenge = challenge,
                origin = sampleOrigin(),
            ),
            expectedType = WebAuthnClientDataType.GET,
            expectedChallenge = challenge,
            expectedOrigin = sampleOrigin(),
        )

        assertTrue(result is ValidationResult.Valid)
    }

    @Test
    fun clientDataPassesForAllowedOrigin() {
        val challenge = sampleChallenge(10)
        val result = WebAuthnCoreValidator.validateClientData(
            clientData = CollectedClientData(
                type = "webauthn.get",
                challenge = challenge,
                origin = Origin.parseOrThrow("https://other.example.com"),
            ),
            expectedType = WebAuthnClientDataType.GET,
            expectedChallenge = challenge,
            expectedOrigin = sampleOrigin(),
            allowedOrigins = [Origin.parseOrThrow("https://other.example.com")],
        )

        assertTrue(result is ValidationResult.Valid)
    }

    @Test
    fun clientDataFailsForOriginNotInAllowedList() {
        val result = WebAuthnCoreValidator.validateClientData(
            clientData = CollectedClientData(
                type = "webauthn.get",
                challenge = sampleChallenge(11),
                origin = Origin.parseOrThrow("https://evil.com"),
            ),
            expectedType = WebAuthnClientDataType.GET,
            expectedChallenge = sampleChallenge(11),
            expectedOrigin = sampleOrigin(),
            allowedOrigins = [Origin.parseOrThrow("https://other.example.com")],
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun authenticatorDataFailsForInvalidRpIdHashLength() {
        assertFailsWith<IllegalArgumentException> {
            RpIdHash.fromBytes(ByteArray(31))
        }
    }

    @Test
    fun authenticatorDataFailsForMissingUserPresenceFlag() {
        val result = WebAuthnCoreValidator.validateAuthenticatorData(
            data = AuthenticatorData(
                rpIdHash = rpIdHash(0),
                flags = 0,
                signCount = 1,
            ),
            previousSignCount = 0,
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun authenticatorDataFailsForNonIncreasingSignCount() {
        val result = WebAuthnCoreValidator.validateAuthenticatorData(
            data = AuthenticatorData(
                rpIdHash = rpIdHash(0),
                flags = WebAuthnCoreValidator.USER_PRESENCE_FLAG,
                signCount = 5,
            ),
            previousSignCount = 5,
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun authenticatorDataAllowsZeroCounterCases() {
        val bothZero = WebAuthnCoreValidator.validateAuthenticatorData(
            data = AuthenticatorData(
                rpIdHash = rpIdHash(0),
                flags = WebAuthnCoreValidator.USER_PRESENCE_FLAG,
                signCount = 0,
            ),
            previousSignCount = 0,
        )
        val currentZero = WebAuthnCoreValidator.validateAuthenticatorData(
            data = AuthenticatorData(
                rpIdHash = rpIdHash(0),
                flags = WebAuthnCoreValidator.USER_PRESENCE_FLAG,
                signCount = 0,
            ),
            previousSignCount = 10,
        )

        assertTrue(bothZero is ValidationResult.Valid)
        assertTrue(currentZero is ValidationResult.Valid)
    }

    @Test
    fun authenticatorDataFailsWhenUvRequiredButNotSet() {
        val result = WebAuthnCoreValidator.validateAuthenticatorData(
            data = AuthenticatorData(
                rpIdHash = rpIdHash(0),
                flags = WebAuthnCoreValidator.USER_PRESENCE_FLAG,
                signCount = 1,
            ),
            previousSignCount = 0,
            uvPolicy = UserVerificationPolicy.REQUIRED,
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun authenticatorDataPassesWhenUvRequiredAndSet() {
        val result = WebAuthnCoreValidator.validateAuthenticatorData(
            data = AuthenticatorData(
                rpIdHash = rpIdHash(0),
                flags = WebAuthnCoreValidator.USER_PRESENCE_FLAG or WebAuthnCoreValidator.USER_VERIFICATION_FLAG,
                signCount = 1,
            ),
            previousSignCount = 0,
            uvPolicy = UserVerificationPolicy.REQUIRED,
        )

        assertTrue(result is ValidationResult.Valid)
    }

    @Test
    fun authenticatorDataPassesWhenUvPreferredAndNotSet() {
        val result = WebAuthnCoreValidator.validateAuthenticatorData(
            data = AuthenticatorData(
                rpIdHash = rpIdHash(0),
                flags = WebAuthnCoreValidator.USER_PRESENCE_FLAG,
                signCount = 1,
            ),
            previousSignCount = 0,
            uvPolicy = UserVerificationPolicy.PREFERRED,
        )

        assertTrue(result is ValidationResult.Valid)
    }

    @Test
    fun authenticatorDataFailsWhenBackupStateSetWithoutBackupEligible() {
        val result = WebAuthnCoreValidator.validateAuthenticatorData(
            data = AuthenticatorData(
                rpIdHash = rpIdHash(0),
                flags = WebAuthnCoreValidator.USER_PRESENCE_FLAG or WebAuthnCoreValidator.BACKUP_STATE_FLAG,
                signCount = 1,
            ),
            previousSignCount = 0,
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun authenticatorDataPassesWhenBackupStateAndEligibleBothSet() {
        val result = WebAuthnCoreValidator.validateAuthenticatorData(
            data = AuthenticatorData(
                rpIdHash = rpIdHash(0),
                flags = WebAuthnCoreValidator.USER_PRESENCE_FLAG or
                    WebAuthnCoreValidator.BACKUP_ELIGIBLE_FLAG or
                    WebAuthnCoreValidator.BACKUP_STATE_FLAG,
                signCount = 1,
            ),
            previousSignCount = 0,
        )

        assertTrue(result is ValidationResult.Valid)
    }

    @Test
    fun requireAllowedCredentialPassesWhenAllowListIsEmpty() {
        val result = WebAuthnCoreValidator.requireAllowedCredential(
            response = sampleAuthenticationResponse(sampleCredentialId(1)),
            allowedCredentialIds = emptySet(),
        )
        assertTrue(result is ValidationResult.Valid)
    }

    @Test
    fun requireAllowedCredentialFailsForCredentialOutsideAllowList() {
        val result = WebAuthnCoreValidator.requireAllowedCredential(
            response = sampleAuthenticationResponse(sampleCredentialId(2)),
            allowedCredentialIds = [sampleCredentialId(3)],
        )
        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun requireAllowedCredentialPassesForCredentialInAllowList() {
        val credential = sampleCredentialId(4)
        val result = WebAuthnCoreValidator.requireAllowedCredential(
            response = sampleAuthenticationResponse(credential),
            allowedCredentialIds = [credential],
        )
        assertTrue(result is ValidationResult.Valid)
    }

    @Test
    fun validateRegistrationFailsWhenClientDataIsInvalid() {
        val challenge = sampleChallenge(6)
        val result = WebAuthnCoreValidator.validateRegistration(
            RegistrationValidationInput(
                options = sampleCreationOptions(challenge),
                response = sampleRegistrationResponse(sampleCredentialId(5), signCount = 1),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = challenge,
                    origin = sampleOrigin(),
                ),
                expectedOrigin = sampleOrigin(),
            ),
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun validateRegistrationReturnsCredentialIdAndSignCountForValidInput() {
        val challenge = sampleChallenge(7)
        val credential = sampleCredentialId(6)
        val signCount = 22L
        val result = WebAuthnCoreValidator.validateRegistration(
            RegistrationValidationInput(
                options = sampleCreationOptions(challenge),
                response = sampleRegistrationResponse(credential, signCount = signCount),
                clientData = CollectedClientData(
                    type = "webauthn.create",
                    challenge = challenge,
                    origin = sampleOrigin(),
                ),
                expectedOrigin = sampleOrigin(),
            ),
        )

        assertTrue(result is ValidationResult.Valid)
        assertEquals(credential.value.encoded(), result.value.credentialId.value.encoded())
        assertEquals(signCount, result.value.signCount)
    }

    @Test
    fun validateAuthenticationFailsWhenClientDataIsInvalid() {
        val challenge = sampleChallenge(8)
        val result = WebAuthnCoreValidator.validateAuthentication(
            AuthenticationValidationInput(
                options = sampleRequestOptions(challenge),
                response = sampleAuthenticationResponse(sampleCredentialId(7), signCount = 2),
                clientData = CollectedClientData(
                    type = "webauthn.create",
                    challenge = challenge,
                    origin = sampleOrigin(),
                ),
                expectedOrigin = sampleOrigin(),
                previousSignCount = 1,
            ),
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun authenticationAlwaysRequiresUserPresence() {
        val challenge = sampleChallenge(9)
        val result = WebAuthnCoreValidator.validateAuthentication(
            AuthenticationValidationInput(
                options = sampleRequestOptions(challenge),
                response = sampleAuthenticationResponse(sampleCredentialId(8), flags = 0),
                clientData = CollectedClientData(type = "webauthn.get", challenge = challenge, origin = sampleOrigin()),
                expectedOrigin = sampleOrigin(),
                previousSignCount = 0,
            ),
        )
        assertTrue(result is ValidationResult.Invalid)
        assertTrue(result.errors.any { it.field == "authenticatorData.flags" })
    }

    @Test
    fun validateAuthenticationReturnsCredentialIdAndSignCountForValidInput() {
        val challenge = sampleChallenge(9)
        val credential = sampleCredentialId(8)
        val signCount = 33L
        val result = WebAuthnCoreValidator.validateAuthentication(
            AuthenticationValidationInput(
                options = sampleRequestOptions(challenge),
                response = sampleAuthenticationResponse(credential, signCount = signCount),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = challenge,
                    origin = sampleOrigin(),
                ),
                expectedOrigin = sampleOrigin(),
                previousSignCount = 3,
            ),
        )

        assertTrue(result is ValidationResult.Valid)
        assertEquals(credential.value.encoded(), result.value.credentialId.value.encoded())
        assertEquals(signCount, result.value.signCount)
    }

    private fun sampleChallenge(seed: Int): Challenge = Challenge.fromBytes(ByteArray(16) { seed.toByte() })

    private fun sampleOrigin(): Origin = Origin.parseOrThrow("https://example.com")

    private fun sampleRpId(): RpId = RpId.parseOrThrow("example.com")

    private fun sampleCredentialId(seed: Int): CredentialId = CredentialId.fromBytes(ByteArray(16) { seed.toByte() })

    private fun sampleCreationOptions(challenge: Challenge): PublicKeyCredentialCreationOptions {
        return PublicKeyCredentialCreationOptions(
            rp = PublicKeyCredentialRpEntity(id = sampleRpId(), name = "Example"),
            user = PublicKeyCredentialUserEntity(
                id = UserHandle.fromBytes(ByteArray(16) { 11 }),
                name = "alice",
                displayName = "Alice",
            ),
            challenge = challenge,
            pubKeyCredParams = [
                PublicKeyCredentialParameters(
                    type = PublicKeyCredentialType.PUBLIC_KEY,
                    alg = -7,
                ),
            ],
        )
    }

    private fun sampleRequestOptions(challenge: Challenge): PublicKeyCredentialRequestOptions {
        return PublicKeyCredentialRequestOptions(
            challenge = challenge,
            rpId = sampleRpId(),
        )
    }

    private fun sampleRegistrationResponse(
        credentialId: CredentialId,
        signCount: Long,
        flags: Int = WebAuthnCoreValidator.USER_PRESENCE_FLAG,
    ): RegistrationResponse {
        return RegistrationResponse(
            credentialId = credentialId,
            clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)),
            attestationObject = Base64UrlBytes.fromBytes(byteArrayOf(4, 5, 6)),
            rawAuthenticatorData = AuthenticatorData(
                rpIdHash = rpIdHash(1),
                flags = flags,
                signCount = signCount,
            ),
            attestedCredentialData = AttestedCredentialData(
                aaguid = aaguid(0),
                credentialId = credentialId,
                cosePublicKey = CosePublicKey.fromBytes(byteArrayOf(9, 8, 7)),
            ),
        )
    }

    private fun sampleAuthenticationResponse(
        credentialId: CredentialId,
        signCount: Long = 1,
        flags: Int = WebAuthnCoreValidator.USER_PRESENCE_FLAG,
    ): AuthenticationResponse {
        return AuthenticationResponse(
            credentialId = credentialId,
            clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)),
            rawAuthenticatorData = Base64UrlBytes.fromBytes(ByteArray(37)),
            authenticatorData = AuthenticatorData(
                rpIdHash = rpIdHash(2),
                flags = flags,
                signCount = signCount,
            ),
            signature = Base64UrlBytes.fromBytes(byteArrayOf(7, 7, 7)),
            userHandle = null,
        )
    }

    private fun rpIdHash(seed: Int): RpIdHash = RpIdHash.fromBytes(ByteArray(32) { seed.toByte() })

    private fun aaguid(seed: Int): Aaguid = Aaguid.fromBytes(ByteArray(16) { seed.toByte() })

    private fun base64UrlBytes(vararg value: Int): Base64UrlBytes =
        Base64UrlBytes.fromBytes(ByteArray(value.size) { index -> value[index].toByte() })

}
