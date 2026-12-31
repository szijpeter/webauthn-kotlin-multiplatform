package dev.webauthn.server

import dev.webauthn.core.CeremonyType
import dev.webauthn.core.ChallengeSession
import dev.webauthn.core.OriginMetadataProvider
import dev.webauthn.core.WebAuthnExtensionHook
import dev.webauthn.crypto.CoseAlgorithm
import dev.webauthn.model.AuthenticationExtensionsClientInputs
import dev.webauthn.model.AuthenticationExtensionsClientOutputs
import dev.webauthn.model.Base64UrlBytes
import dev.webauthn.model.Challenge
import dev.webauthn.model.CollectedClientData
import dev.webauthn.model.CosePublicKey
import dev.webauthn.model.CredentialId
import dev.webauthn.model.ExperimentalWebAuthnL3Api
import dev.webauthn.model.Origin
import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.model.RpId
import dev.webauthn.model.UserVerificationRequirement
import dev.webauthn.model.RpIdHash
import dev.webauthn.model.UserHandle
import dev.webauthn.model.ValidationResult
import dev.webauthn.model.getOrThrow
import dev.webauthn.serialization.AuthenticationResponseDto
import dev.webauthn.serialization.AuthenticationResponsePayloadDto
import dev.webauthn.serialization.RegistrationResponseDto
import dev.webauthn.serialization.RegistrationResponsePayloadDto
import dev.webauthn.serialization.WebAuthnDtoMapper
import dev.webauthn.server.crypto.JvmRpIdHasher
import dev.webauthn.server.crypto.JvmSignatureVerifier
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import java.security.MessageDigest
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class ServiceSmokeTest {
    @Test
    fun registrationStartIssuesChallengeAndParams() = runBlocking {
        val rpIdHasher = JvmRpIdHasher()
        val registrationService = RegistrationService(
            challengeStore = InMemoryChallengeStore(),
            credentialStore = InMemoryCredentialStore(),
            userAccountStore = InMemoryUserAccountStore(),
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            attestationPolicy = AttestationPolicy.Strict,
        )

        val options = registrationService.start(
            RegistrationStartRequest(
                rpId = RpId.parseOrThrow("example.com"),
                rpName = "Example",
                origin = Origin.parseOrThrow("https://example.com"),
                userName = "alice",
                userDisplayName = "Alice",
                userHandle = UserHandle.fromBytes(ByteArray(16) { 7 }),
            ),
        )

        assertTrue(options.challenge.value.bytes().isNotEmpty())
        assertEquals(3, options.pubKeyCredParams.size)
    }

    @Test
    fun registrationFinishStoresCredential() = runBlocking {
        val options = registrations.start(account)
        val request = registrationResponse(options.challenge, flags = 0x41)
        assertTrue(registrations.finish(request) is ValidationResult.Valid)
        assertEquals(account.userHandle, credentials.findById(request.response.credentialId)?.userId)
    }

    @Test
    fun onlyAuthenticatedConditionalRegistrationAcceptsAbsentPresence() = runBlocking {
        val ordinary = registrations.start(account)
        val upgrade = registrations.startConditional(account)
        val response = registrationResponse(upgrade.options.challenge, flags = 0x40)
        val explicit = registrationResponse(ordinary.challenge, flags = 0x40)

        assertTrue(registrations.finishConditional(explicit, upgrade) is ValidationResult.Invalid)
        val absent = registrations.finish(explicit)
        assertTrue(absent is ValidationResult.Invalid)
        assertEquals("authenticatorData.flags", absent.errors.single().field)
        assertTrue(registrations.finish(response) is ValidationResult.Invalid)
        assertTrue(credentials.findById(response.response.credentialId) == null)
        assertTrue(registrations.finishConditional(response, upgrade) is ValidationResult.Valid)
        assertEquals(account.userHandle, credentials.findById(response.response.credentialId)?.userId)
        assertTrue(registrations.finishConditional(response, upgrade) is ValidationResult.Invalid)
    }

    @Test
    fun overlappingRegistrationsCannotReplaceAnExistingCredential() = runBlocking {
        val service = registrationService(object : CredentialStore by credentials {
            override suspend fun save(credential: StoredCredential) {
                yield() // Let the second finish reach the store before this write completes.
                credentials.save(credential)
            }
        })
        val other = account.copy(userName = "bob", userHandle = UserHandle.fromBytes(ByteArray(16) { 8 }))
        val first = registrationResponse(service.start(account).challenge, 0x41)
        val second = registrationResponse(service.start(other).challenge, 0x41)
        val saved = async { service.finish(first) }
        val duplicate = async { service.finish(second) }
        assertTrue(saved.await() is ValidationResult.Valid)
        val rejected = duplicate.await()
        assertTrue(rejected is ValidationResult.Invalid)
        assertEquals("credentialId", rejected.errors.single().field)
        assertEquals(account.userHandle, credentials.findById(first.response.credentialId)?.userId)
        assertTrue(credentials.findByUserId(other.userHandle).isEmpty())
    }

    @Test
    fun cancelledCredentialWriteAllowsRetryWithAFreshChallenge() = runBlocking {
        var first = true
        val service = registrationService(object : CredentialStore by credentials {
            override suspend fun save(credential: StoredCredential) {
                if (first) {
                    first = false
                    throw CancellationException("Write cancelled")
                }
                credentials.save(credential)
            }
        })

        val cancelled = registrationResponse(service.start(account).challenge, 0x41)
        assertFailsWith<CancellationException> { service.finish(cancelled) }
        val retry = registrationResponse(service.start(account).challenge, 0x41)
        assertTrue(service.finish(retry) is ValidationResult.Valid)
    }

    @Test
    fun conditionalRegistrationCannotReplaceAnExistingCredential() = runBlocking {
        val first = registrations.start(account)
        val response = registrationResponse(first.challenge, 0x41)
        assertTrue(registrations.finish(response) is ValidationResult.Valid)
        val grant = registrations.startConditional(account)
        assertEquals(response.response.credentialId, grant.options.excludeCredentials.single().id)
        val duplicate = registrationResponse(grant.options.challenge, 0x40)
        val rejected = registrations.finishConditional(duplicate, grant)
        assertTrue(rejected is ValidationResult.Invalid)
        assertEquals("credentialId", rejected.errors.single().field)
    }

    @Test
    fun conditionalRegistrationRequiresOriginalAccountAndUnexpiredSession() = runBlocking {
        val grant = registrations.startConditional(account)
        val response = registrationResponse(grant.options.challenge, flags = 0x40)
        users.save(UserAccount(UserHandle.fromBytes(byteArrayOf(9)), account.userName, "Other"))
        val changed = registrations.finishConditional(response, grant)
        assertTrue(changed is ValidationResult.Invalid)
        assertEquals("user", changed.errors.single().field)

        val expired = registrations.startConditional(account)
        clock += account.timeoutMs + 1
        val late = registrations.finishConditional(registrationResponse(expired.options.challenge, 0x40), expired)
        assertTrue(late is ValidationResult.Invalid)
        assertEquals("challenge", late.errors.single().field)
        assertTrue(credentials.findById(response.response.credentialId) == null)
    }

    @Test
    fun conditionalRegistrationStillEnforcesUserVerificationAndOrigin() = runBlocking {
        val upgrade = registrations.startConditional(
            account.copy(userVerification = UserVerificationRequirement.REQUIRED),
        )
        val response = registrationResponse(upgrade.options.challenge, 0x40)
        val failed = registrations.finishConditional(response, upgrade)
        assertTrue(failed is ValidationResult.Invalid)
        assertTrue(failed.errors.single().message.contains("User verification"))
        val next = registrations.startConditional(account)
        val origin = Origin.parseOrThrow("https://other.example")
        val wrongOrigin = registrationResponse(next.options.challenge, 0x40, origin)
        assertTrue(registrations.finishConditional(wrongOrigin, next) is ValidationResult.Invalid)
        assertTrue(credentials.findById(response.response.credentialId) == null)
    }

    private val credentials = InMemoryCredentialStore()
    private val users = InMemoryUserAccountStore()
    private var clock = 1_000L
    private val registrations = registrationService(credentials)

    private fun registrationService(store: CredentialStore) = RegistrationService(
        challengeStore = InMemoryChallengeStore(),
        credentialStore = store,
        userAccountStore = users,
        attestationVerifier = { ValidationResult.Valid(Unit) },
        rpIdHasher = JvmRpIdHasher(),
        clientDataDecoder = TestCollectedClientDataDecoder,
        nowEpochMs = { clock },
    )
    private val account = RegistrationStartRequest(
        rpId = RpId.parseOrThrow("example.com"),
        rpName = "Example",
        origin = Origin.parseOrThrow("https://example.com"),
        userName = "alice",
        userDisplayName = "Alice",
        userHandle = UserHandle.fromBytes(ByteArray(16) { 7 }),
    )

    private fun registrationResponse(
        challenge: Challenge,
        flags: Int,
        origin: Origin = account.origin,
    ): RegistrationFinishRequest {
        val id = CredentialId.fromBytes(ByteArray(16) { 0x21 })
        val data = registrationAuthenticatorDataBytes(
            rpIdHash = JvmRpIdHasher().hashRpId(account.rpId.value),
            flags = flags,
            signCount = 1,
            credentialId = id.value.bytes(),
            cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
        )
        return RegistrationFinishRequest(
            RawRegistrationResponse(
                credentialId = id,
                clientDataJson = Base64UrlBytes.parse(
                    encodeTestCollectedClientData("webauthn.create", challenge, origin),
                    "clientDataJSON",
                ).getOrThrow(),
                attestationObject = Base64UrlBytes.fromBytes(attestationObjectWithAuthData(data)),
            ),
        )
    }

    @Test
    fun registrationFinishCallsExtensionHooks() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()

        var hookCalled = false
        val hook = object : WebAuthnExtensionHook {
            @OptIn(ExperimentalWebAuthnL3Api::class)
            override fun validateRegistrationExtensions(
                inputs: AuthenticationExtensionsClientInputs?,
                outputs: AuthenticationExtensionsClientOutputs?,
            ): ValidationResult<Unit> {
                hookCalled = true
                return ValidationResult.Valid(Unit)
            }

            @OptIn(ExperimentalWebAuthnL3Api::class)
            override fun validateAuthenticationExtensions(
                inputs: AuthenticationExtensionsClientInputs?,
                outputs: AuthenticationExtensionsClientOutputs?,
            ): ValidationResult<Unit> = ValidationResult.Valid(Unit)
        }

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            attestationPolicy = AttestationPolicy.Strict,
            extensionHooks = [hook],
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 7 }),
        )
        val options = registrationService.start(startRequest)
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x21 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41,
                signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )

        registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create",
                    challenge = options.challenge,
                    origin = startRequest.origin,
                ),
            ),
        )

        assertTrue(hookCalled)
    }

    @Test
    fun authenticationFinishUpdatesSignatureCounter() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()
        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            attestationPolicy = AttestationPolicy.Strict,
        )
        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _: CoseAlgorithm, _: ByteArray, _: ByteArray, _: ByteArray -> true },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 9 }),
        )
        val registrationOptions = registrationService.start(startRequest)
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x31 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41,
                signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )
        val registrationResult = registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create",
                    challenge = registrationOptions.challenge,
                    origin = startRequest.origin,
                ),
            ),
        )
        assertTrue(registrationResult is ValidationResult.Valid)

        val authStart = authenticationService.start(
            AuthenticationStartRequest(
                rpId = startRequest.rpId,
                origin = startRequest.origin,
                userName = startRequest.userName,
            ),
        )
        assertTrue(authStart is ValidationResult.Valid)
        val authChallenge: Challenge = authStart.value.challenge
        val authData = authenticationAuthenticatorDataBytes(
            rpIdHash = rpIdHasher.hashRpId(startRequest.rpId.value),
            flags = 0x01,
            signCount = 2,
        )
        val authFinish = authenticationService.finish(
            AuthenticationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(AuthenticationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = AuthenticationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(7, 7, 7)).encoded(),
                        authenticatorData = Base64UrlBytes.fromBytes(authData).encoded(),
                        signature = Base64UrlBytes.fromBytes(byteArrayOf(1, 1, 1)).encoded(),
                        userHandle = null,
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = authChallenge,
                    origin = startRequest.origin,
                ),
            ),
        )

        assertTrue(authFinish is ValidationResult.Valid)
        assertEquals(2, credentialStore.findById(credentialId)?.signCount)
    }

    @Test
    fun authenticationStartFailsForUnknownUser() = runBlocking {
        val authenticationService = AuthenticationService(
            challengeStore = InMemoryChallengeStore(),
            credentialStore = InMemoryCredentialStore(),
            userAccountStore = InMemoryUserAccountStore(),
            signatureVerifier = byteArraySignatureVerifier { _: CoseAlgorithm, _: ByteArray, _: ByteArray, _: ByteArray -> true },
            rpIdHasher = JvmRpIdHasher(),
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        val result = authenticationService.start(
            AuthenticationStartRequest(
                rpId = RpId.parseOrThrow("example.com"),
                origin = Origin.parseOrThrow("https://example.com"),
                userName = "missing",
            ),
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun authenticationStartIncludesAllowCredentialsWhenUserNamePresent() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpId = RpId.parseOrThrow("example.com")
        val origin = Origin.parseOrThrow("https://example.com")
        val userHandle = UserHandle.fromBytes(ByteArray(16) { 0x11 })
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x21 })

        userStore.save(UserAccount(id = userHandle, name = "alice", displayName = "Alice"))
        credentialStore.save(
            StoredCredential(
                credentialId = credentialId,
                userId = userHandle,
                rpId = rpId,
                publicKeyCose = CosePublicKey.fromBytes(byteArrayOf(0xA1.toByte(), 0x01, 0x02)),
                signCount = 0,
            ),
        )

        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _, _, _, _ -> true },
            rpIdHasher = JvmRpIdHasher(),
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        val result = authenticationService.start(
            AuthenticationStartRequest(
                rpId = rpId,
                origin = origin,
                userName = "alice",
            ),
        )

        assertTrue(result is ValidationResult.Valid)
        assertEquals(1, result.value.allowCredentials.size)
        assertEquals(credentialId, result.value.allowCredentials.single().id)
    }

    @Test
    fun authenticationStartKeepsAllowCredentialsEmptyWhenUserNameMissing() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpId = RpId.parseOrThrow("example.com")
        val origin = Origin.parseOrThrow("https://example.com")
        val userHandle = UserHandle.fromBytes(ByteArray(16) { 0x12 })
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x22 })

        userStore.save(UserAccount(id = userHandle, name = "alice", displayName = "Alice"))
        credentialStore.save(
            StoredCredential(
                credentialId = credentialId,
                userId = userHandle,
                rpId = rpId,
                publicKeyCose = CosePublicKey.fromBytes(byteArrayOf(0xA1.toByte(), 0x01, 0x02)),
                signCount = 0,
            ),
        )

        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _, _, _, _ -> true },
            rpIdHasher = JvmRpIdHasher(),
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        val result = authenticationService.start(
            AuthenticationStartRequest(
                rpId = rpId,
                origin = origin,
                userName = null,
            ),
        )

        assertTrue(result is ValidationResult.Valid)
        assertTrue(result.value.allowCredentials.isEmpty())
    }

    @Test
    fun authenticationFinishDiscoverableModeSucceedsForKnownCredential() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()
        val rpId = RpId.parseOrThrow("example.com")
        val origin = Origin.parseOrThrow("https://example.com")
        val challenge = Challenge.fromBytes(ByteArray(32) { 0x31 })
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x41 })

        credentialStore.save(
            StoredCredential(
                credentialId = credentialId,
                userId = UserHandle.fromBytes(ByteArray(16) { 0x51 }),
                rpId = rpId,
                publicKeyCose = CosePublicKey.fromBytes(byteArrayOf(0xA1.toByte(), 0x01, 0x02)),
                signCount = 1,
            ),
        )
        challengeStore.put(
            ChallengeSession(
                challenge = challenge,
                rpId = rpId,
                origin = origin,
                userName = null,
                createdAtEpochMs = 1_000,
                expiresAtEpochMs = 61_000,
                type = CeremonyType.AUTHENTICATION,
            ),
        )

        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _, _, _, _ -> true },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            nowEpochMs = { 2_000 },
        )

        val authData = authenticationAuthenticatorDataBytes(
            rpIdHash = rpIdHasher.hashRpId(rpId.value),
            flags = 0x01,
            signCount = 2,
        )
        val result = authenticationService.finish(
            AuthenticationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(AuthenticationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = AuthenticationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        authenticatorData = Base64UrlBytes.fromBytes(authData).encoded(),
                        signature = Base64UrlBytes.fromBytes(byteArrayOf(9, 9, 9)).encoded(),
                        userHandle = null,
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = challenge,
                    origin = origin,
                ),
            ),
        )

        assertTrue(result is ValidationResult.Valid)
    }

    @Test
    fun authenticationFinishDiscoverableModeFailsForUnknownCredential() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpId = RpId.parseOrThrow("example.com")
        val origin = Origin.parseOrThrow("https://example.com")
        val challenge = Challenge.fromBytes(ByteArray(32) { 0x32 })
        val unknownCredentialId = CredentialId.fromBytes(ByteArray(16) { 0x42 })

        challengeStore.put(
            ChallengeSession(
                challenge = challenge,
                rpId = rpId,
                origin = origin,
                userName = null,
                createdAtEpochMs = 1_000,
                expiresAtEpochMs = 61_000,
                type = CeremonyType.AUTHENTICATION,
            ),
        )

        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _, _, _, _ -> true },
            rpIdHasher = JvmRpIdHasher(),
            clientDataDecoder = TestCollectedClientDataDecoder,
            nowEpochMs = { 2_000 },
        )

        val result = authenticationService.finish(
            AuthenticationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(AuthenticationResponseDto(
                    id = unknownCredentialId.value.encoded(),
                    rawId = unknownCredentialId.value.encoded(),
                    response = AuthenticationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        authenticatorData = Base64UrlBytes.fromBytes(ByteArray(37) { 1 }).encoded(),
                        signature = Base64UrlBytes.fromBytes(byteArrayOf(9, 9, 9)).encoded(),
                        userHandle = null,
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = challenge,
                    origin = origin,
                ),
            ),
        )

        assertTrue(result is ValidationResult.Invalid)
        assertEquals("credentialId", result.errors.single().field)
    }

    @Test
    fun authenticationFinishNamedModeRejectsCredentialFromDifferentUser() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()
        val rpId = RpId.parseOrThrow("example.com")
        val origin = Origin.parseOrThrow("https://example.com")
        val challenge = Challenge.fromBytes(ByteArray(32) { 0x33 })
        val aliceHandle = UserHandle.fromBytes(ByteArray(16) { 0x61 })
        val bobHandle = UserHandle.fromBytes(ByteArray(16) { 0x62 })
        val aliceCredential = CredentialId.fromBytes(ByteArray(16) { 0x71 })
        val bobCredential = CredentialId.fromBytes(ByteArray(16) { 0x72 })

        userStore.save(UserAccount(id = aliceHandle, name = "alice", displayName = "Alice"))
        userStore.save(UserAccount(id = bobHandle, name = "bob", displayName = "Bob"))
        credentialStore.save(
            StoredCredential(
                credentialId = aliceCredential,
                userId = aliceHandle,
                rpId = rpId,
                publicKeyCose = CosePublicKey.fromBytes(byteArrayOf(0xA1.toByte(), 0x01, 0x02)),
                signCount = 1,
            ),
        )
        credentialStore.save(
            StoredCredential(
                credentialId = bobCredential,
                userId = bobHandle,
                rpId = rpId,
                publicKeyCose = CosePublicKey.fromBytes(byteArrayOf(0xA1.toByte(), 0x01, 0x02)),
                signCount = 1,
            ),
        )
        challengeStore.put(
            ChallengeSession(
                challenge = challenge,
                rpId = rpId,
                origin = origin,
                userName = "alice",
                createdAtEpochMs = 1_000,
                expiresAtEpochMs = 61_000,
                type = CeremonyType.AUTHENTICATION,
            ),
        )

        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _, _, _, _ -> true },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            nowEpochMs = { 2_000 },
        )

        val authData = authenticationAuthenticatorDataBytes(
            rpIdHash = rpIdHasher.hashRpId(rpId.value),
            flags = 0x01,
            signCount = 2,
        )
        val result = authenticationService.finish(
            AuthenticationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(AuthenticationResponseDto(
                    id = bobCredential.value.encoded(),
                    rawId = bobCredential.value.encoded(),
                    response = AuthenticationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        authenticatorData = Base64UrlBytes.fromBytes(authData).encoded(),
                        signature = Base64UrlBytes.fromBytes(byteArrayOf(9, 9, 9)).encoded(),
                        userHandle = null,
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = challenge,
                    origin = origin,
                ),
            ),
        )

        assertTrue(result is ValidationResult.Invalid)
        assertEquals("credentialId", result.errors.single().field)
        assertTrue(result.errors.single().message.contains("does not belong"))
    }

    @Test
    fun registrationFinishFailsForRpIdHashMismatch() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()
        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            attestationPolicy = AttestationPolicy.Strict,
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 7 }),
        )
        val options = registrationService.start(startRequest)
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x21 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = RpIdHash.fromBytes(ByteArray(32) { 0xFF.toByte() }),
                flags = 0x41,
                signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )

        val finish = registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create",
                    challenge = options.challenge,
                    origin = startRequest.origin,
                ),
            ),
        )

        assertTrue(finish is ValidationResult.Invalid)
    }

    @Test
    fun registrationFinishFailsForExpiredChallenge() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()
        var currentTime = 1000L

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            attestationPolicy = AttestationPolicy.Strict,
            nowEpochMs = { currentTime },
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 7 }),
            timeoutMs = 60_000,
        )
        val options = registrationService.start(startRequest)

        // Jump time well past the 60s timeout
        currentTime = 1000L + 120_000L

        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x21 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41,
                signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )

        val result = registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create",
                    challenge = options.challenge,
                    origin = startRequest.origin,
                ),
            ),
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun registrationFinishFailsForOriginMismatch() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 7 }),
        )
        val options = registrationService.start(startRequest)

        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x21 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41,
                signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )

        val result = registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create",
                    challenge = options.challenge,
                    origin = Origin.parseOrThrow("https://evil.com"), // wrong origin
                ),
            ),
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun registrationFinishFailsForDeletedUser() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        var storedUser: UserAccount? = null
        val userStore = object : UserAccountStore {
            override suspend fun findByName(name: String): UserAccount? {
                return storedUser?.takeIf { it.name == name }
            }

            override suspend fun save(user: UserAccount) {
                storedUser = user
            }
        }
        val rpIdHasher = JvmRpIdHasher()

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 7 }),
        )
        val options = registrationService.start(startRequest)
        storedUser = null

        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x21 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41,
                signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )

        val result = registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create",
                    challenge = options.challenge,
                    origin = startRequest.origin,
                ),
            ),
        )

        assertTrue(result is ValidationResult.Invalid)
        assertEquals("userName", result.errors.single().field)
    }

    @Test
    fun registrationFinishFailsForChallengeReplay() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 7 }),
        )
        val options = registrationService.start(startRequest)

        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x21 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41,
                signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )

        val finishRequest = RegistrationFinishRequest(
            rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                id = credentialId.value.encoded(),
                rawId = credentialId.value.encoded(),
                response = RegistrationResponsePayloadDto(
                    clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                    attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                ),
            )).getOrThrow(),
            clientData = CollectedClientData(
                type = "webauthn.create",
                challenge = options.challenge,
                origin = startRequest.origin,
            ),
        )

        val first = registrationService.finish(finishRequest)
        assertTrue(first is ValidationResult.Valid)

        // Second call with same challenge should fail (consumed)
        val second = registrationService.finish(finishRequest)
        assertTrue(second is ValidationResult.Invalid)
    }

    @Test
    fun authenticationFinishFailsForExpiredChallenge() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()
        var currentTime = 1000L

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            nowEpochMs = { currentTime },
        )
        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _: CoseAlgorithm, _: ByteArray, _: ByteArray, _: ByteArray -> true },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            nowEpochMs = { currentTime },
        )

        // Register first
        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 9 }),
        )
        val regOptions = registrationService.start(startRequest)
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x31 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41,
                signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )
        registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create",
                    challenge = regOptions.challenge,
                    origin = startRequest.origin,
                ),
            ),
        )

        // Start auth
        val authStart = authenticationService.start(
            AuthenticationStartRequest(
                rpId = startRequest.rpId,
                origin = startRequest.origin,
                userName = startRequest.userName,
                timeoutMs = 60_000,
            ),
        )
        assertTrue(authStart is ValidationResult.Valid)
        val authChallenge = authStart.value.challenge

        // Expire the challenge
        currentTime = 1000L + 120_000L

        val authData = authenticationAuthenticatorDataBytes(
            rpIdHash = rpIdHasher.hashRpId("example.com"),
            flags = 0x01,
            signCount = 2,
        )

        val result = authenticationService.finish(
            AuthenticationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(AuthenticationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = AuthenticationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(7, 7, 7)).encoded(),
                        authenticatorData = Base64UrlBytes.fromBytes(authData).encoded(),
                        signature = Base64UrlBytes.fromBytes(byteArrayOf(1, 1, 1)).encoded(),
                        userHandle = null,
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = authChallenge,
                    origin = startRequest.origin,
                ),
            ),
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun authenticationFinishFailsForOriginMismatch() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )
        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _: CoseAlgorithm, _: ByteArray, _: ByteArray, _: ByteArray -> true },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        // Register
        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 9 }),
        )
        val regOptions = registrationService.start(startRequest)
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x31 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41, signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )
        registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(), rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create", challenge = regOptions.challenge, origin = startRequest.origin,
                ),
            ),
        )

        // Auth start
        val authStart = authenticationService.start(
            AuthenticationStartRequest(rpId = startRequest.rpId, origin = startRequest.origin, userName = "alice"),
        )
        assertTrue(authStart is ValidationResult.Valid)

        val authData = authenticationAuthenticatorDataBytes(
            rpIdHash = rpIdHasher.hashRpId("example.com"), flags = 0x01, signCount = 2,
        )

        val result = authenticationService.finish(
            AuthenticationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(AuthenticationResponseDto(
                    id = credentialId.value.encoded(), rawId = credentialId.value.encoded(),
                    response = AuthenticationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(7, 7, 7)).encoded(),
                        authenticatorData = Base64UrlBytes.fromBytes(authData).encoded(),
                        signature = Base64UrlBytes.fromBytes(byteArrayOf(1, 1, 1)).encoded(),
                        userHandle = null,
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = authStart.value.challenge,
                    origin = Origin.parseOrThrow("https://evil.com"), // wrong origin
                ),
            ),
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun authenticationFinishFailsForUnknownCredential() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )
        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _: CoseAlgorithm, _: ByteArray, _: ByteArray, _: ByteArray -> true },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        // Register with one credential
        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 9 }),
        )
        val regOptions = registrationService.start(startRequest)
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x31 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41, signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )
        registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(), rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create", challenge = regOptions.challenge, origin = startRequest.origin,
                ),
            ),
        )

        // Auth start
        val authStart = authenticationService.start(
            AuthenticationStartRequest(rpId = startRequest.rpId, origin = startRequest.origin, userName = "alice"),
        )
        assertTrue(authStart is ValidationResult.Valid)

        // Try to auth with a DIFFERENT (unknown) credential ID
        val unknownCredId = CredentialId.fromBytes(ByteArray(16) { 0xFF.toByte() })
        val authData = authenticationAuthenticatorDataBytes(
            rpIdHash = rpIdHasher.hashRpId("example.com"), flags = 0x01, signCount = 2,
        )

        val result = authenticationService.finish(
            AuthenticationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(AuthenticationResponseDto(
                    id = unknownCredId.value.encoded(), rawId = unknownCredId.value.encoded(),
                    response = AuthenticationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(7, 7, 7)).encoded(),
                        authenticatorData = Base64UrlBytes.fromBytes(authData).encoded(),
                        signature = Base64UrlBytes.fromBytes(byteArrayOf(1, 1, 1)).encoded(),
                        userHandle = null,
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = authStart.value.challenge,
                    origin = startRequest.origin,
                ),
            ),
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun authenticationFinishFailsForSignatureVerificationFailure() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )
        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _: CoseAlgorithm, _: ByteArray, _: ByteArray, _: ByteArray -> false }, // always fails
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 9 }),
        )
        val regOptions = registrationService.start(startRequest)
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x31 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41, signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )
        registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(), rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create", challenge = regOptions.challenge, origin = startRequest.origin,
                ),
            ),
        )

        val authStart = authenticationService.start(
            AuthenticationStartRequest(rpId = startRequest.rpId, origin = startRequest.origin, userName = "alice"),
        )
        assertTrue(authStart is ValidationResult.Valid)

        val authData = authenticationAuthenticatorDataBytes(
            rpIdHash = rpIdHasher.hashRpId("example.com"), flags = 0x01, signCount = 2,
        )

        val result = authenticationService.finish(
            AuthenticationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(AuthenticationResponseDto(
                    id = credentialId.value.encoded(), rawId = credentialId.value.encoded(),
                    response = AuthenticationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(7, 7, 7)).encoded(),
                        authenticatorData = Base64UrlBytes.fromBytes(authData).encoded(),
                        signature = Base64UrlBytes.fromBytes(byteArrayOf(1, 1, 1)).encoded(),
                        userHandle = null,
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = authStart.value.challenge,
                    origin = startRequest.origin,
                ),
            ),
        )

        assertTrue(result is ValidationResult.Invalid)
    }

    @Test
    fun authenticationFinishSupportsRs256Assertions() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )
        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { algorithm: CoseAlgorithm, _: ByteArray, _: ByteArray, _: ByteArray ->
                algorithm == CoseAlgorithm.RS256
            },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 9 }),
        )
        val regOptions = registrationService.start(startRequest)
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x31 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41, signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )
        registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(), rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create", challenge = regOptions.challenge, origin = startRequest.origin,
                ),
            ),
        )

        val authStart = authenticationService.start(
            AuthenticationStartRequest(rpId = startRequest.rpId, origin = startRequest.origin, userName = "alice"),
        )
        assertTrue(authStart is ValidationResult.Valid)

        val authData = authenticationAuthenticatorDataBytes(
            rpIdHash = rpIdHasher.hashRpId("example.com"), flags = 0x01, signCount = 2,
        )

        val result = authenticationService.finish(
            AuthenticationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(AuthenticationResponseDto(
                    id = credentialId.value.encoded(), rawId = credentialId.value.encoded(),
                    response = AuthenticationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(7, 7, 7)).encoded(),
                        authenticatorData = Base64UrlBytes.fromBytes(authData).encoded(),
                        signature = Base64UrlBytes.fromBytes(byteArrayOf(1, 1, 1)).encoded(),
                        userHandle = null,
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = authStart.value.challenge,
                    origin = startRequest.origin,
                ),
            ),
        )

        when (result) {
            is ValidationResult.Valid -> {
                assertTrue(true)
            }
            is ValidationResult.Invalid -> {
                error("Expected valid assertion vector, got: ${result.errors.joinToString { "${it.field}: ${it.message}" }}")
            }
        }
    }

    @Test
    fun authenticationFinishSupportsCapturedAndroidAssertionVector() = runBlocking {
        val rpId = RpId.parseOrThrow("nella-intercrinal-cryptically.ngrok-free.dev")
        val origin = Origin.parseOrThrow(
            "android:apk-key-hash:Vbj-mPe9x0NEiHDGG3EOi04ETGT5SIoEc3f2zpc7qC8",
        )
        val userName = "Zaphod Beeblebrox"
        val parsedUserHandle = UserHandle.parse("NDI")
        assertTrue(parsedUserHandle is ValidationResult.Valid)
        val userHandle = parsedUserHandle.value

        val registrationVector = RegistrationResponseDto(
            id = "adnJdzQQOzHT8aobzfRCfA",
            rawId = "adnJdzQQOzHT8aobzfRCfA",
            response = RegistrationResponsePayloadDto(
                clientDataJson = "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiTEE1RExiWUNyZGNnME11S1R4SDVoaVI1ZUhXVFFGNk9iamVBenZ2bGNySSIsIm9yaWdpbiI6ImFuZHJvaWQ6YXBrLWtleS1oYXNoOlZiai1tUGU5eDBORWlIREdHM0VPaTA0RVRHVDVTSW9FYzNmMnpwYzdxQzgiLCJhbmRyb2lkUGFja2FnZU5hbWUiOiJkZXYud2ViYXV0aG4uc2FtcGxlcy5jb21wb3NlcGFzc2tleS5hbmRyb2lkIn0",
                attestationObject = "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YViU1yxH9d_LMT9HH9R86tjNMYA5bPTEoE_v8MJkyJ-ScWpdAAAAAOqbjWZNAR0hPOS2tIy1ddQAEGnZyXc0EDsx0_GqG830QnylAQIDJiABIVggd-XJL5odWHADN7Ayg5vk1LfCsAGqC9gpXHMtgtehFjoiWCAnkr58JQNicaTRIf7zALTm0G5Jh1BSTjlfi0HE05IyDA",
            ),
        )
        val parsedRegistration = WebAuthnDtoMapper.toModel(registrationVector)
        assertTrue(parsedRegistration is ValidationResult.Valid)
        val registration = parsedRegistration.value

        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        userStore.save(UserAccount(id = userHandle, name = userName, displayName = userName))
        credentialStore.save(
            StoredCredential(
                credentialId = registration.credentialId,
                userId = userHandle,
                rpId = rpId,
                publicKeyCose = registration.attestedCredentialData.cosePublicKey,
                signCount = registration.rawAuthenticatorData.signCount,
            ),
        )

        val challenge = Challenge.parseOrThrow("JpE2XdxmrNqpe1loYEcfm8K_oZfAkE1ZSwEIuMEOBOA")
        challengeStore.put(
            ChallengeSession(
                challenge = challenge,
                rpId = rpId,
                origin = origin,
                userName = userName,
                createdAtEpochMs = 0L,
                expiresAtEpochMs = Long.MAX_VALUE,
                type = CeremonyType.AUTHENTICATION,
                extensions = null,
            ),
        )

        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = JvmSignatureVerifier(),
            rpIdHasher = JvmRpIdHasher(),
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        val authenticationVector = AuthenticationResponseDto(
            id = "adnJdzQQOzHT8aobzfRCfA",
            rawId = "adnJdzQQOzHT8aobzfRCfA",
            response = AuthenticationResponsePayloadDto(
                clientDataJson = "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiSnBFMlhkeG1yTnFwZTFsb1lFY2ZtOEtfb1pmQWtFMVpTd0VJdU1FT0JPQSIsIm9yaWdpbiI6ImFuZHJvaWQ6YXBrLWtleS1oYXNoOlZiai1tUGU5eDBORWlIREdHM0VPaTA0RVRHVDVTSW9FYzNmMnpwYzdxQzgiLCJhbmRyb2lkUGFja2FnZU5hbWUiOiJkZXYud2ViYXV0aG4uc2FtcGxlcy5jb21wb3NlcGFzc2tleS5hbmRyb2lkIn0",
                authenticatorData = "1yxH9d_LMT9HH9R86tjNMYA5bPTEoE_v8MJkyJ-ScWodAAAAAA",
                signature = "MEYCIQDK_YzkGEhtIf4K6XM8LAjU4f3qASY3J5cgggiQOW7Y6wIhAKqCT7k80zLi_GADyhg41TK6S32uaSJiZ_aGzM_gfiCk",
                userHandle = "NDI",
            ),
        )
        val result = authenticationService.finish(
            AuthenticationFinishRequest(
                response = WebAuthnDtoMapper.toRawModel(authenticationVector).getOrThrow(),
            ),
        )

        when (result) {
            is ValidationResult.Valid -> {
                assertTrue(true)
            }
            is ValidationResult.Invalid -> {
                error(
                    "Expected valid assertion vector, got: ${result.errors.joinToString { "${it.field}: ${it.message}" }}",
                )
            }
        }
    }

    @Test
    fun jvmSignatureVerifierSupportsCapturedAndroidAssertionVector() {
        val padToBase64 = { value: String -> value.padEnd((value.length + 3) / 4 * 4, '=') }
        val cosePublicKey = Base64.getUrlDecoder().decode(
            padToBase64("pQECAyYgASFYIHflyS-aHVhwAzewMoOb5NS3wrABqgvYKVxzLYLXoRY6IlggJ5K-fCUDYnGk0SH-8wC05tBuSYdQUk45X4tBxNOSMgw"),
        )
        val rawAuthenticatorData = Base64.getUrlDecoder().decode(
            padToBase64("1yxH9d_LMT9HH9R86tjNMYA5bPTEoE_v8MJkyJ-ScWodAAAAAA"),
        )
        val clientDataJson = Base64.getUrlDecoder().decode(
            padToBase64(
                "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiSnBFMlhkeG1yTnFwZTFsb1lFY2ZtOEtfb1pmQWtFMVpTd0VJdU1FT0JPQSIsIm9yaWdpbiI6ImFuZHJvaWQ6YXBrLWtleS1oYXNoOlZiai1tUGU5eDBORWlIREdHM0VPaTA0RVRHVDVTSW9FYzNmMnpwYzdxQzgiLCJhbmRyb2lkUGFja2FnZU5hbWUiOiJkZXYud2ViYXV0aG4uc2FtcGxlcy5jb21wb3NlcGFzc2tleS5hbmRyb2lkIn0",
            ),
        )
        val signature = Base64.getUrlDecoder().decode(
            padToBase64("MEYCIQDK_YzkGEhtIf4K6XM8LAjU4f3qASY3J5cgggiQOW7Y6wIhAKqCT7k80zLi_GADyhg41TK6S32uaSJiZ_aGzM_gfiCk"),
        )
        val signedData = rawAuthenticatorData + MessageDigest.getInstance("SHA-256").digest(clientDataJson)
        val verifier = JvmSignatureVerifier()

        val result = verifier.verify(
            algorithm = CoseAlgorithm.ES256,
            publicKeyCose = CosePublicKey.fromBytes(cosePublicKey),
            data = signedData,
            signature = signature,
        )

        assertTrue(result, "Captured Android assertion vector should verify with JvmSignatureVerifier")
    }

    @Test
    fun authenticationFinishFailsForChallengeReplay() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )
        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _: CoseAlgorithm, _: ByteArray, _: ByteArray, _: ByteArray -> true },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = Origin.parseOrThrow("https://example.com"),
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 9 }),
        )
        val regOptions = registrationService.start(startRequest)
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x31 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41, signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )
        registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(), rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create", challenge = regOptions.challenge, origin = startRequest.origin,
                ),
            ),
        )

        val authStart = authenticationService.start(
            AuthenticationStartRequest(rpId = startRequest.rpId, origin = startRequest.origin, userName = "alice"),
        )
        assertTrue(authStart is ValidationResult.Valid)

        val authData = authenticationAuthenticatorDataBytes(
            rpIdHash = rpIdHasher.hashRpId("example.com"), flags = 0x01, signCount = 2,
        )

        val authFinishRequest = AuthenticationFinishRequest(
            rawResponse = WebAuthnDtoMapper.toRawModel(AuthenticationResponseDto(
                id = credentialId.value.encoded(), rawId = credentialId.value.encoded(),
                response = AuthenticationResponsePayloadDto(
                    clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(7, 7, 7)).encoded(),
                    authenticatorData = Base64UrlBytes.fromBytes(authData).encoded(),
                    signature = Base64UrlBytes.fromBytes(byteArrayOf(1, 1, 1)).encoded(),
                    userHandle = null,
                ),
            )).getOrThrow(),
            clientData = CollectedClientData(
                type = "webauthn.get",
                challenge = authStart.value.challenge,
                origin = startRequest.origin,
            ),
        )

        val first = authenticationService.finish(authFinishRequest)
        assertTrue(first is ValidationResult.Valid)

        // Second call with same challenge should fail
        val second = authenticationService.finish(authFinishRequest)
        assertTrue(second is ValidationResult.Invalid)
    }

    @Test
    fun registrationFinishSucceedsWithRelatedOrigin() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()

        val primaryOrigin = Origin.parseOrThrow("https://example.com")
        val relatedOrigin = Origin.parseOrThrow("https://app.example.com")

        val metadataProvider = object : OriginMetadataProvider {
            override suspend fun getRelatedOrigins(primaryOrigin: Origin): Set<Origin> {
                return if (primaryOrigin.value == "https://example.com") [relatedOrigin] else emptySet()
            }
        }

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            originMetadataProvider = metadataProvider
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = primaryOrigin,
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 7 }),
            extensions = AuthenticationExtensionsClientInputs(
                relatedOrigins = [relatedOrigin.value],
            ),
        )
        val options = registrationService.start(startRequest)

        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x21 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41,
                signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )

        val finish = registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create",
                    challenge = options.challenge,
                    origin = relatedOrigin, // different but related!
                ),
            ),
        )

        assertTrue(finish is ValidationResult.Valid, "Should be valid because of Related Origins")
    }

    @Test
    fun registrationFinishFailsWithRelatedOriginWhenNotRequested() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()

        val primaryOrigin = Origin.parseOrThrow("https://example.com")
        val relatedOrigin = Origin.parseOrThrow("https://app.example.com")

        val metadataProvider = object : OriginMetadataProvider {
            override suspend fun getRelatedOrigins(primaryOrigin: Origin): Set<Origin> {
                return if (primaryOrigin.value == "https://example.com") [relatedOrigin] else emptySet()
            }
        }

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            originMetadataProvider = metadataProvider,
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = primaryOrigin,
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 7 }),
        )
        val options = registrationService.start(startRequest)

        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x21 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41,
                signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )

        val finish = registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create",
                    challenge = options.challenge,
                    origin = relatedOrigin,
                ),
            ),
        )

        assertTrue(finish is ValidationResult.Invalid, "Should fail when Related Origins was not requested")
    }

    @Test
    fun authenticationFinishSucceedsWithRelatedOrigin() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()

        val primaryOrigin = Origin.parseOrThrow("https://example.com")
        val relatedOrigin = Origin.parseOrThrow("https://app.example.com")

        val metadataProvider = object : OriginMetadataProvider {
            override suspend fun getRelatedOrigins(primaryOrigin: Origin): Set<Origin> {
                return if (primaryOrigin.value == "https://example.com") [relatedOrigin] else emptySet()
            }
        }

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )
        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _: CoseAlgorithm, _: ByteArray, _: ByteArray, _: ByteArray -> true },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            originMetadataProvider = metadataProvider
        )

        // Register
        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = primaryOrigin,
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 9 }),
        )
        val regOptions = registrationService.start(startRequest)
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x31 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41, signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )
        registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(), rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create", challenge = regOptions.challenge, origin = primaryOrigin,
                ),
            ),
        )

        // Auth start
        val authStart = authenticationService.start(
            AuthenticationStartRequest(
                rpId = startRequest.rpId,
                origin = primaryOrigin,
                userName = "alice",
                extensions = AuthenticationExtensionsClientInputs(
                    relatedOrigins = [relatedOrigin.value],
                ),
            ),
        )
        assertTrue(authStart is ValidationResult.Valid)

        val authData = authenticationAuthenticatorDataBytes(
            rpIdHash = rpIdHasher.hashRpId("example.com"), flags = 0x01, signCount = 2,
        )

        val result = authenticationService.finish(
            AuthenticationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(AuthenticationResponseDto(
                    id = credentialId.value.encoded(), rawId = credentialId.value.encoded(),
                    response = AuthenticationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(7, 7, 7)).encoded(),
                        authenticatorData = Base64UrlBytes.fromBytes(authData).encoded(),
                        signature = Base64UrlBytes.fromBytes(byteArrayOf(1, 1, 1)).encoded(),
                        userHandle = null,
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = authStart.value.challenge,
                    origin = relatedOrigin, // different but related!
                ),
            ),
        )

        assertTrue(result is ValidationResult.Valid, "Should be valid because of Related Origins")
    }

    @Test
    fun authenticationFinishFailsWithRelatedOriginWhenNotRequested() = runBlocking {
        val challengeStore = InMemoryChallengeStore()
        val credentialStore = InMemoryCredentialStore()
        val userStore = InMemoryUserAccountStore()
        val rpIdHasher = JvmRpIdHasher()

        val primaryOrigin = Origin.parseOrThrow("https://example.com")
        val relatedOrigin = Origin.parseOrThrow("https://app.example.com")

        val metadataProvider = object : OriginMetadataProvider {
            override suspend fun getRelatedOrigins(primaryOrigin: Origin): Set<Origin> {
                return if (primaryOrigin.value == "https://example.com") [relatedOrigin] else emptySet()
            }
        }

        val registrationService = RegistrationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            attestationVerifier = { ValidationResult.Valid(Unit) },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
        )
        val authenticationService = AuthenticationService(
            challengeStore = challengeStore,
            credentialStore = credentialStore,
            userAccountStore = userStore,
            signatureVerifier = byteArraySignatureVerifier { _: CoseAlgorithm, _: ByteArray, _: ByteArray, _: ByteArray -> true },
            rpIdHasher = rpIdHasher,
            clientDataDecoder = TestCollectedClientDataDecoder,
            originMetadataProvider = metadataProvider,
        )

        val startRequest = RegistrationStartRequest(
            rpId = RpId.parseOrThrow("example.com"),
            rpName = "Example",
            origin = primaryOrigin,
            userName = "alice",
            userDisplayName = "Alice",
            userHandle = UserHandle.fromBytes(ByteArray(16) { 9 }),
        )
        val regOptions = registrationService.start(startRequest)
        val credentialId = CredentialId.fromBytes(ByteArray(16) { 0x31 })
        val attestationObject = attestationObjectWithAuthData(
            registrationAuthenticatorDataBytes(
                rpIdHash = rpIdHasher.hashRpId("example.com"),
                flags = 0x41,
                signCount = 1,
                credentialId = credentialId.value.bytes(),
                cosePublicKey = byteArrayOf(0xA1.toByte(), 0x01, 0x02),
            ),
        )
        registrationService.finish(
            RegistrationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(RegistrationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = RegistrationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)).encoded(),
                        attestationObject = Base64UrlBytes.fromBytes(attestationObject).encoded(),
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.create",
                    challenge = regOptions.challenge,
                    origin = primaryOrigin,
                ),
            ),
        )

        val authStart = authenticationService.start(
            AuthenticationStartRequest(
                rpId = startRequest.rpId,
                origin = primaryOrigin,
                userName = "alice",
            ),
        )
        assertTrue(authStart is ValidationResult.Valid)

        val authData = authenticationAuthenticatorDataBytes(
            rpIdHash = rpIdHasher.hashRpId("example.com"),
            flags = 0x01,
            signCount = 2,
        )

        val result = authenticationService.finish(
            AuthenticationFinishRequest(
                rawResponse = WebAuthnDtoMapper.toRawModel(AuthenticationResponseDto(
                    id = credentialId.value.encoded(),
                    rawId = credentialId.value.encoded(),
                    response = AuthenticationResponsePayloadDto(
                        clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(7, 7, 7)).encoded(),
                        authenticatorData = Base64UrlBytes.fromBytes(authData).encoded(),
                        signature = Base64UrlBytes.fromBytes(byteArrayOf(1, 1, 1)).encoded(),
                        userHandle = null,
                    ),
                )).getOrThrow(),
                clientData = CollectedClientData(
                    type = "webauthn.get",
                    challenge = authStart.value.challenge,
                    origin = relatedOrigin,
                ),
            ),
        )

        assertTrue(result is ValidationResult.Invalid, "Should fail when Related Origins was not requested")
    }

    private fun authenticationAuthenticatorDataBytes(
        rpIdHash: RpIdHash,
        flags: Int,
        signCount: Long,
    ): ByteArray {
        return concat(
            rpIdHash.bytes(),
            byteArrayOf(flags.toByte()),
            uint32(signCount),
        )
    }

    private fun registrationAuthenticatorDataBytes(
        rpIdHash: RpIdHash = RpIdHash.fromBytes(ByteArray(32) { 0x10 }),
        flags: Int,
        signCount: Long,
        credentialId: ByteArray,
        cosePublicKey: ByteArray,
    ): ByteArray {
        return concat(
            rpIdHash.bytes(),
            byteArrayOf(flags.toByte()),
            uint32(signCount),
            ByteArray(16) { 0x22 },
            uint16(credentialId.size),
            credentialId,
            cosePublicKey,
        )
    }

    private fun attestationObjectWithAuthData(authData: ByteArray): ByteArray {
        return cborMap(
            "fmt" to cborText("none"),
            "authData" to cborBytes(authData),
            "attStmt" to cborMap(),
        )
    }

    private fun cborMap(vararg entries: Pair<String, ByteArray>): ByteArray {
        var result = cborHeader(majorType = 5, length = entries.size)
        entries.forEach { (key, value) ->
            result = concat(result, cborText(key), value)
        }
        return result
    }

    private fun cborText(value: String): ByteArray {
        val bytes = value.encodeToByteArray()
        return concat(cborHeader(majorType = 3, length = bytes.size), bytes)
    }

    private fun cborBytes(value: ByteArray): ByteArray {
        return concat(cborHeader(majorType = 2, length = value.size), value)
    }

    private fun cborHeader(majorType: Int, length: Int): ByteArray {
        return if (length < 24) {
            byteArrayOf(((majorType shl 5) or length).toByte())
        } else {
            byteArrayOf(((majorType shl 5) or 24).toByte(), length.toByte())
        }
    }

    private fun uint16(value: Int): ByteArray {
        return byteArrayOf(
            ((value ushr 8) and 0xFF).toByte(),
            (value and 0xFF).toByte(),
        )
    }

    private fun uint32(value: Long): ByteArray {
        return byteArrayOf(
            ((value ushr 24) and 0xFF).toByte(),
            ((value ushr 16) and 0xFF).toByte(),
            ((value ushr 8) and 0xFF).toByte(),
            (value and 0xFF).toByte(),
        )
    }

    private fun concat(vararg chunks: ByteArray): ByteArray {
        val size = chunks.sumOf { it.size }
        val result = ByteArray(size)
        var offset = 0
        for (chunk in chunks) {
            chunk.copyInto(result, destinationOffset = offset)
            offset += chunk.size
        }
        return result
    }
}
