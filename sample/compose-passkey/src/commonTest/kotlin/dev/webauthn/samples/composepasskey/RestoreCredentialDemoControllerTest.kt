package dev.webauthn.samples.composepasskey

import dev.webauthn.client.PasskeyClientError
import dev.webauthn.client.PasskeyResult
import dev.webauthn.model.Base64UrlBytes
import dev.webauthn.model.Challenge
import dev.webauthn.model.CredentialId
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.PublicKeyCredentialParameters
import dev.webauthn.model.PublicKeyCredentialRequestOptions
import dev.webauthn.model.PublicKeyCredentialRpEntity
import dev.webauthn.model.PublicKeyCredentialType
import dev.webauthn.model.PublicKeyCredentialUserEntity
import dev.webauthn.model.RawAuthenticationResponse
import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.model.RpId
import dev.webauthn.model.UserHandle
import dev.webauthn.network.kotlinx.DefaultPasskeyFinishResult
import dev.webauthn.samples.composepasskey.data.logging.DebugLogStore
import dev.webauthn.samples.composepasskey.data.network.RestoreBackend
import dev.webauthn.samples.composepasskey.domain.restore.RestoreCredentialDemoClient
import dev.webauthn.samples.composepasskey.domain.restore.RestoreCredentialDemoController
import dev.webauthn.samples.composepasskey.domain.restore.RestoreCredentialDemoResult
import dev.webauthn.samples.composepasskey.ui.screens.main.MainUiState
import dev.webauthn.samples.composepasskey.ui.screens.main.RestoreCredentialUiActions
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest

class RestoreCredentialDemoControllerTest {
    @Test
    fun createRequiresVerifiedAccountAndRespectsTheBackupChoice() = runTest {
        val client = FakeRestoreCredentialClient()
        val missing = RestoreCredentialDemoController(client, null)
        assertIs<RestoreCredentialDemoResult.Failure>(missing.createRestoreCredential(false))
        assertEquals(0, client.createCalls)
        val signedIn = RestoreCredentialDemoController(client, RestoreFakeBackend())
        assertIs<RestoreCredentialDemoResult.Success>(signedIn.createRestoreCredential(false))
        assertEquals(false, client.cloudBackup)
    }

    @Test
    fun logoutSurvivesScreenDisposalAndTimesOutAStalledClear() = runTest {
        val owner = Job(coroutineContext[Job])
        val client = FakeRestoreCredentialClient(beforeClear = { awaitCancellation() })
        val logs = DebugLogStore()
        val backend = RestoreFakeBackend()
        val actions = restoreActions(client, CoroutineScope(coroutineContext + owner), logs, backend)
        actions.clearForLogout()
        assertEquals(0L, testScheduler.currentTime)
        owner.cancel()
        owner.join()
        assertTrue(backend.loggedOut)
        assertEquals(5_000L, testScheduler.currentTime)
        assertTrue(logs.entries.any { it.message.contains("Could not confirm") })
    }

    @Test
    fun newSessionWaitsForPriorClearAndCanThenCreate() = runTest {
        val release = CompletableDeferred<Unit>()
        val client = FakeRestoreCredentialClient(beforeClear = { release.await() })
        val logs = DebugLogStore()
        restoreActions(client, this, logs).clearForLogout()
        val next = RestoreCredentialDemoController(client, RestoreFakeBackend())
        val create = async(start = CoroutineStart.UNDISPATCHED) { next.createRestoreCredential(false) }
        assertEquals(0, client.createCalls)
        release.complete(Unit)
        assertIs<RestoreCredentialDemoResult.Success>(create.await())
        assertTrue(logs.entries.none { it.message.contains("Could not confirm") })
    }

    @Test
    fun failedLogoutCleanupIsReportedWithoutLeakingProviderData() = runTest {
        val client = FakeRestoreCredentialClient(
            clearResult = PasskeyResult.Failure(PasskeyClientError.Platform("sensitive details")),
        )
        val logs = DebugLogStore()
        restoreActions(client, this, logs).clearForLogout()
        testScheduler.runCurrent()
        assertEquals("Could not confirm restore key removal.", logs.entries.single().message)
    }

    @Test
    fun providerDetailsStayOutOfRestoreUiAndLogs() = runTest {
        val client = FakeRestoreCredentialClient(
            clearResult = PasskeyResult.Failure(PasskeyClientError.Platform("sensitive provider data")),
        )
        val logs = DebugLogStore()
        val state = MutableStateFlow(MainUiState())
        val actions = restoreActions(client, this, logs, state = state)

        actions.clearRestoreCredential()
        testScheduler.runCurrent()

        assertTrue(state.value.restoreStatusMessage.contains("Restore operation failed"))
        assertTrue("sensitive" !in state.value.restoreStatusMessage)
        assertTrue(logs.entries.none { "sensitive" in it.message })
    }

    private fun restoreActions(
        client: FakeRestoreCredentialClient,
        scope: CoroutineScope,
        logs: DebugLogStore,
        backend: RestoreFakeBackend = RestoreFakeBackend(),
        state: MutableStateFlow<MainUiState> = MutableStateFlow(MainUiState()),
    ) = RestoreCredentialUiActions(
        logs, RestoreCredentialDemoController(client, backend), state, scope, {},
    )

    @Test
    fun cancelledRegistrationShouldClearUnverifiedRestoreKey() = runTest {
        val restoreClient = FakeRestoreCredentialClient()
        val controller = RestoreCredentialDemoController(
            restoreClient,
            RestoreFakeBackend(registrationFailure = CancellationException("screen closed")),
        )
        assertFailsWith<CancellationException> { controller.createRestoreCredential(isCloudBackupEnabled = true) }
        assertEquals(1, restoreClient.createCalls)
        assertEquals(1, restoreClient.clearCalls)
    }

    @Test
    fun cancelledFinishKeepsOwnershipUntilCleanupCompletes() = runTest {
        val cleaning = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val client = FakeRestoreCredentialClient(beforeClear = {
            cleaning.complete(Unit)
            release.await()
        })
        val finishing = CompletableDeferred<Unit>()
        val first = RestoreCredentialDemoController(client, RestoreFakeBackend(beforeFinish = {
            finishing.complete(Unit)
            awaitCancellation()
        }))
        val second = RestoreCredentialDemoController(client, RestoreFakeBackend())
        val cancelled = launch { first.createRestoreCredential(isCloudBackupEnabled = true) }
        finishing.await()
        cancelled.cancel()
        cleaning.await()
        val retry = async(start = CoroutineStart.UNDISPATCHED) {
            second.createRestoreCredential(isCloudBackupEnabled = true)
        }
        assertEquals(1, client.createCalls)
        release.complete(Unit)
        cancelled.join()
        assertIs<RestoreCredentialDemoResult.Success>(retry.await())
        assertEquals(2, client.createCalls)
        assertEquals(1, client.clearCalls)
    }

    @Test
    fun stalledCleanupTimesOutAndPreservesCancellation() = runTest {
        val client = FakeRestoreCredentialClient(beforeClear = { awaitCancellation() })
        val controller = RestoreCredentialDemoController(
            client,
            RestoreFakeBackend(registrationFailure = CancellationException("screen closed")),
        )
        val cancelled = assertFailsWith<CancellationException> {
            controller.createRestoreCredential(isCloudBackupEnabled = true)
        }
        assertEquals("screen closed", cancelled.message)
        assertEquals(1, client.clearCalls)
    }

    @Test
    fun createRestoreCredential_forwards_raw_response_to_backend_finish() = runTest {
        val backend = RestoreFakeBackend()
        val restoreClient = FakeRestoreCredentialClient()
        val controller = RestoreCredentialDemoController(restoreClient, backend)

        val result = controller.createRestoreCredential(isCloudBackupEnabled = true)

        assertIs<RestoreCredentialDemoResult.Success>(result)
        assertTrue(result.message.contains("created"))
        assertEquals(1, restoreClient.createCalls)
        assertTrue(backend.registrationFinished)
        assertEquals(restoreValidRegistrationResponse(), backend.registrationResponse)
    }

    @Test
    fun getRestoreCredential_forwards_raw_response_to_backend_finish() = runTest {
        val backend = RestoreFakeBackend()
        val restoreClient = FakeRestoreCredentialClient()
        val controller = RestoreCredentialDemoController(restoreClient, backend)

        val result = controller.getRestoreCredential()

        assertIs<RestoreCredentialDemoResult.Success>(result)
        assertTrue(result.message.contains("verified"))
        assertEquals(1, restoreClient.getCalls)
        assertTrue(backend.authenticationFinished)
        assertEquals(restoreValidAuthenticationResponse(), backend.authenticationResponse)
    }

    @Test
    fun clearRestoreCredential_calls_platform_clear() = runTest {
        val restoreClient = FakeRestoreCredentialClient()
        val controller = RestoreCredentialDemoController(restoreClient, RestoreFakeBackend())

        val result = controller.clearRestoreCredential()

        assertIs<RestoreCredentialDemoResult.Success>(result)
        assertEquals(1, restoreClient.clearCalls)
    }

    @Test
    fun createRestoreCredential_returns_platform_failure_without_finishing_or_clearing() = runTest {
        val backend = RestoreFakeBackend()
        val restoreClient = FakeRestoreCredentialClient(
            createResult = PasskeyResult.Failure(PasskeyClientError.Platform("create failed")),
        )
        val controller = RestoreCredentialDemoController(restoreClient, backend)

        val result = controller.createRestoreCredential(isCloudBackupEnabled = true)

        assertIs<RestoreCredentialDemoResult.Failure>(result)
        assertTrue(result.message.contains("create failed"))
        assertEquals(0, backend.registrationFinishCalls)
        assertEquals(0, restoreClient.clearCalls)
    }

    @Test
    fun createRestoreCredential_clears_local_key_when_backend_rejects() = runTest {
        val backend = RestoreFakeBackend(
            registrationResult = DefaultPasskeyFinishResult.Rejected("server rejected"),
        )
        val restoreClient = FakeRestoreCredentialClient()
        val controller = RestoreCredentialDemoController(restoreClient, backend)

        val result = controller.createRestoreCredential(isCloudBackupEnabled = true)

        assertIs<RestoreCredentialDemoResult.Failure>(result)
        assertEquals("server rejected", result.message)
        assertEquals(1, restoreClient.clearCalls)
    }

    @Test
    fun createRestoreCredential_reports_rejection_and_cleanup_failure() = runTest {
        val backend = RestoreFakeBackend(
            registrationResult = DefaultPasskeyFinishResult.Rejected("server rejected"),
        )
        val restoreClient = FakeRestoreCredentialClient(
            clearResult = PasskeyResult.Failure(PasskeyClientError.Platform("clear failed")),
        )
        val controller = RestoreCredentialDemoController(restoreClient, backend)

        val result = controller.createRestoreCredential(isCloudBackupEnabled = true)

        assertIs<RestoreCredentialDemoResult.Failure>(result)
        assertTrue(result.message.contains("server rejected"))
        assertTrue(result.message.contains("clear failed"))
        assertEquals(1, restoreClient.clearCalls)
    }

    @Test
    fun createRestoreCredential_clears_local_key_when_backend_finish_throws() = runTest {
        val restoreClient = FakeRestoreCredentialClient()
        val controller = RestoreCredentialDemoController(
            restoreClient,
            RestoreFakeBackend(registrationFailure = IllegalStateException("backend unavailable")),
        )

        val result = controller.createRestoreCredential(isCloudBackupEnabled = true)

        assertIs<RestoreCredentialDemoResult.Failure>(result)
        assertTrue(result.message.contains("backend unavailable"))
        assertEquals(1, restoreClient.clearCalls)
    }
}

private class FakeRestoreCredentialClient(
    private val beforeClear: suspend () -> Unit = {},
    private val createResult: PasskeyResult<RawRegistrationResponse> =
        PasskeyResult.Success(restoreValidRegistrationResponse()),
    private val clearResult: PasskeyResult<Unit> = PasskeyResult.Success(Unit),
) : RestoreCredentialDemoClient {
    var cloudBackup: Boolean? = null
    var createCalls: Int = 0
    var getCalls: Int = 0
    var clearCalls: Int = 0

    override val isAvailable: Boolean = true

    override suspend fun createRestoreCredential(
        options: PublicKeyCredentialCreationOptions,
        isCloudBackupEnabled: Boolean,
    ): PasskeyResult<RawRegistrationResponse> {
        cloudBackup = isCloudBackupEnabled
        createCalls += 1
        return createResult
    }

    override suspend fun getRestoreCredential(
        options: PublicKeyCredentialRequestOptions,
    ): PasskeyResult<RawAuthenticationResponse> {
        getCalls += 1
        return PasskeyResult.Success(restoreValidAuthenticationResponse())
    }

    override suspend fun clearRestoreCredential(): PasskeyResult<Unit> {
        clearCalls += 1
        beforeClear()
        return clearResult
    }
}

private class RestoreFakeBackend(
    private val beforeFinish: suspend () -> Unit = {},
    private val registrationResult: DefaultPasskeyFinishResult = DefaultPasskeyFinishResult.Verified,
    private val registrationFailure: Throwable? = null,
) : RestoreBackend {
    var registrationFinished: Boolean = false
    var registrationFinishCalls: Int = 0
    var authenticationFinished: Boolean = false
    var registrationResponse: RawRegistrationResponse? = null
    var authenticationResponse: RawAuthenticationResponse? = null

    var loggedOut = false
    override suspend fun logout() {
        loggedOut = true
    }

    override suspend fun startRegistration() = restoreValidCreationOptions()
    override suspend fun finishRegistration(response: RawRegistrationResponse): DefaultPasskeyFinishResult {
        registrationFinishCalls += 1
        beforeFinish()
        registrationFailure?.let { throw it }
        registrationFinished = true
        registrationResponse = response
        return registrationResult
    }

    override suspend fun startAuthentication() = restoreValidRequestOptions()
    override suspend fun finishAuthentication(response: RawAuthenticationResponse): DefaultPasskeyFinishResult {
        authenticationFinished = true
        authenticationResponse = response
        return DefaultPasskeyFinishResult.Verified
    }
}

private fun restoreValidCreationOptions(): PublicKeyCredentialCreationOptions =
    PublicKeyCredentialCreationOptions(
        rp = PublicKeyCredentialRpEntity(RpId.parseOrThrow("example.com"), "Example"),
        user = PublicKeyCredentialUserEntity(UserHandle.fromBytes(byteArrayOf(1, 2, 3)), "alice", "Alice"),
        challenge = Challenge.fromBytes(ByteArray(32) { 1 }),
        pubKeyCredParams = listOf(
            PublicKeyCredentialParameters(PublicKeyCredentialType.PUBLIC_KEY, -7),
        ),
    )

private fun restoreValidRequestOptions(): PublicKeyCredentialRequestOptions =
    PublicKeyCredentialRequestOptions(
        challenge = Challenge.fromBytes(ByteArray(32) { 2 }),
        rpId = RpId.parseOrThrow("example.com"),
    )

private fun restoreValidRegistrationResponse(): RawRegistrationResponse = RawRegistrationResponse(
    credentialId = CredentialId.fromBytes(byteArrayOf(7, 7, 7)),
    clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)),
    attestationObject = Base64UrlBytes.fromBytes(byteArrayOf(4, 5, 6)),
)

private fun restoreValidAuthenticationResponse(): RawAuthenticationResponse = RawAuthenticationResponse(
    credentialId = CredentialId.fromBytes(byteArrayOf(7, 7, 7)),
    clientDataJson = Base64UrlBytes.fromBytes(byteArrayOf(1, 2, 3)),
    authenticatorData = Base64UrlBytes.fromBytes(ByteArray(37) { 4 }),
    signature = Base64UrlBytes.fromBytes(byteArrayOf(4, 5, 6)),
)
