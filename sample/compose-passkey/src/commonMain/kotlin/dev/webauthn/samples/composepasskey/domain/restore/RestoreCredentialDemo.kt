package dev.webauthn.samples.composepasskey.domain.restore

import dev.webauthn.client.PasskeyClientError
import dev.webauthn.client.PasskeyResult
import dev.webauthn.model.PublicKeyCredentialCreationOptions
import dev.webauthn.model.PublicKeyCredentialRequestOptions
import dev.webauthn.model.RawAuthenticationResponse
import dev.webauthn.model.RawRegistrationResponse
import dev.webauthn.network.kotlinx.DefaultPasskeyFinishResult
import dev.webauthn.runtime.runSuspendCatching
import dev.webauthn.samples.composepasskey.data.network.RestoreBackend
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

// The provider clears the app's key, not a particular creation attempt. Share ownership
// across screen/controller recreation until the previous operation has finished cleanup.
private val restoreKeyLock = Mutex()
private const val CLEANUP_TIMEOUT_MS = 3_000L

internal interface RestoreCredentialDemoClient {
    val isAvailable: Boolean

    suspend fun createRestoreCredential(
        options: PublicKeyCredentialCreationOptions,
        isCloudBackupEnabled: Boolean = true,
    ): PasskeyResult<RawRegistrationResponse>

    suspend fun getRestoreCredential(
        options: PublicKeyCredentialRequestOptions,
    ): PasskeyResult<RawAuthenticationResponse>

    suspend fun clearRestoreCredential(): PasskeyResult<Unit>
}

internal class UnsupportedRestoreCredentialDemoClient : RestoreCredentialDemoClient {
    override val isAvailable: Boolean = false

    override suspend fun createRestoreCredential(
        options: PublicKeyCredentialCreationOptions,
        isCloudBackupEnabled: Boolean,
    ): PasskeyResult<RawRegistrationResponse> = PasskeyResult.Failure(unsupportedError())

    override suspend fun getRestoreCredential(
        options: PublicKeyCredentialRequestOptions,
    ): PasskeyResult<RawAuthenticationResponse> = PasskeyResult.Failure(unsupportedError())

    override suspend fun clearRestoreCredential(): PasskeyResult<Unit> =
        PasskeyResult.Failure(unsupportedError())
}

internal sealed interface RestoreCredentialDemoResult {
    data class Success(val message: String) : RestoreCredentialDemoResult
    data class Failure(
        val message: String,
        val guidance: String = "Restore operation failed. Check the provider and server, then try again.",
    ) : RestoreCredentialDemoResult
}

internal class RestoreCredentialDemoController(
    private val restoreCredentialClient: RestoreCredentialDemoClient,
    private val backend: RestoreBackend?,
) {
    val isAvailable: Boolean
        get() = restoreCredentialClient.isAvailable

    val hasSession: Boolean get() = backend != null

    suspend fun createRestoreCredential(isCloudBackupEnabled: Boolean): RestoreCredentialDemoResult {
        val session = backend ?: return failure("Sign in with an account verified by the restore backend.")
        return runRestoreOperation {
            val options = session.startRegistration()
            val created = restoreCredentialClient.createRestoreCredential(options, isCloudBackupEnabled)
            val response = when (val result = created) {
                is PasskeyResult.Success -> result.value
                is PasskeyResult.Failure -> return@runRestoreOperation providerFailure(
                    result.error,
                    "Encrypted backup unavailable. Enable backup and a screen lock, or choose device transfer only.",
                )
            }
            val finishResult = try {
                runSuspendCatching { session.finishRegistration(response) }
            } catch (cancelled: CancellationException) {
                try {
                    clearUnverifiedKey()
                } catch (_: CancellationException) {
                    // Preserve the original cancellation even if the provider also cancels.
                }
                throw cancelled
            }.getOrElse { error ->
                return@runRestoreOperation rejectAndClearRestoreCredential(
                    error.message ?: "Restore key registration failed.",
                )
            }
            when (finishResult) {
                DefaultPasskeyFinishResult.Verified -> success("Restore key created and verified by the server.")
                is DefaultPasskeyFinishResult.Rejected -> rejectAndClearRestoreCredential(
                    finishResult.message ?: "Restore key registration was rejected by the server.",
                )
            }
        }
    }

    suspend fun getRestoreCredential(): RestoreCredentialDemoResult {
        val session = backend ?: return failure("Sign in again to test a restore key.")
        return runRestoreOperation {
            val options = session.startAuthentication()
            val response = when (val result = restoreCredentialClient.getRestoreCredential(options)) {
                is PasskeyResult.Success -> result.value
                is PasskeyResult.Failure -> return@runRestoreOperation providerFailure(
                    result.error,
                    "No restore key found.",
                )
            }
            when (val result = session.finishAuthentication(response)) {
                DefaultPasskeyFinishResult.Verified -> success("Restore credential verified for this account.")
                is DefaultPasskeyFinishResult.Rejected -> failure(
                    result.message ?: "Restore credential sign-in was rejected by the server.",
                )
            }
        }
    }

    suspend fun clearRestoreCredential(): RestoreCredentialDemoResult {
        return runRestoreOperation {
            when (val result = restoreCredentialClient.clearRestoreCredential()) {
                is PasskeyResult.Success -> success("Restore key cleared.")
                is PasskeyResult.Failure -> failure(result.error.message)
            }
        }
    }

    suspend fun endSession() {
        backend?.logout()
    }

    private suspend fun clearUnverifiedKey(): Result<PasskeyResult<Unit>> = withContext(NonCancellable) {
        withTimeoutOrNull(CLEANUP_TIMEOUT_MS) {
            runSuspendCatching { restoreCredentialClient.clearRestoreCredential() }
        } ?: Result.failure(IllegalStateException("Restore-key cleanup timed out."))
    }

    private suspend fun rejectAndClearRestoreCredential(message: String): RestoreCredentialDemoResult {
        val cleanup = clearUnverifiedKey().getOrElse { error ->
            return failure("$message Restore-key cleanup also failed: ${error.message ?: "unknown error"}")
        }
        return when (cleanup) {
            is PasskeyResult.Success -> failure(message)
            is PasskeyResult.Failure -> failure(
                "$message Restore-key cleanup also failed: ${cleanup.error.message}",
            )
        }
    }

    private suspend fun runRestoreOperation(
        operation: suspend () -> RestoreCredentialDemoResult,
    ): RestoreCredentialDemoResult {
        return runSuspendCatching { restoreKeyLock.withLock { operation() } }.getOrElse { error ->
            failure(error.message ?: "Restore credential operation failed.")
        }
    }
}

private fun providerFailure(error: PasskeyClientError, unavailable: String): RestoreCredentialDemoResult.Failure =
    if (error is PasskeyClientError.NoCredential) {
        RestoreCredentialDemoResult.Failure(error.message, unavailable)
    } else {
        failure(error.message)
    }

private fun unsupportedError(): PasskeyClientError =
    PasskeyClientError.Platform("Restore Credentials are only available in the Android sample.")

private fun success(message: String): RestoreCredentialDemoResult.Success =
    RestoreCredentialDemoResult.Success(message)

private fun failure(message: String): RestoreCredentialDemoResult.Failure =
    RestoreCredentialDemoResult.Failure(message)
