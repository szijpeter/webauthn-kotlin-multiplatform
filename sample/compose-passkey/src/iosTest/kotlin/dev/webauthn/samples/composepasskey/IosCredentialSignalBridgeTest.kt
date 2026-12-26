package dev.webauthn.samples.composepasskey

import dev.webauthn.client.PasskeyResult
import dev.webauthn.model.RpId
import dev.webauthn.model.UserHandle
import dev.webauthn.samples.composepasskey.domain.signals.IosBridgeCredentialSignalDemoClient
import dev.webauthn.samples.composepasskey.domain.signals.IosCredentialSignalBridge
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest

class IosCredentialSignalBridgeTest {
    @Test
    fun signalCurrentUserDetails_forwards_values_toSwiftBridge() = runBlocking {
        val bridge = FakeIosCredentialSignalBridge()
        val client = IosBridgeCredentialSignalDemoClient(bridge)

        val result = client.signalCurrentUserDetails(
            rpId = RpId.parseOrThrow("example.com"),
            userId = UserHandle.fromBytes("demo-user".encodeToByteArray()),
            name = "demo",
            displayName = "Demo User",
        )

        assertTrue(result is PasskeyResult.Success)
        assertEquals("example.com", bridge.lastRelyingPartyIdentifier)
        assertEquals("ZGVtby11c2Vy", bridge.lastUserHandleBase64Url)
        assertEquals("demo", bridge.lastName)
    }

    @Test
    fun signalCurrentUserDetails_returnsFailure_whenBridgeIsUnavailable() = runBlocking {
        val client = IosBridgeCredentialSignalDemoClient(
            FakeIosCredentialSignalBridge(isAvailable = false),
        )

        val result = client.signalCurrentUserDetails(
            rpId = RpId.parseOrThrow("example.com"),
            userId = UserHandle.fromBytes("demo-user".encodeToByteArray()),
            name = "demo",
            displayName = "Demo User",
        )

        assertTrue(result is PasskeyResult.Failure)
        assertTrue(result.error.message.contains("iOS 26.2+"))
    }

    @Test
    fun signalCurrentUserDetails_returnsFailure_whenBridgeReportsError() = runBlocking {
        val client = IosBridgeCredentialSignalDemoClient(
            FakeIosCredentialSignalBridge(errorMessage = "ASCredentialDataManager failed"),
        )

        val result = client.signalCurrentUserDetails(
            rpId = RpId.parseOrThrow("example.com"),
            userId = UserHandle.fromBytes("demo-user".encodeToByteArray()),
            name = "demo",
            displayName = "Demo User",
        )

        assertTrue(result is PasskeyResult.Failure)
        assertEquals("ASCredentialDataManager failed", result.error.message)
    }

    @Test
    fun callbackAfterCancellationIsIgnored() = runTest {
        var callback: ((String?) -> Unit)? = null
        val bridge = FakeIosCredentialSignalBridge(onReport = { callback = it })
        val job = launch(start = CoroutineStart.UNDISPATCHED) {
            IosBridgeCredentialSignalDemoClient(bridge).signalCurrentUserDetails(
                RpId.parseOrThrow("example.test"),
                UserHandle.fromBytes(byteArrayOf(1)),
                "alice",
                "Alice",
            )
            error("Cancelled report resumed")
        }
        job.cancelAndJoin()
        requireNotNull(callback).invoke(null)
        assertTrue(job.isCancelled)
    }

    private class FakeIosCredentialSignalBridge(
        override val isAvailable: Boolean = true,
        errorMessage: String? = null,
        private val onReport: ((String?) -> Unit) -> Unit = { it(errorMessage) },
    ) : IosCredentialSignalBridge {
        var lastRelyingPartyIdentifier: String? = null
        var lastUserHandleBase64Url: String? = null
        var lastName: String? = null

        override fun reportCurrentUserDetails(
            relyingPartyIdentifier: String,
            userHandleBase64Url: String,
            name: String,
            completion: (String?) -> Unit,
        ) {
            lastRelyingPartyIdentifier = relyingPartyIdentifier
            lastUserHandleBase64Url = userHandleBase64Url
            lastName = name
            onReport(completion)
        }
    }
}
