package dev.webauthn.samples.composepasskey.app

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import dev.webauthn.client.compose.rememberPasskeyClient
import dev.webauthn.samples.composepasskey.app.di.sampleAppModules
import dev.webauthn.samples.composepasskey.data.logging.DebugLogStore
import dev.webauthn.samples.composepasskey.data.network.DefaultDemoPasskeyBackend
import dev.webauthn.samples.composepasskey.data.network.DemoPasskeyBackend
import dev.webauthn.samples.composepasskey.data.network.normalizedEndpoint
import dev.webauthn.samples.composepasskey.data.network.rememberPlatformHttpClient
import dev.webauthn.samples.composepasskey.domain.passkey.PasskeyDemoConfig
import dev.webauthn.samples.composepasskey.domain.restore.rememberRestoreCredentialDemoClient
import kotlinx.coroutines.launch
import org.koin.compose.KoinApplication
import org.koin.core.logger.Level
import org.koin.dsl.koinConfiguration

@Composable
fun App(platformOrigin: String? = null) {
    val scope = rememberCoroutineScope()
    val debugLogs = remember { DebugLogStore() }
    val httpLogSink: (String) -> Unit = remember(scope, debugLogs) {
        { line -> scope.launch { debugLogs.d("http", line) } }
    }
    val httpClient = rememberPlatformHttpClient(onLogLine = httpLogSink)
    val config = remember(platformOrigin) {
        val defaults = PasskeyDemoConfig()
        platformOrigin?.let { defaults.copy(origin = it) } ?: defaults
    }
    val passkeyClient = rememberPasskeyClient()
    val restoreCredentialClient = rememberRestoreCredentialDemoClient()
    val backend: DemoPasskeyBackend = remember(httpClient, config.endpointBase) {
        DefaultDemoPasskeyBackend(
            httpClient = httpClient,
            endpointBase = config.endpointBase.normalizedEndpoint(),
        )
    }

    val modules = remember(config, debugLogs, passkeyClient, restoreCredentialClient, backend) {
        sampleAppModules(
            config = config,
            debugLogs = debugLogs,
            passkeyClient = passkeyClient,
            restoreCredentialClient = restoreCredentialClient,
            backend = backend,
            httpClient = httpClient,
        )
    }
    val koinConfig = remember(modules) {
        koinConfiguration {
            modules(modules)
        }
    }

    KoinApplication(
        configuration = koinConfig,
        logLevel = Level.INFO,
    ) {
        SampleAppRoot()
    }
}
