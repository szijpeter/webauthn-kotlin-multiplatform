package dev.webauthn.samples.composepasskey.app.di

import dev.webauthn.client.PasskeyClient
import dev.webauthn.samples.composepasskey.app.navigation.AppRoute
import dev.webauthn.samples.composepasskey.data.logging.DebugLogStore
import dev.webauthn.samples.composepasskey.data.network.DemoPasskeyBackend
import dev.webauthn.samples.composepasskey.data.network.PasswordUpgradeBackend
import dev.webauthn.samples.composepasskey.data.session.AppSessionStore
import dev.webauthn.samples.composepasskey.domain.passkey.PasskeyDemoConfig
import dev.webauthn.samples.composepasskey.domain.prf.InMemoryPrfSaltStore
import dev.webauthn.samples.composepasskey.domain.prf.PrfSaltStore
import dev.webauthn.samples.composepasskey.ui.screens.auth.AuthRoute
import dev.webauthn.samples.composepasskey.ui.screens.main.MainRoute
import dev.webauthn.samples.composepasskey.ui.screens.main.MainViewModel
import io.ktor.client.HttpClient
import org.koin.core.annotation.KoinExperimentalAPI
import org.koin.core.module.Module
import org.koin.core.module.dsl.viewModel
import org.koin.dsl.module
import org.koin.dsl.navigation3.navigation

@OptIn(KoinExperimentalAPI::class)
internal fun sampleAppModules(
    config: PasskeyDemoConfig,
    debugLogs: DebugLogStore,
    passkeyClient: PasskeyClient,
    backend: DemoPasskeyBackend,
    httpClient: HttpClient,
): List<Module> {
    return listOf(
        module {
            single<PasskeyDemoConfig> { config }
            single<DebugLogStore> { debugLogs }
            single<PasskeyClient> { passkeyClient }
            single<DemoPasskeyBackend> { backend }
            single { PasswordUpgradeBackend(httpClient, config) }
            single<AppSessionStore> { AppSessionStore() }
            single<PrfSaltStore> { InMemoryPrfSaltStore() }

            viewModel {
                MainViewModel(
                    config = get(),
                    debugLogs = get(),
                    sessionStore = get(),
                    saltStore = get(),
                    passkeyClient = get(),
                    backend = get(),
                )
            }

            navigation<AppRoute.Auth> {
                AuthRoute()
            }
            navigation<AppRoute.Main> {
                MainRoute()
            }
        },
    )
}
