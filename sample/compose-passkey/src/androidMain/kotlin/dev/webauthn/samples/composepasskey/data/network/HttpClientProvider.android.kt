package dev.webauthn.samples.composepasskey.data.network

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import dev.webauthn.samples.composepasskey.PasskeyDemoBuildConfig
import io.ktor.client.HttpClient
import io.ktor.client.engine.okhttp.OkHttp
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.plugins.logging.Logger
import io.ktor.client.plugins.logging.Logging
import io.ktor.http.HttpHeaders
import io.ktor.http.encodedPath
import io.ktor.serialization.kotlinx.json.json
import kotlinx.serialization.json.Json

@Composable
actual fun rememberPlatformHttpClient(onLogLine: (String) -> Unit): HttpClient {
    return remember(onLogLine) {
        HttpClient(OkHttp) {
            followRedirects = false
            install(ContentNegotiation) {
                json(
                    Json {
                        ignoreUnknownKeys = true
                        encodeDefaults = false
                    },
                )
            }
            install(Logging) {
                // The upgrade exchange contains password and session authorization headers.
                filter {
                    it.headers[HttpHeaders.Authorization] == null && !it.url.encodedPath.endsWith("/restore/session")
                }
                level = httpLogLevel(PasskeyDemoBuildConfig.UNSAFE_HTTP_BODY_LOGGING)
                logger = object : Logger {
                    override fun log(message: String) {
                        onLogLine(message)
                    }
                }
            }
        }
    }
}
