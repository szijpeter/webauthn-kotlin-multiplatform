import java.util.Properties

plugins {
    id("webauthn.android.application")
    alias(libs.plugins.compose.compiler)
}

val localProperties: Properties = Properties().apply {
    val file = rootProject.file("local.properties")
    if (file.exists()) {
        file.inputStream().use { stream ->
            load(stream)
        }
    }
}

fun demoConfigValue(envName: String, defaultValue: String): String {
    val fromGradleProperty = providers.gradleProperty(envName).orNull?.trim()
    if (!fromGradleProperty.isNullOrEmpty()) return fromGradleProperty

    val fromEnvironment = providers.environmentVariable(envName).orNull?.trim()
    if (!fromEnvironment.isNullOrEmpty()) return fromEnvironment

    val fromLocalProperties = localProperties.getProperty(envName)?.trim()
    if (!fromLocalProperties.isNullOrEmpty()) return fromLocalProperties

    return defaultValue
}

val demoRpId = demoConfigValue(
    envName = "WEBAUTHN_DEMO_RP_ID",
    defaultValue = "localhost",
)

val demoEndpoint = demoConfigValue(
    envName = "WEBAUTHN_DEMO_ENDPOINT",
    defaultValue = "http://127.0.0.1:8080",
)

val requestLocalNetworkPermission = demoConfigValue(
    envName = "WEBAUTHN_DEMO_REQUEST_LOCAL_NETWORK_PERMISSION",
    defaultValue = "false",
).toBooleanStrictOrNull() ?: false

android {
    namespace = "dev.webauthn.samples.composepasskey.android"

    compileSdk {
        version = release(37) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "dev.webauthn.samples.composepasskey.android"
        minSdk = 30
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        manifestPlaceholders["SERVER_HOST"] = demoRpId
        val escapedDemoEndpoint = demoEndpoint
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
        buildConfigField("String", "WEBAUTHN_DEMO_ENDPOINT", "\"$escapedDemoEndpoint\"")
        buildConfigField("Boolean", "WEBAUTHN_DEMO_REQUEST_LOCAL_NETWORK_PERMISSION", "$requestLocalNetworkPermission")
    }

    buildFeatures {
        buildConfig = true
        compose = true
    }

    testOptions {
        // AGP's Compose Preview runfiles need the compiled resources of the unit-test variant.
        unitTests.isIncludeAndroidResources = true
    }

    packaging {
        resources {
            merges += "META-INF/LICENSE.md"
        }
    }
}

dependencies {
    implementation(project(":sample:compose-passkey"))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.credentials.play.services.auth)
    debugImplementation(libs.compose.ui.tooling)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    testImplementation(kotlin("test-junit"))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    // Compose's transitive Espresso 3.5 uses an InputManager API removed on recent Android versions.
    androidTestImplementation("androidx.test.espresso:espresso-core:3.7.0")
    androidTestImplementation(libs.androidx.test.core)
    androidTestImplementation(libs.androidx.test.ext.junit)
}
