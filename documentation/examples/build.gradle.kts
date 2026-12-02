import org.jetbrains.kotlin.gradle.ExperimentalKotlinGradlePluginApi
import org.jetbrains.kotlin.gradle.plugin.KotlinPlatformType

plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.android.kmp.library)
    alias(libs.plugins.compose.compiler)
}

@OptIn(ExperimentalKotlinGradlePluginApi::class)
kotlin {
    jvmToolchain(21)
    compilerOptions {
        freeCompilerArgs.add("-Xcollection-literals")
        freeCompilerArgs.add("-Xreturn-value-checker=check")
        freeCompilerArgs.add("-Xwarning-level=RETURN_VALUE_NOT_USED:error")
    }

    applyHierarchyTemplate {
        common {
            withJvm()
            group("platform") {
                // Match the AGP-owned KMP target as well as its host-test compilation.
                withCompilations { it.target.platformType == KotlinPlatformType.androidJvm }
                group("ios") {
                    withIos()
                }
            }
        }
    }

    jvm()

    android {
        namespace = "dev.webauthn.documentation.examples"
        compileSdk {
            version = release(37) { minorApiLevel = 1 }
        }
        minSdk = 26
        withHostTest {}
    }

    iosArm64()
    iosSimulatorArm64()

    sourceSets {
        commonMain.dependencies {
            implementation(project(":core:webauthn-model"))
            implementation(project(":core:webauthn-protocol"))
            implementation(project(":core:webauthn-core"))
            implementation(project(":core:webauthn-runtime-core"))
            implementation(project(":core:webauthn-json-kotlinx"))
            implementation(project(":client:webauthn-client-core"))
            implementation(project(":client:webauthn-client-flow"))
            implementation(project(":client:webauthn-client-json-core"))
            implementation(project(":client:webauthn-client-ktor"))
            implementation(project(":client:webauthn-client-ktor-kotlinx"))
            implementation(project(":client:webauthn-client-prf-crypto"))
            implementation(project(":client:webauthn-client-ktor"))
            implementation(project(":client:webauthn-client-ktor-kotlinx"))
            implementation(libs.compose.runtime)
            implementation(libs.kotlinx.coroutines.core)
            implementation(libs.ktor.client.core)
        }

        getByName("platformMain").dependencies {
            implementation(project(":client:webauthn-client-compose"))
            implementation(libs.compose.runtime)
        }

        androidMain.dependencies {
            implementation(project(":client:webauthn-client-defaults"))
            implementation(project(":client:webauthn-client-platform"))
            implementation(project(":client:webauthn-client-json-core"))
            implementation(project(":client:webauthn-client-compose"))
            implementation(project(":core:webauthn-json-kotlinx"))
            implementation(libs.compose.runtime)
        }

        getByName("iosMain").dependencies {
            implementation(project(":client:webauthn-client-defaults"))
            implementation(project(":client:webauthn-client-platform"))
            implementation(project(":client:webauthn-client-compose"))
            implementation(libs.compose.runtime)
        }

        jvmMain.dependencies {
            implementation(project(":core:webauthn-crypto-api"))
            implementation(project(":server:webauthn-server-core-jvm"))
            implementation(project(":server:webauthn-server-jvm-crypto"))
            implementation(project(":server:webauthn-server-ktor"))
            implementation(project(":server:webauthn-server-store-exposed"))
            implementation(project(":server:webauthn-attestation-mds"))
            implementation(libs.ktor.server.core)
            implementation(libs.exposed.core)
            implementation(libs.exposed.jdbc)
        }

        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation(libs.kotlinx.coroutines.test)
        }
    }
}
