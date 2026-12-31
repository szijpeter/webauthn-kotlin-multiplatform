import dev.detekt.gradle.Detekt
import dev.detekt.gradle.extensions.DetektExtension

plugins {
    alias(libs.plugins.kotlin.multiplatform) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.compose.compiler) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.android.kmp.library) apply false
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.compose.multiplatform) apply false
    alias(libs.plugins.dokka)
    alias(libs.plugins.binary.compatibility.validator)
    alias(libs.plugins.detekt) apply false
}

dokka {
    dokkaPublications.html {
        moduleName.set("WebAuthn Kotlin Multiplatform API")
        outputDirectory.set(layout.buildDirectory.dir("docs-site/api"))
    }
}

group = providers.gradleProperty("GROUP").get()
version = providers.gradleProperty("VERSION_NAME").get()

allprojects {
    group = rootProject.group
    version = rootProject.version

    dependencyLocking {
        lockAllConfigurations()
    }
}

@OptIn(kotlinx.validation.ExperimentalBCVApi::class)
apiValidation {
    klib {
        enabled = true
    }

    ignoredProjects += listOf(
        "sample",
        "bom",
        "constraints",
        "android-passkey",
        "backend-ktor",
        "compose-passkey",
        "compose-passkey-android",
        "ios-passkey",
        "passkey-cli",
        "examples",
        "tooling",
    )
}

subprojects {
    val detektPluginId = "dev.detekt"
    val kotlinAndAndroidPluginIds = listOf(
        "org.jetbrains.kotlin.multiplatform",
        "org.jetbrains.kotlin.jvm",
        "org.jetbrains.kotlin.android",
        "com.android.library",
        "com.android.application",
        "com.android.kotlin.multiplatform.library",
    )

    fun applyDetektPluginOnce() {
        if (!pluginManager.hasPlugin(detektPluginId)) {
            pluginManager.apply(detektPluginId)
        }
    }

    kotlinAndAndroidPluginIds.forEach { pluginId ->
        pluginManager.withPlugin(pluginId) {
            applyDetektPluginOnce()
        }
    }

    pluginManager.withPlugin(detektPluginId) {
        extensions.configure<DetektExtension> {
            config.setFrom(rootProject.file("config/detekt/detekt.yml"))
            buildUponDefaultConfig = true
            ignoreFailures = false
            parallel = true
        }

        tasks.withType<Detekt>().configureEach {
            exclude("**/build/**")
            reports {
                checkstyle.required.set(true)
                html.required.set(true)
            }
        }

        tasks.matching { it.name == "detekt" }.configureEach {
            dependsOn(
                tasks.withType<Detekt>().matching { candidate ->
                    candidate.name.startsWith("detekt") &&
                        candidate.name.endsWith("SourceSet") &&
                        !candidate.name.startsWith("detektBaseline")
                },
            )
        }
    }

    pluginManager.withPlugin("webauthn.published-library") {
        rootProject.dependencies.add("dokka", rootProject.dependencies.project(mapOf("path" to project.path)))
    }
}

val docsDiagramsTest = tasks.register<Exec>("docsDiagramsTest") {
    group = "verification"
    description = "Tests diagram semantics, safe exports, responsive embeds and offline packaging."
    workingDir = rootDir
    commandLine("python3", rootDir.resolve("tools/docs/test_diagrams.py").absolutePath)
}

val docsDiagramsCheck = tasks.register<Exec>("docsDiagramsCheck") {
    group = "verification"
    description = "Verifies the diagram catalog, reviewed layouts, generated SVGs and documentation embeds."
    dependsOn(docsDiagramsTest)
    workingDir = rootDir
    commandLine("python3", rootDir.resolve("tools/docs/diagrams.py").absolutePath, "check")
}

val docsDiagramsUpdate = tasks.register<Exec>("docsDiagramsUpdate") {
    group = "documentation"
    description = "Exports reviewed diagrams and updates their GitHub embeds and accessible transcripts."
    workingDir = rootDir
    commandLine("python3", rootDir.resolve("tools/docs/diagrams.py").absolutePath, "update")
}

// The two update tasks write the same Markdown pages; serialize their writers.
project(":documentation:tooling").tasks.matching { it.name == "updateDocumentation" }.configureEach {
    mustRunAfter(docsDiagramsUpdate)
}
project(":documentation:tooling").tasks.matching { it.name == "checkDocumentation" }.configureEach {
    mustRunAfter(":documentation:tooling:updateDocumentation")
}
docsDiagramsTest.configure { mustRunAfter(docsDiagramsUpdate) }
docsDiagramsCheck.configure { mustRunAfter(docsDiagramsUpdate) }

val docsCatalogCheck = tasks.register("docsCatalogCheck") {
    group = "verification"
    description = "Verifies documentation example ownership, syntax, inventory, and source synchronization."
    dependsOn(docsDiagramsCheck, ":documentation:tooling:checkDocumentation")
}

tasks.register("docsUpdate") {
    group = "documentation"
    description = "Updates source-backed documentation examples and the generated example inventory."
    dependsOn(docsDiagramsUpdate, ":documentation:tooling:updateDocumentation")
}

tasks.register("docsCheck") {
    group = "verification"
    description = "Runs the repository-wide documentation example verification system."
    dependsOn(
        docsCatalogCheck,
        ":documentation:tooling:test",
        ":documentation:examples:jvmTest",
        ":documentation:examples:testAndroidHostTest",
        ":documentation:examples:compileAndroidMain",
        ":documentation:examples:compileKotlinIosSimulatorArm64",
        ":sample:compose-passkey:allTests",
        ":sample:compose-passkey:compileAndroidMain",
        ":sample:compose-passkey:compileKotlinIosSimulatorArm64",
    )
}

val docsSiteStage = tasks.register<Exec>("docsSiteStage") {
    group = "documentation"
    description = "Stages authored and canonical public documentation for the static site."
    dependsOn(docsDiagramsCheck)
    workingDir = rootDir
    commandLine("python3", rootDir.resolve("tools/docs/public_site.py").absolutePath, "stage")
}

val docsSiteUnitTest = tasks.register<Exec>("docsSiteUnitTest") {
    group = "verification"
    description = "Tests public documentation staging, containment, and catalog discovery."
    workingDir = rootDir
    commandLine("python3", rootDir.resolve("tools/docs/test_public_site.py").absolutePath)
}

val docsSiteBuild = tasks.register<Exec>("docsSiteBuild") {
    group = "documentation"
    description = "Builds the strict public documentation site and aggregated API reference."
    dependsOn(docsSiteStage, tasks.named("dokkaGenerate"))
    workingDir = rootDir
    commandLine("bash", rootDir.resolve("tools/docs/site.sh").absolutePath, "build")
}

tasks.register("docsSiteUpdate") {
    group = "documentation"
    description = "Updates source-backed examples used by the public documentation site."
    dependsOn("docsUpdate")
}

tasks.register("docsSiteCheck") {
    group = "verification"
    description = "Runs documentation verification and builds the complete public site."
    dependsOn("docsCheck", docsSiteUnitTest, docsSiteBuild)
}
