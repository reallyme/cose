// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

import java.security.MessageDigest
import java.util.HexFormat

plugins {
    kotlin("jvm") version "2.5.0"
    id("org.jlleitschuh.gradle.ktlint") version "15.0.1"
    `java-library`
    `maven-publish`
}

ktlint {
    version.set("2.0.0")
}

group = "me.really"
version = "0.6.1"

dependencyLocking { lockAllConfigurations() }

kotlin {
    jvmToolchain(21)
    explicitApi()
    compilerOptions { allWarningsAsErrors.set(true) }
}

java {
    withSourcesJar()
    withJavadocJar()
}

tasks.jar {
    from(files("../../LICENSE", "../../LICENSE-MIT", "../../LICENSE-APACHE", "../../NOTICE")) {
        into("META-INF")
    }
}

tasks.named<Jar>("sourcesJar") {
    exclude("me/really/cose/native/**")
}

val packagedJarTest = sourceSets.create("packagedJarTest")
configurations.named(packagedJarTest.implementationConfigurationName) {
    extendsFrom(configurations.implementation.get())
}
configurations.named(packagedJarTest.runtimeOnlyConfigurationName) {
    extendsFrom(configurations.runtimeOnly.get())
}

dependencies {
    // The harness compiles against the API and runs against the packaged JAR.
    add(packagedJarTest.implementationConfigurationName, kotlin("test"))
    add(packagedJarTest.compileOnlyConfigurationName, sourceSets.main.get().output)
    implementation("com.google.protobuf:protobuf-javalite") {
        version { strictly("[4.37.1,5.0.0)") }
    }
    constraints {
        implementation("me.really:codec") { version { strictly("[0.5.2,0.6.0)") } }
    }
    implementation("me.really:crypto") { version { strictly("[0.6.1,0.7.0)") } }
    api("org.jetbrains.kotlin:kotlin-stdlib") {
        version {
            strictly("[2.4.21,3.0.0)")
            prefer("2.5.0")
        }
    }
}

val nativeResources =
    providers
        .gradleProperty("coseJvmNativeResources")
        .map { file(it) }
        .getOrElse(file("../../build/jvm/native-resources"))
sourceSets.named("main") {
    java.srcDir("src/main/generated/java")
    resources.srcDir(nativeResources)
}

val useHostTestJar = providers.gradleProperty("coseHostTestOnly").map(String::toBooleanStrict).getOrElse(false)
val verifyPublishedNatives =
    tasks.register("verifyPublishedNatives") {
        inputs.dir(nativeResources)
        doLast {
            require(!useHostTestJar) { "Host test JARs cannot be published" }
            for (platform in listOf("linux-aarch64", "linux-x86_64", "macos-aarch64", "macos-x86_64")) {
                val extension = if (platform.startsWith("macos-")) "dylib" else "so"
                val library = nativeResources.resolve("me/really/cose/native/$platform/libreallyme_cose_ffi.$extension")
                val checksum = library.resolveSibling("${library.name}.sha256")
                val size = library.length()
                require(size in 1..64L * 1024 * 1024 && checksum.length() in 1..96) {
                    "Missing or invalid COSE native resource for $platform"
                }
                val digest = MessageDigest.getInstance("SHA-256")
                library.inputStream().use { input ->
                    val buffer = ByteArray(8192)
                    do {
                        val read = input.read(buffer)
                        if (read > 0) digest.update(buffer, 0, read)
                    } while (read > 0)
                }
                require(checksum.readText() == "${HexFormat.of().formatHex(digest.digest())} $size\n") {
                    "COSE native resource checksum mismatch for $platform"
                }
            }
        }
    }

tasks.withType<PublishToMavenRepository>().configureEach { dependsOn(verifyPublishedNatives) }
tasks.withType<PublishToMavenLocal>().configureEach { dependsOn(verifyPublishedNatives) }
tasks.jar {
    // Kotlin's test compiler also uses the main Jar task. Give its host-only
    // output a distinct classifier and location before configuring the tests.
    if (useHostTestJar) {
        archiveClassifier.set("host-tests")
        destinationDirectory.set(layout.buildDirectory.dir("host-test"))
    } else {
        dependsOn(verifyPublishedNatives)
    }
}

val androidAar = providers.gradleProperty("coseAndroidAar").map { file(it) }
val hostAndroidClasses = layout.buildDirectory.dir("android-host-test")
val extractAndroidClasses =
    tasks.register<Sync>("extractAndroidClasses") {
        from(androidAar.map { zipTree(it).matching { include("classes.jar") } })
        into(hostAndroidClasses)
    }

val testPackagedJar =
    tasks.register<JavaExec>("testPackagedJar") {
        group = "verification"
        description = "Exercises the packaged JAR through a standalone JVM consumer."
        dependsOn(tasks.jar, packagedJarTest.classesTaskName)
        mainClass.set("me.really.cose.JvmConsumerKt")
        if (androidAar.isPresent) {
            dependsOn(extractAndroidClasses)
            // Android's classes precede test runtime dependencies in host tests.
            classpath(hostAndroidClasses.map { it.file("classes.jar") })
        }
        classpath(
            tasks.jar.flatMap { it.archiveFile },
            packagedJarTest.output,
            configurations.named(packagedJarTest.runtimeClasspathConfigurationName),
        )
        javaLauncher.set(javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(21)) })
        args(file("../../vectors/mobile-es256.txt").absolutePath, file("../../vectors/cose-sign1-pq.json").absolutePath)
    }

tasks.check { dependsOn(testPackagedJar) }

publishing {
    repositories {
        maven {
            name = "candidate"
            url = uri(providers.gradleProperty("coseMavenRepository").getOrElse("../../build/jvm/repository"))
        }
    }
    publications.register<MavenPublication>("release") {
        artifactId = "cose"
        from(components["java"])
        pom {
            name.set("ReallyMe COSE for JVM")
            description.set("Rust-backed COSE Sign1 for macOS and Linux JVMs.")
            url.set("https://github.com/reallyme/cose")
            licenses {
                license {
                    name.set("MIT")
                    url.set("https://spdx.org/licenses/MIT.html")
                }
                license {
                    name.set("Apache License, Version 2.0")
                    url.set("https://www.apache.org/licenses/LICENSE-2.0")
                }
            }
            developers { developer { name.set("ReallyMe Technologies Limited") } }
            scm {
                url.set("https://github.com/reallyme/cose")
                connection.set("scm:git:https://github.com/reallyme/cose.git")
            }
        }
    }
}
