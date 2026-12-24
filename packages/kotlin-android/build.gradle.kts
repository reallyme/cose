// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

plugins {
    id("com.android.library") version "9.5.3"
    id("org.jlleitschuh.gradle.ktlint") version "15.0.1"
    `maven-publish`
}

ktlint {
    version.set("2.0.0")
}

group = "me.really"
version = "0.6.1"

dependencyLocking { lockAllConfigurations() }

val nativeLibraries =
    providers
        .gradleProperty("coseNativeLibraries")
        .map { file(it) }
        .getOrElse(file("../../build/android/jniLibs"))

val verifyNativeLibraries =
    tasks.register("verifyNativeLibraries") {
        inputs.dir(nativeLibraries)
        doLast {
            for (abi in listOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64")) {
                require(nativeLibraries.resolve("$abi/libreallyme_cose_ffi.so").length() > 0) {
                    "Missing the ReallyMe COSE native library for $abi"
                }
            }
        }
    }

android {
    namespace = "me.really.cose"
    compileSdk = 37
    defaultConfig {
        minSdk = 26
        consumerProguardFiles("consumer-rules.pro")
    }
    sourceSets.named("main") {
        jniLibs.directories.add(nativeLibraries.path)
        kotlin.directories.add("../kotlin/src/main/kotlin")
        java.directories.add("../kotlin/src/main/generated/java")
    }
    publishing { singleVariant("release") { withSourcesJar() } }
}

tasks.named("preBuild") { dependsOn(verifyNativeLibraries) }

kotlin {
    explicitApi()
    compilerOptions { allWarningsAsErrors.set(true) }
}

dependencies {
    implementation("com.google.protobuf:protobuf-javalite") {
        version { strictly("[4.37.1,5.0.0)") }
    }
    constraints {
        implementation("me.really:codec-android") { version { strictly("[0.5.2,0.6.0)") } }
    }
    implementation("me.really:crypto-android") { version { strictly("[0.6.1,0.7.0)") } }
    api("org.jetbrains.kotlin:kotlin-stdlib") {
        version {
            strictly("[2.4.21,3.0.0)")
            prefer("2.5.0")
        }
    }
}

publishing {
    repositories {
        maven {
            name = "candidate"
            url = uri(providers.gradleProperty("coseMavenRepository").getOrElse("../../build/android/repository"))
        }
    }
    publications.register<MavenPublication>("release") {
        artifactId = "cose-android"
        pom {
            name.set("ReallyMe COSE for Android")
            description.set("Rust-backed COSE Sign1 with Android Keystore support.")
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

afterEvaluate {
    publishing.publications.named<MavenPublication>("release") { from(components["release"]) }
}
