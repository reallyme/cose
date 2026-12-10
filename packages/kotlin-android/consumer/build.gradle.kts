// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

plugins {
    id("com.android.application") version "9.5.3"
    id("org.jlleitschuh.gradle.ktlint") version "15.0.0"
}

dependencyLocking {
    lockMode = LockMode.STRICT
    // The candidate is verified by checksum and supplied by the runtime gate.
    ignoredDependencies.add("me.really:cose-android")
}

ktlint {
    version.set("2.0.0")
    // This packaged instrumentation app keeps its test code apart from SDK sources.
    kotlinScriptAdditionalPaths {
        include(fileTree("src/runtimeTest/kotlin") { include("**/*.kt") })
    }
}

val lockedConfigurations =
    setOf(
        "ktlint",
        "ktlintBaselineReporter",
        "ktlintReporter",
        "ktlintRuleset",
        "releaseCompileClasspath",
        "releaseLintChecksClasspath",
        "releaseRuntimeClasspath",
    )
configurations.matching { it.name in lockedConfigurations }.configureEach {
    resolutionStrategy.activateDependencyLocking()
}

android {
    namespace = "me.really.cose.consumer"
    compileSdk = 37
    defaultConfig {
        applicationId = "me.really.cose.consumer"
        minSdk = 31
        targetSdk = 37
    }
    buildTypes.named("release") {
        isMinifyEnabled = true
        signingConfig = signingConfigs.getByName("debug")
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "runtime-test-rules.pro")
    }
    sourceSets.named("main") {
        assets.directories.add(providers.gradleProperty("coseFixtureDir").get())
        kotlin.directories.add("src/runtimeTest/kotlin")
    }
}

dependencies {
    implementation("me.really:cose-android:${providers.gradleProperty("coseVersion").get()}")
}
