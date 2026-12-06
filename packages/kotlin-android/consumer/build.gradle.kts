// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

plugins { id("com.android.application") version "9.5.3" }

dependencyLocking {
    lockMode = LockMode.STRICT
    // The candidate is verified by checksum and supplied by the runtime gate.
    ignoredDependencies.add("me.really:cose-android")
}

val releaseDependencyClasspaths =
    setOf("releaseCompileClasspath", "releaseLintChecksClasspath", "releaseRuntimeClasspath")
configurations.matching { it.name in releaseDependencyClasspaths }.configureEach {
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
