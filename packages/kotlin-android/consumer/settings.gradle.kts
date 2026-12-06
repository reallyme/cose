// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

apply(from = file("../dependency-security.gradle.kts"))

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        exclusiveContent {
            forRepository {
                maven { url = uri(providers.gradleProperty("coseMavenRepository").get()) }
            }
            filter { includeModule("me.really", "cose-android") }
        }
        google()
        mavenCentral()
    }
}

rootProject.name = "reallyme-cose-android-consumer"
