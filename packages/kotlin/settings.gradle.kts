// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

pluginManagement {
    repositories {
        mavenCentral()
        gradlePluginPortal()
    }
}

apply(from = file("../kotlin-android/dependency-security.gradle.kts"))

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories { mavenCentral() }
}

rootProject.name = "reallyme-cose"
