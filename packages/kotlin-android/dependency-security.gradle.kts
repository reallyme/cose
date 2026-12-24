// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// Install the same rules before plugins resolve and before project classpaths
// are created. Otherwise vulnerable plugin dependencies escape project locks.
val dependencyVersions =
    mapOf(
        // Lint reflects over the selected standard library while constructing its
        // detectors; an older reflection runtime cannot resolve the newer metadata.
        "org.jetbrains.kotlin:kotlin-reflect" to "2.5.0",
        "org.bitbucket.b_c:jose4j" to "0.9.7",
        "org.jdom:jdom2" to "2.0.6.1",
        "com.google.auto.value:auto-value-annotations" to "1.11.1",
        "com.google.crypto.tink:tink" to "1.24.0",
        "com.google.dagger:dagger" to "2.61",
        "com.google.guava:failureaccess" to "1.0.3",
        "com.google.j2objc:j2objc-annotations" to "3.1",
        "com.google.protobuf:protobuf-java" to "4.37.1",
        "com.google.protobuf:protobuf-java-util" to "4.37.1",
        "com.squareup:javawriter" to "2.5.1",
        "net.sf.jopt-simple:jopt-simple" to "5.0.4",
        "org.checkerframework:checker-qual" to "4.5.0",
        "org.jetbrains:annotations" to "26.1.0",
        "org.jetbrains.kotlin:kotlin-stdlib-jdk7" to "2.5.0",
        "org.jetbrains.kotlin:kotlin-stdlib-jdk8" to "2.5.0",
        "org.jetbrains.kotlinx:kotlinx-coroutines-bom" to "1.11.0",
        "org.jetbrains.kotlinx:kotlinx-coroutines-core" to "1.11.0",
        "org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm" to "1.11.0",
        "org.jetbrains.kotlinx:kotlinx-io-core" to "0.9.3",
        "org.jetbrains.kotlinx:kotlinx-io-bytestring" to "0.9.3",
        "org.jetbrains.kotlinx:kotlinx-serialization-bom" to "1.13.0",
        "org.jetbrains.kotlinx:kotlinx-serialization-json" to "1.13.0",
        "org.jetbrains.kotlinx:kotlinx-serialization-json-io" to "1.13.0",
        "com.github.ben-manes.caffeine:caffeine" to "3.3.1",
        "one.util:streamex" to "0.9.0",
        "io.vavr:vavr" to "1.1.0",
        "org.ow2.asm:asm-util" to "9.11.1",
        "ch.qos.logback:logback-classic" to "1.6.10",
        "ch.qos.logback:logback-core" to "1.6.10",
        "com.google.guava:guava" to "33.8.0-jre",
        "org.apache.commons:commons-lang3" to "3.22.0",
        "org.apache.httpcomponents:httpclient" to "4.5.14",
        "org.apache.groovy:groovy" to "4.0.34",
        "org.apache.groovy:groovy-bom" to "4.0.34",
        "org.glassfish.jaxb:jaxb-runtime" to "2.3.9",
        "org.glassfish.jaxb:txw2" to "2.3.9",
        "com.sun.istack:istack-commons-runtime" to "3.0.12",
        "jakarta.xml.bind:jakarta.xml.bind-api" to "2.3.3",
        "com.fasterxml:aalto-xml" to "1.4.0",
        "com.github.ajalt.clikt:clikt" to "5.2.1",
        "com.github.ajalt.clikt:clikt-jvm" to "5.2.1",
        "com.github.ajalt.colormath:colormath" to "3.7.1",
        "com.github.ajalt.colormath:colormath-jvm" to "3.7.1",
        "com.google.code.findbugs:jsr305" to "3.0.2",
        "com.google.code.gson:gson" to "2.15.0",
        "com.google.errorprone:error_prone_annotations" to "2.54.0",
        "com.google.jimfs:jimfs" to "1.3.2",
        "commons-codec:commons-codec" to "1.23.0",
        "commons-io:commons-io" to "2.22.0",
        "commons-logging:commons-logging" to "1.4.0",
        "io.opentelemetry:opentelemetry-api" to "1.69.1",
        "io.opentelemetry:opentelemetry-common" to "1.69.1",
        "io.opentelemetry:opentelemetry-context" to "1.69.1",
        "net.java.dev.jna:jna" to "5.19.1",
        "net.java.dev.jna:jna-platform" to "5.19.1",
        "org.apache.commons:commons-compress" to "1.28.0",
        "org.apache.httpcomponents:httpmime" to "4.5.14",
        "org.codehaus.woodstox:stax2-api" to "4.3.2",
        "org.fusesource.jansi:jansi" to "2.4.3",
        "org.jetbrains.kotlinx:kotlinx-collections-immutable-jvm" to "0.5.2",
        "org.ow2.asm:asm" to "9.11.1",
        "org.ow2.asm:asm-analysis" to "9.11.1",
        "org.ow2.asm:asm-commons" to "9.11.1",
        "org.ow2.asm:asm-tree" to "9.11.1",
        "org.slf4j:slf4j-api" to "2.0.20",
        "org.jspecify:jspecify" to "1.0.1",
    )

gradle.beforeProject {
    // AGP supplies Kotlin transitively. The standalone JVM build declares its plugin directly.
    val androidBuild =
        rootProject.name in setOf("reallyme-cose-android", "reallyme-cose-android-consumer")
    val reviewedDependencies =
        if (androidBuild) {
            dependencyVersions + ("org.jetbrains.kotlin:kotlin-gradle-plugin" to "2.5.0")
        } else {
            dependencyVersions
        }
    val useReviewedDependencies =
        Action<org.gradle.api.artifacts.Configuration> {
            resolutionStrategy.dependencySubstitution {
                // The maintained fork supplies the same Java API and fixes security defects in the archived artifact.
                substitute(module("org.lz4:lz4-java")).using(module("at.yawk.lz4:lz4-java:1.16.0"))
            }
            resolutionStrategy.eachDependency {
                val selected =
                    if (requested.group == "org.bouncycastle" && requested.name.contains("jdk18on")) {
                        "1.87"
                    } else {
                        reviewedDependencies["${requested.group}:${requested.name}"]
                    }
                if (selected != null) {
                    useVersion(selected)
                    because("Use reviewed compatible releases across SDK and build-tool classpaths")
                }
            }
        }
    buildscript.configurations.configureEach(useReviewedDependencies)
    buildscript.configurations.named("classpath") {
        resolutionStrategy.activateDependencyLocking()
    }
    configurations.configureEach(useReviewedDependencies)
}
