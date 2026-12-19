// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

package me.really.cose

import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption.NOFOLLOW_LINKS
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardOpenOption.CREATE_NEW
import java.nio.file.StandardOpenOption.WRITE
import java.nio.file.attribute.PosixFilePermissions
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.util.Locale

private const val MAX_NATIVE_BYTES = 64L * 1024 * 1024
private const val MAX_MANIFEST_BYTES = 96
private const val GROUP_OR_OTHER_WRITE = 0x12
private const val STICKY = 0x200
private val manifestPattern = Regex("([a-f0-9]{64}) ([1-9][0-9]{0,7})\\n")

internal fun loadNativeLibrary(): Boolean =
    try {
        if (isAndroidRuntime()) {
            System.loadLibrary("reallyme_cose_ffi")
            true
        } else {
            loadBundledLibrary()
        }
    } catch (_: IOException) {
        false
    } catch (_: GeneralSecurityException) {
        false
    } catch (_: RuntimeException) {
        false
    }

private fun isAndroidRuntime(): Boolean =
    System.getProperty("java.vm.name").equals("Dalvik", ignoreCase = true) ||
        System.getProperty("java.runtime.name").equals("Android Runtime", ignoreCase = true)

private fun loadBundledLibrary(): Boolean {
    val os = System.getProperty("os.name")?.lowercase(Locale.ROOT) ?: return false
    val (family, filename) =
        when {
            os.startsWith("mac") -> "macos" to "libreallyme_cose_ffi.dylib"
            os == "linux" -> "linux" to "libreallyme_cose_ffi.so"
            else -> return false
        }
    val architecture =
        when (System.getProperty("os.arch")?.lowercase(Locale.ROOT)) {
            "aarch64", "arm64" -> "aarch64"
            "amd64", "x86_64" -> "x86_64"
            else -> return false
        }
    val resource = "/me/really/cose/native/$family-$architecture/$filename"
    val resourceOwner = NativeBridge::class.java
    val metadata =
        resourceOwner.getResourceAsStream("$resource.sha256")?.buffered()?.use { stream ->
            val buffer = ByteArray(MAX_MANIFEST_BYTES)
            var size = 0
            while (size < buffer.size) {
                val byte = stream.read()
                if (byte == -1) break
                buffer[size++] = byte.toByte()
            }
            if (size == buffer.size) return false
            manifestPattern.matchEntire(String(buffer, 0, size, Charsets.US_ASCII))
        } ?: return false
    val size = metadata.groupValues[2].toLong()
    if (size > MAX_NATIVE_BYTES) return false
    val hex = metadata.groupValues[1]
    val expected =
        ByteArray(32) { index ->
            val offset = index * 2
            ((hex[offset].digitToInt(16) shl 4) or hex[offset + 1].digitToInt(16)).toByte()
        }
    val directory = privateExtractionDirectory() ?: return false
    val target = directory.resolve(filename)
    var loaded = false
    try {
        val digest = MessageDigest.getInstance("SHA-256")
        val source = resourceOwner.getResourceAsStream(resource) ?: return false
        source.use { input ->
            Files.newOutputStream(target, CREATE_NEW, WRITE, NOFOLLOW_LINKS).use { output ->
                val buffer = ByteArray(8192)
                var remaining = size
                while (remaining > 0) {
                    val count = input.read(buffer, 0, minOf(buffer.size.toLong(), remaining).toInt())
                    if (count <= 0) return false
                    output.write(buffer, 0, count)
                    digest.update(buffer, 0, count)
                    remaining -= count.toLong()
                }
                if (input.read() != -1 || !MessageDigest.isEqual(digest.digest(), expected)) return false
            }
        }
        Files.setPosixFilePermissions(target, PosixFilePermissions.fromString("r--------"))
        System.load(target.toString())
        // Register the directory first. The JVM removes these in reverse order.
        directory.toFile().deleteOnExit()
        target.toFile().deleteOnExit()
        loaded = true
        return true
    } finally {
        if (!loaded) {
            try {
                Files.deleteIfExists(target)
            } finally {
                Files.deleteIfExists(directory)
            }
        }
    }
}

private fun privateExtractionDirectory(): Path? {
    val root = Paths.get(System.getProperty("java.io.tmpdir") ?: return null).toRealPath()
    val directory =
        Files.createTempDirectory(
            root,
            "reallyme-cose-native-",
            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")),
        )
    var accepted = false
    try {
        // Derive the process UID from the kernel-owned temp directory so numeric-UID
        // containers without an /etc/passwd entry still validate ancestor ownership.
        val currentUid = Files.getAttribute(directory, "unix:uid", NOFOLLOW_LINKS) as? Int ?: return null
        // Private contents are insufficient if another user can replace a path
        // component before the JVM opens the library by absolute path.
        for (path in generateSequence(root) { it.parent }) {
            if (!Files.isDirectory(path, NOFOLLOW_LINKS)) return null
            val ownerUid = Files.getAttribute(path, "unix:uid", NOFOLLOW_LINKS) as? Int ?: return null
            val mode = Files.getAttribute(path, "unix:mode", NOFOLLOW_LINKS) as? Int ?: return null
            if ((ownerUid != currentUid && ownerUid != 0) ||
                ((mode and GROUP_OR_OTHER_WRITE) != 0 && (mode and STICKY) == 0)
            ) {
                return null
            }
        }
        accepted = true
        return directory
    } finally {
        if (!accepted) {
            Files.deleteIfExists(directory)
        }
    }
}
