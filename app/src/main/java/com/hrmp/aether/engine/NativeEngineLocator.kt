package com.tirexnet.app.engine

import android.content.Context
import android.os.Build
import java.io.File
import java.util.zip.ZipFile

/**
 * Locates the bundled Go engine executables (CottenDNS, MasterDNS, StormDNS,
 * SNISPF) for the device ABI, with a real fallback:
 *
 * 1. nativeLibraryDir (normal legacy-packaging extraction), else
 * 2. extract lib/<abi>/<lib> straight from the installed APK (base or split)
 *    into filesDir and launch it through the system linker — this covers
 *    installs where native libs were not extracted (extractNativeLibs off,
 *    split installs, OEM installers), which used to surface as
 *    "engine is missing from this APK" even though the binary was inside.
 *
 * If the binary truly is not in the APK for this ABI, [missingMessage] says
 * exactly which ABI/engine is missing and which APK to install instead of a
 * vague failure. CI now fails the build unless every ABI APK contains all
 * four engines, so this is a last-resort honest message, not the norm.
 */
object NativeEngineLocator {

    data class Located(val file: File, val viaLinker: Boolean)

    val ENGINE_LIBS = mapOf(
        "CottenDNS" to "libcottendns.so",
        "MasterDNS" to "libmasterdnsvpn.so",
        "StormDNS" to "libstormdns.so",
        "Patterniha SNI" to "libsnispf.so"
    )

    fun primaryAbi(): String = Build.SUPPORTED_ABIS.firstOrNull().orEmpty()

    fun locate(context: Context, libName: String): Located? {
        val nativeDir = context.applicationInfo.nativeLibraryDir
        if (!nativeDir.isNullOrBlank()) {
            val direct = File(nativeDir, libName)
            if (direct.isFile && direct.length() > 0) {
                direct.setExecutable(true, false)
                return Located(direct, viaLinker = false)
            }
        }
        // Fallback: pull the binary out of the APK itself.
        val abis = Build.SUPPORTED_ABIS.toList()
        val apkPaths = buildList {
            context.applicationInfo.sourceDir?.let { add(it) }
            context.applicationInfo.splitSourceDirs?.forEach { add(it) }
        }
        for (apkPath in apkPaths) {
            val extracted = runCatching {
                ZipFile(File(apkPath)).use { zip ->
                    for (abi in abis) {
                        val entry = zip.getEntry("lib/$abi/$libName") ?: continue
                        val outDir = File(context.filesDir, "native-engines/$abi")
                            .apply { if (!exists()) mkdirs() }
                        val out = File(outDir, libName)
                        if (!out.isFile || out.length() == 0L ||
                            (entry.size > 0 && out.length() != entry.size)
                        ) {
                            // Atomic extract: a half-written engine from a
                            // killed process must never look "present".
                            val tmp = File(outDir, "$libName.tmp")
                            zip.getInputStream(entry).use { input ->
                                tmp.outputStream().use { input.copyTo(it) }
                            }
                            if (tmp.length() == 0L) {
                                tmp.delete()
                            } else if (!tmp.renameTo(out)) {
                                tmp.copyTo(out, overwrite = true); tmp.delete()
                            }
                        }
                        if (!out.isFile || out.length() == 0L) continue
                        out.setExecutable(true, false)
                        out.setReadable(true, false)
                        return@use Located(out, viaLinker = true)
                    }
                    null
                }
            }.getOrNull()
            if (extracted != null) return extracted
        }
        return null
    }

    /** Command prefix to launch [located] (linker for extracted binaries). */
    fun command(located: Located, vararg args: String): List<String> {
        return if (located.viaLinker) {
            val linker = when {
                File("/system/bin/linker64").exists() &&
                    primaryAbi() in setOf("arm64-v8a", "x86_64") -> "/system/bin/linker64"
                File("/system/bin/linker").exists() -> "/system/bin/linker"
                else -> located.file.absolutePath
            }
            if (linker == located.file.absolutePath) {
                listOf(located.file.absolutePath) + args.toList()
            } else {
                listOf(linker, located.file.absolutePath) + args.toList()
            }
        } else {
            listOf(located.file.absolutePath) + args.toList()
        }
    }

    fun isAvailable(context: Context, libName: String): Boolean =
        locate(context, libName) != null

    fun missingMessage(engineName: String, libName: String): String {
        val abi = primaryAbi().ifBlank { "unknown" }
        val apk = when (abi) {
            "arm64-v8a" -> "TIREXNET-arm64-v8a.apk"
            "armeabi-v7a" -> "TIREXNET-armeabi-v7a.apk"
            "x86_64" -> "TIREXNET-x86_64.apk"
            else -> "TIREXNET-universal.apk"
        }
        return "موتور $engineName ($libName) برای معماری گوشی تو ($abi) داخل این APK نیست. " +
            "نسخه درست را نصب کن: $apk یا TIREXNET-universal.apk از ریلیز android-latest. " +
            "پروفایلت سالم است و پاک نمی‌شود."
    }
}
