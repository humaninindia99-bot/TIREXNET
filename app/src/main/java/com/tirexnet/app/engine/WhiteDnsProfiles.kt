package com.tirexnet.app.engine

import java.net.URLDecoder
import java.net.URLEncoder
import java.util.Base64

/**
 * Import / decode / rebuild for the WhiteDNS-family share links and for VMess.
 *
 * Why this file exists (2026-12-31 fix round):
 *  - `soar://` was never recognised by ConfigDetector, so a valid Soar link
 *    imported as UNKNOWN even though the SlipNet connect path already
 *    expected it.
 *  - `cottendns://` / `masterdns://` only understood TIREXNET's own flat
 *    wrapper JSON. The links other apps export are
 *    `scheme://base64url(JSON)` with
 *    `{"profile":{...},"schema":"whitedns.profile","version":1}` and were
 *    rejected before they could be added.
 *  - VMess decoding used one strict Android Base64 flag combination and had
 *    no URL-style form, so whole classes of VMess links failed to decode.
 *
 * This module is pure Kotlin + java.util.Base64 (no android.*), so the same
 * code runs in the app and in plain JVM unit tests. Nothing here logs or
 * returns a secret inside an error message.
 *
 * Round-trip contract: decode -> edit any value -> rebuild -> decode again
 * keeps every known field, every unknown field (see [Decoded.preserved])
 * and the JSON type of unknown fields.
 */

// ---------------------------------------------------------------------------
// Tolerant Base64
// ---------------------------------------------------------------------------

object TolerantBase64 {
    /** Standard or URL-safe alphabet, padding optional, wrapping tolerated. */
    fun decode(text: String): ByteArray? {
        var t = text.trim()
            .replace("%2B", "+", ignoreCase = true)
            .replace("%2F", "/", ignoreCase = true)
            .replace("%3D", "=", ignoreCase = true)
            .replace("\r", "").replace("\n", "").replace("\t", "")
        if (t.isEmpty()) return null
        // Chat apps turn '+' into a space in standard-alphabet payloads.
        // A URL-safe payload never contains '+', so this is safe for both.
        if (!t.contains('-') && !t.contains('_')) t = t.replace(' ', '+')
        else t = t.replace(" ", "")
        val std = t.replace('-', '+').replace('_', '/').trimEnd('=')
        if (std.isEmpty() || !std.all { it.isLetterOrDigit() || it == '+' || it == '/' }) return null
        val padded = std + "=".repeat((4 - std.length % 4) % 4)
        return runCatching { Base64.getDecoder().decode(padded) }.getOrNull()
    }

    fun decodeText(text: String): String? =
        decode(text)?.let { runCatching { String(it, Charsets.UTF_8) }.getOrNull() }

    fun encodeUrl(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun encodeStd(bytes: ByteArray): String =
        Base64.getEncoder().encodeToString(bytes)
}

// ---------------------------------------------------------------------------
// Minimal ordered JSON (objects keep insertion order, numbers keep raw text)
// ---------------------------------------------------------------------------

object MiniJson {
    class Num(val raw: String) {
        override fun toString(): String = raw
        fun toLongOrNull(): Long? = raw.toLongOrNull()
        fun toIntOrNull(): Int? = raw.toIntOrNull()
    }

    fun parse(text: String): Any? {
        val p = Parser(text)
        val v = p.value()
        p.ws()
        require(p.atEnd()) { "trailing characters" }
        return v
    }

    fun stringify(value: Any?): String {
        val sb = StringBuilder()
        write(sb, value)
        return sb.toString()
    }

    private fun write(sb: StringBuilder, value: Any?) {
        when (value) {
            null -> sb.append("null")
            is String -> writeString(sb, value)
            is Boolean -> sb.append(value.toString())
            is Num -> sb.append(value.raw)
            is Number -> sb.append(value.toString())
            is Map<*, *> -> {
                sb.append('{')
                var first = true
                for ((k, v) in value) {
                    if (!first) sb.append(',')
                    first = false
                    writeString(sb, k.toString())
                    sb.append(':')
                    write(sb, v)
                }
                sb.append('}')
            }
            is Iterable<*> -> {
                sb.append('[')
                var first = true
                for (v in value) {
                    if (!first) sb.append(',')
                    first = false
                    write(sb, v)
                }
                sb.append(']')
            }
            else -> writeString(sb, value.toString())
        }
    }

    private fun writeString(sb: StringBuilder, s: String) {
        sb.append('"')
        for (c in s) {
            when (c) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                else -> if (c.code < 0x20) sb.append("\\u%04x".format(c.code)) else sb.append(c)
            }
        }
        sb.append('"')
    }

    private class Parser(private val s: String) {
        private var i = 0
        fun atEnd(): Boolean = i >= s.length
        fun ws() { while (i < s.length && s[i] in " \t\r\n") i++ }

        fun value(): Any? {
            ws()
            require(i < s.length) { "unexpected end" }
            return when (s[i]) {
                '{' -> obj()
                '[' -> arr()
                '"' -> str()
                't' -> { expect("true"); true }
                'f' -> { expect("false"); false }
                'n' -> { expect("null"); null }
                else -> num()
            }
        }

        private fun expect(word: String) {
            require(s.startsWith(word, i)) { "bad literal" }
            i += word.length
        }

        private fun obj(): LinkedHashMap<String, Any?> {
            val out = LinkedHashMap<String, Any?>()
            i++ // {
            ws()
            if (i < s.length && s[i] == '}') { i++; return out }
            while (true) {
                ws()
                val key = str()
                ws()
                require(i < s.length && s[i] == ':') { "expected :" }
                i++
                out[key] = value()
                ws()
                require(i < s.length) { "unterminated object" }
                when (s[i]) {
                    ',' -> i++
                    '}' -> { i++; return out }
                    else -> throw IllegalArgumentException("bad object")
                }
            }
        }

        private fun arr(): List<Any?> {
            val out = ArrayList<Any?>()
            i++ // [
            ws()
            if (i < s.length && s[i] == ']') { i++; return out }
            while (true) {
                out.add(value())
                ws()
                require(i < s.length) { "unterminated array" }
                when (s[i]) {
                    ',' -> i++
                    ']' -> { i++; return out }
                    else -> throw IllegalArgumentException("bad array")
                }
            }
        }

        private fun str(): String {
            require(i < s.length && s[i] == '"') { "expected string" }
            i++
            val sb = StringBuilder()
            while (i < s.length) {
                val c = s[i++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        require(i < s.length) { "bad escape" }
                        when (val e = s[i++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                require(i + 4 <= s.length) { "bad unicode escape" }
                                sb.append(s.substring(i, i + 4).toInt(16).toChar())
                                i += 4
                            }
                            else -> throw IllegalArgumentException("bad escape $e")
                        }
                    }
                    else -> sb.append(c)
                }
            }
            throw IllegalArgumentException("unterminated string")
        }

        private fun num(): Num {
            val start = i
            if (i < s.length && s[i] == '-') i++
            while (i < s.length && (s[i].isDigit() || s[i] in ".eE+-")) i++
            require(i > start) { "bad value" }
            return Num(s.substring(start, i))
        }
    }
}

@Suppress("UNCHECKED_CAST")
private fun Any?.asObj(): LinkedHashMap<String, Any?>? = this as? LinkedHashMap<String, Any?>

private fun Any?.asText(): String = when (this) {
    null -> ""
    is String -> this
    is MiniJson.Num -> raw
    is Boolean -> toString()
    else -> MiniJson.stringify(this)
}

/** Form text -> JSON value with the obvious type (bool / number / string). */
private fun inferJson(text: String): Any? {
    val t = text.trim()
    return when {
        t == "true" -> true
        t == "false" -> false
        t == "null" -> null
        t.matches(Regex("-?\\d+")) -> MiniJson.Num(t)
        t.matches(Regex("-?\\d+\\.\\d+")) -> MiniJson.Num(t)
        else -> text
    }
}

// ---------------------------------------------------------------------------
// WhiteDNS family: soar:// cottendns:// masterdns://
// ---------------------------------------------------------------------------

object WhiteDnsProfiles {
    val SCHEMES = listOf("soar", "cottendns", "masterdns")
    val DEFAULT_RESOLVERS = listOf("1.1.1.1:53", "8.8.8.8:53")

    /** Every soarSettings key the exporter writes; all become editable fields. */
    val SOAR_SETTING_KEYS = listOf(
        "transport", "discovery", "discoveryWant", "discoveryConcurrency",
        "discoveryPaceMs", "safeQName", "maxQName", "maxAnswer", "holdMs",
        "maxInflight", "maxPathWindow", "maxStreams", "streamWindowKiB",
        "sendBufferKiB", "sessionIdleSeconds", "dialTimeoutSeconds", "country"
    )

    data class Decoded(
        val scheme: String,
        val name: String,
        val domain: String,
        val resolvers: List<String>,
        /** Flat editable values (see fieldSpecs). Secrets are values here;
         *  the UI masks them, this layer never logs them. */
        val values: LinkedHashMap<String, String>,
        /** Unknown fields as `path -> raw JSON`, kept exactly on rebuild. */
        val preserved: List<Pair<String, String>>,
        /** Clear, secret-free problems. Empty = importable/connectable. */
        val errors: List<String>
    ) {
        val isValid: Boolean get() = errors.isEmpty()
    }

    data class FieldSpec(
        val key: String, val label: String, val section: String,
        val kind: String = "text", // text | number | secret | multiline | choice
        val choices: List<String> = emptyList(),
        val required: Boolean = false
    )

    fun schemeOf(raw: String): String? {
        val lower = raw.trim().lowercase()
        return SCHEMES.firstOrNull { lower.startsWith("$it://") }
    }

    fun isWhiteDns(raw: String): Boolean = schemeOf(raw) != null

    /**
     * True only for the whitedns.profile shape. TIREXNET's own flat
     * cottendns/masterdns wrappers return false so their existing native
     * path keeps working unchanged.
     */
    fun isWhiteDnsProfile(raw: String): Boolean {
        val scheme = schemeOf(raw) ?: return false
        val root = rootOf(raw, scheme) ?: return false
        return root["profile"].asObj() != null
    }

    private fun rootOf(raw: String, scheme: String): LinkedHashMap<String, Any?>? {
        val body = raw.trim().substring(scheme.length + 3)
            .substringBefore('#').substringBefore('?')
        val json = TolerantBase64.decodeText(body)?.trim() ?: return null
        if (!json.startsWith("{")) return null
        return runCatching { MiniJson.parse(json) }.getOrNull().asObj()
    }

    fun decode(raw: String): Decoded? {
        val scheme = schemeOf(raw) ?: return null
        val root = rootOf(raw, scheme) ?: return null
        val profile = root["profile"].asObj() ?: return null
        val server = profile["server"].asObj() ?: LinkedHashMap()
        val settings = profile["soarSettings"].asObj() ?: LinkedHashMap()

        val values = LinkedHashMap<String, String>()
        val preserved = ArrayList<Pair<String, String>>()

        values["name"] = profile["name"].asText()
        values["profileId"] = profile["id"].asText()
        values["engine"] = profile["engine"].asText().ifBlank {
            when (scheme) { "cottendns" -> "cottendns"; "masterdns" -> "masterdns"; else -> "soar" }
        }
        values["schema"] = root["schema"].asText().ifBlank { "whitedns.profile" }
        values["version"] = root["version"].asText().ifBlank { "1" }
        values["domain"] = server["domain"].asText().trim()
        values["publicKey"] = server["public_key"].asText().trim()
        values["encryptionKey"] = server["encryption_key"].asText().trim()
        values["encryptionMethod"] = server["encryption_method"].asText().trim()

        val resolvers = parseResolvers(profile["resolvers"])
        values["resolvers"] = resolvers.joinToString("\n")
        values["country"] = settings["country"].asText()
            .ifBlank { profile["country"].asText() }.uppercase()

        // Every soarSettings key is an editable field, known or not.
        for ((k, v) in settings) {
            if (k == "country") continue
            values["soar.$k"] = v.asText()
        }
        if (scheme == "soar") {
            for (k in SOAR_SETTING_KEYS) {
                if (k != "country" && "soar.$k" !in values) values["soar.$k"] = ""
            }
        }

        val knownRoot = setOf("profile", "schema", "version")
        val knownProfile = setOf("id", "name", "engine", "resolvers", "server", "soarSettings", "country")
        val knownServer = setOf("domain", "public_key", "encryption_key", "encryption_method")
        for ((k, v) in root) if (k !in knownRoot) preserved.add("root.$k" to MiniJson.stringify(v))
        for ((k, v) in profile) if (k !in knownProfile) preserved.add("profile.$k" to MiniJson.stringify(v))
        for ((k, v) in server) if (k !in knownServer) preserved.add("server.$k" to MiniJson.stringify(v))

        val errors = ArrayList<String>()
        val domain = values["domain"].orEmpty()
        if (domain.isBlank()) errors.add("This ${label(scheme)} profile has no server domain.")
        else if (!isHostname(domain)) errors.add("The ${label(scheme)} server domain is not a valid domain name.")
        when (scheme) {
            "soar" -> {
                if (values["publicKey"].isNullOrBlank())
                    errors.add("This Soar profile has no server public key.")
                val discovery = values["soar.discovery"].orEmpty().lowercase()
                if (resolvers.isEmpty() && discovery !in setOf("true", "on", "1", "auto"))
                    errors.add("This Soar profile has no DNS resolver and discovery is off.")
            }
            else -> {
                if (values["encryptionKey"].isNullOrBlank() && values["encryptionMethod"] != "0")
                    errors.add("This ${label(scheme)} profile has no encryption key.")
                if (values["encryptionMethod"].isNullOrBlank())
                    errors.add("This ${label(scheme)} profile has no encryption method.")
                // Missing resolvers are NOT an error for Cotten/MasterDNS:
                // the native conversion supplies the defaults, and the
                // field stays editable in the decoder.
            }
        }
        resolvers.firstOrNull { !isResolver(it) }?.let {
            errors.add("Resolver \"$it\" is not an IP, IP:port or hostname.")
        }

        val name = values["name"].orEmpty().ifBlank { domain.ifBlank { label(scheme) } }
        return Decoded(scheme, name, domain, resolvers, values, preserved, errors)
    }

    private fun parseResolvers(node: Any?): List<String> {
        val out = ArrayList<String>()
        when (node) {
            is List<*> -> for (item in node) {
                when (item) {
                    is String -> item.trim().takeIf { it.isNotEmpty() }?.let(out::add)
                    is Map<*, *> -> {
                        val host = (item["host"] ?: item["ip"] ?: item["address"] ?: item["server"])
                            .asText().trim()
                        val port = item["port"].asText().trim()
                        if (host.isNotEmpty()) out.add(if (port.isNotEmpty()) "$host:$port" else host)
                    }
                    else -> item.asText().trim().takeIf { it.isNotEmpty() }?.let(out::add)
                }
            }
            is String -> node.split('\n', ',', ';').map { it.trim() }
                .filter { it.isNotEmpty() }.forEach(out::add)
        }
        return out.distinct()
    }

    /** Rebuild the exact whitedns.profile link from edited values. */
    fun rebuild(
        scheme: String,
        values: Map<String, String>,
        preserved: List<Pair<String, String>> = emptyList()
    ): String {
        val server = LinkedHashMap<String, Any?>()
        server["domain"] = values["domain"].orEmpty().trim()
        if (scheme == "soar") {
            server["public_key"] = values["publicKey"].orEmpty().trim()
        } else {
            server["encryption_key"] = values["encryptionKey"].orEmpty().trim()
            val method = values["encryptionMethod"].orEmpty().trim()
            server["encryption_method"] =
                if (method.matches(Regex("-?\\d+"))) MiniJson.Num(method) else method
        }

        val profile = LinkedHashMap<String, Any?>()
        values["profileId"]?.takeIf { it.isNotBlank() }?.let { profile["id"] = it }
        profile["name"] = values["name"].orEmpty()
        if (scheme != "soar") {
            profile["engine"] = values["engine"].orEmpty().ifBlank { scheme }
        } else if (!values["engine"].isNullOrBlank() && values["engine"] != "soar") {
            profile["engine"] = values["engine"]
        }
        val resolvers = values["resolvers"].orEmpty()
            .split('\n', ',', ';').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        profile["resolvers"] = resolvers
        profile["server"] = server

        val settings = LinkedHashMap<String, Any?>()
        for ((k, v) in values) {
            if (k.startsWith("soar.") && v.isNotBlank()) {
                settings[k.removePrefix("soar.")] = inferJson(v)
            }
        }
        if (scheme == "soar" && !values["country"].isNullOrBlank()) {
            settings["country"] = values["country"]!!.uppercase()
        }
        if (settings.isNotEmpty()) profile["soarSettings"] = settings
        if (scheme != "soar" && !values["country"].isNullOrBlank()) {
            profile["country"] = values["country"]!!.uppercase()
        }

        val root = LinkedHashMap<String, Any?>()
        root["profile"] = profile
        root["schema"] = values["schema"].orEmpty().ifBlank { "whitedns.profile" }
        val version = values["version"].orEmpty().ifBlank { "1" }
        root["version"] = if (version.matches(Regex("\\d+"))) MiniJson.Num(version) else version

        // Unknown fields go back exactly where they came from, raw JSON intact.
        for ((path, rawJson) in preserved) {
            val value = runCatching { MiniJson.parse(rawJson) }.getOrNull() ?: rawJson
            when {
                path.startsWith("root.") -> root[path.removePrefix("root.")] = value
                path.startsWith("profile.") -> profile[path.removePrefix("profile.")] = value
                path.startsWith("server.") -> server[path.removePrefix("server.")] = value
                path.startsWith("soarSettings.") -> {
                    val s = profile["soarSettings"].asObj()
                        ?: LinkedHashMap<String, Any?>().also { profile["soarSettings"] = it }
                    s[path.removePrefix("soarSettings.")] = value
                }
            }
        }
        return scheme + "://" + TolerantBase64.encodeUrl(
            MiniJson.stringify(root).toByteArray(Charsets.UTF_8)
        )
    }

    /**
     * The raw the existing connect path understands, without changing what
     * is stored: Soar becomes an official SlipNet soar profile (SlipNet runtime), CottenDNS
     * becomes the flat TOML wrapper, MasterDNS the flat JSON wrapper.
     * Returns null + fills [error] when conversion is impossible.
     */
    fun toNativeRaw(decoded: Decoded, error: StringBuilder? = null): String? {
        if (decoded.errors.isNotEmpty()) {
            error?.append(decoded.errors.first())
            return null
        }
        val v = decoded.values
        val resolvers = decoded.resolvers.ifEmpty { DEFAULT_RESOLVERS }
        return when (decoded.scheme) {
            "soar" -> soarDecodedToSlipNet(decoded, error)
            "cottendns" -> {
                val method = v["encryptionMethod"].orEmpty().toIntOrNull()
                if (method == null || method !in 0..5) {
                    error?.append(
                        "CottenDNS encryption method \"${v["encryptionMethod"]}\" is not supported " +
                            "by the bundled engine (expected 0-5). The profile is saved and editable."
                    )
                    return null
                }
                val toml = buildString {
                    append("DOMAINS = [\"").append(tomlEscape(decoded.domain)).append("\"]\n")
                    append("DATA_ENCRYPTION_METHOD = ").append(method).append('\n')
                    append("ENCRYPTION_KEY = \"").append(tomlEscape(v["encryptionKey"].orEmpty())).append("\"\n")
                    append("PROTOCOL_TYPE = \"SOCKS5\"\nLISTEN_IP = \"127.0.0.1\"\nLISTEN_PORT = 18000\n")
                    append("STARTUP_MODE = \"resolvers\"\n")
                }
                val wrapper = LinkedHashMap<String, Any?>(
                    mapOf(
                        "name" to decoded.name,
                        "client_config" to toml,
                        "resolvers" to resolvers.joinToString("\n")
                    )
                )
                "cottendns://" + TolerantBase64.encodeUrl(
                    MiniJson.stringify(wrapper).toByteArray(Charsets.UTF_8)
                )
            }
            "masterdns" -> {
                val method = v["encryptionMethod"].orEmpty().toIntOrNull()
                if (method == null || method !in 0..5) {
                    error?.append(
                        "MasterDNS encryption method \"${v["encryptionMethod"]}\" is not supported " +
                            "by the bundled engine (expected 0-5). The profile is saved and editable."
                    )
                    return null
                }
                val flat = LinkedHashMap<String, Any?>(
                    mapOf(
                        "name" to decoded.name,
                        "domains" to decoded.domain,
                        "encryption_method" to MiniJson.Num(method.toString()),
                        "encryption_key" to v["encryptionKey"].orEmpty(),
                        "resolvers" to resolvers.joinToString("\n"),
                        "listen_port" to MiniJson.Num("18000"),
                        "workers" to MiniJson.Num("4"),
                        "mtu" to MiniJson.Num("1280"),
                        "log_level" to "WARN"
                    )
                )
                "masterdns://" + TolerantBase64.encodeUrl(
                    MiniJson.stringify(flat).toByteArray(Charsets.UTF_8)
                )
            }
            else -> null
        }
    }

    /**
     * Converts a Soar profile (whitedns.profile or flat soar://domain?pk=)
     * into an official SlipNet v30 soar profile, which the bundled SlipNet
     * runtime actually imports and connects. Previously the raw soar:// link
     * was handed to the SlipNet importer, which does not accept that scheme,
     * so Soar profiles imported into the list but could never connect.
     */
    fun soarToSlipNet(raw: String): String? {
        val decoded = decode(raw)
        if (decoded != null && decoded.scheme == "soar") {
            if (decoded.errors.isNotEmpty()) return null
            return soarDecodedToSlipNet(decoded, null)
        }
        val parsed = SoarProfile.parse(raw)
        if (parsed !is SoarProfile.Result.Ok) return null
        val data = parsed.data
        val values = linkedMapOf(
            "name" to data.name,
            "domain" to data.domain,
            "publicKey" to data.publicKey,
            "resolvers" to data.resolvers.joinToString("\n") {
                if (it.contains(':')) it else "$it:53"
            },
            "soarDiscovery" to if (data.settings["discovery"]?.lowercase() in
                setOf("true", "on", "1", "auto")) "on" else "off",
            "soarCountry" to data.country.uppercase(),
            "soarDiscoveryList" to "soar",
            "soarTcpMode" to "auto"
        )
        return when (val out = SlipNetManualProfile.build(
            ManualProtocol.SLIPNET_SOAR, withSoarDefaults(values), data.name)) {
            is ManualOutcome.Ok -> out.raw
            is ManualOutcome.Invalid -> null
        }
    }

    private fun soarDecodedToSlipNet(decoded: Decoded, error: StringBuilder?): String? {
        val v = decoded.values
        val discovery = v["soar.discovery"].orEmpty().lowercase()
        val values = linkedMapOf(
            "name" to decoded.name,
            "domain" to decoded.domain,
            "publicKey" to v["publicKey"].orEmpty(),
            "resolvers" to decoded.resolvers.joinToString("\n") {
                if (it.contains(':')) it else "$it:53"
            },
            "soarDiscovery" to if (discovery in setOf("true", "on", "1", "auto")) "on" else "off",
            "soarCountry" to v["country"].orEmpty().uppercase(),
            "soarDiscoveryList" to "soar",
            "soarTcpMode" to "auto"
        )
        return when (val out = SlipNetManualProfile.build(
            ManualProtocol.SLIPNET_SOAR, withSoarDefaults(values), decoded.name)) {
            is ManualOutcome.Ok -> out.raw
            is ManualOutcome.Invalid -> {
                error?.append("Soar profile could not be converted for the SlipNet engine: ${out.message}")
                null
            }
        }
    }

    private fun withSoarDefaults(values: LinkedHashMap<String, String>): LinkedHashMap<String, String> {
        val defaults = ManualProfile.defaultsFor(ManualProtocol.SLIPNET_SOAR)
        val merged = LinkedHashMap(defaults)
        merged.putAll(values)
        return merged
    }

    fun label(scheme: String): String = when (scheme) {
        "soar" -> "Soar"
        "cottendns" -> "CottenDNS"
        "masterdns" -> "MasterDNS"
        else -> scheme
    }

    /** Decoder/manual form fields for one scheme. Secrets masked by the UI. */
    fun fieldSpecs(scheme: String): List<FieldSpec> {
        val base = mutableListOf(
            FieldSpec("name", "Profile name", "Profile"),
            FieldSpec("profileId", "Profile ID", "Profile"),
            FieldSpec("domain", "Tunnel domain", "Server", required = true)
        )
        if (scheme == "soar") {
            base += FieldSpec("publicKey", "Server public key", "Server", "secret", required = true)
        } else {
            base += FieldSpec("engine", "Engine", "Server")
            base += FieldSpec(
                "encryptionMethod", "Encryption method", "Server", "choice",
                choices = listOf("0", "1", "2", "3", "4", "5"), required = true
            )
            base += FieldSpec("encryptionKey", "Encryption key", "Server", "secret", required = true)
        }
        base += FieldSpec("resolvers", "DNS resolvers (one per line)", "DNS", "multiline")
        base += FieldSpec("country", "Country", "DNS")
        if (scheme == "soar") {
            for (k in SOAR_SETTING_KEYS) {
                if (k == "country") continue
                val numeric = k !in setOf("transport", "discovery")
                base += FieldSpec(
                    "soar.$k", k, "Soar settings",
                    kind = if (numeric) "number" else "text"
                )
            }
        }
        base += FieldSpec("schema", "Schema", "Profile format")
        base += FieldSpec("version", "Profile version", "Profile format", "number")
        return base
    }

    fun isHostname(value: String): Boolean {
        val v = value.trim().trimEnd('.')
        if (v.length !in 1..253 || v.contains(':') || v.contains('/')) return false
        return v.split('.').all { part ->
            part.isNotEmpty() && part.length <= 63 &&
                part.first() != '-' && part.last() != '-' &&
                part.all { it.isLetterOrDigit() || it == '-' }
        }
    }

    fun isResolver(value: String): Boolean {
        val v = value.trim()
        if (v.isEmpty() || v.any { it.isWhitespace() }) return false
        if (v.startsWith("https://", true) || v.startsWith("tls://", true)) return true
        val host = when {
            v.startsWith("[") -> v.substringAfter('[').substringBefore(']')
            v.count { it == ':' } == 1 -> v.substringBefore(':')
            else -> v
        }
        val port = if (v.count { it == ':' } == 1 && !v.startsWith("["))
            v.substringAfter(':').toIntOrNull() else 53
        if (port == null || port !in 1..65535) return false
        return isHostname(host) || host.contains(':') // IPv6 literal
    }

    private fun tomlEscape(value: String): String =
        value.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "").replace("\r", "")
}

// ---------------------------------------------------------------------------
// VMess: standard base64-JSON and URL-style, remarks, unknown fields
// ---------------------------------------------------------------------------

object VmessProfiles {
    data class Decoded(
        val name: String,
        val form: String, // "json" | "url"
        val values: LinkedHashMap<String, String>,
        val preserved: List<Pair<String, String>>,
        val errors: List<String>
    ) {
        val isValid: Boolean get() = errors.isEmpty()
    }

    private val knownJson = setOf(
        "v", "ps", "add", "port", "id", "aid", "scy", "net", "type",
        "host", "path", "tls", "sni", "fp", "alpn",
        "serviceName", "mode", "authority", "seed", "flow", "encryption"
    )

    fun decode(raw: String): Decoded? {
        val text = raw.trim()
        if (!text.startsWith("vmess://", true)) return null
        val body = text.substring(8)
        val fragment = body.substringAfter('#', "")
        val main = body.substringBefore('#')
        val remark = percent(fragment)

        // URL-style: vmess://uuid@host:port?... (contains '@' before any '?')
        val beforeQuery = main.substringBefore('?')
        return if (beforeQuery.contains('@')) decodeUrl(main, remark)
        else decodeJson(main, remark)
    }

    private fun decodeJson(main: String, remark: String): Decoded? {
        val jsonText = TolerantBase64.decodeText(main.substringBefore('?'))?.trim() ?: return null
        if (!jsonText.startsWith("{")) return null
        val obj = runCatching { MiniJson.parse(jsonText) }.getOrNull().asObj() ?: return null
        val values = baseValues()
        values["name"] = obj["ps"].asText().ifBlank { remark }
        values["address"] = obj["add"].asText()
        values["port"] = obj["port"].asText().ifBlank { "443" }
        values["uuid"] = obj["id"].asText()
        values["aid"] = obj["aid"].asText().ifBlank { "0" }
        values["cipher"] = obj["scy"].asText().ifBlank { obj["encryption"].asText() }.ifBlank { "auto" }
        values["version"] = obj["v"].asText().ifBlank { "2" }
        values["network"] = obj["net"].asText().ifBlank { "tcp" }
        values["headerType"] = obj["type"].asText().ifBlank { "none" }
        values["path"] = obj["path"].asText()
        values["hostHeader"] = obj["host"].asText()
        values["security"] = if (obj["tls"].asText().equals("tls", true)) "tls" else "none"
        values["sni"] = obj["sni"].asText()
        values["fp"] = obj["fp"].asText()
        values["alpn"] = obj["alpn"].asText()
        values["serviceName"] = obj["serviceName"].asText()
        values["mode"] = obj["mode"].asText()
        values["authority"] = obj["authority"].asText()
        values["seed"] = obj["seed"].asText()
        values["flow"] = obj["flow"].asText()
        val preserved = obj.entries.filter { it.key !in knownJson }
            .map { "json.${it.key}" to MiniJson.stringify(it.value) }
        return Decoded(values["name"].orEmpty(), "json", values, preserved, validate(values))
    }

    private fun decodeUrl(main: String, remark: String): Decoded {
        val query = main.substringAfter('?', "")
        val authority = main.substringBefore('?')
        val at = authority.lastIndexOf('@')
        val userInfo = percent(authority.substring(0, at))
        val hostPort = authority.substring(at + 1).substringBefore('/')
        val (host, port) = splitHostPort(hostPort)
        val values = baseValues()
        values["name"] = remark
        values["address"] = host
        values["port"] = port.ifBlank { "443" }
        // uuid, optionally uuid:aid or cipher:uuid in some exporters
        val parts = userInfo.split(':')
        when {
            parts.size >= 2 && parts[1].all { it.isDigit() } -> {
                values["uuid"] = parts[0]; values["aid"] = parts[1]
            }
            parts.size >= 2 && isUuid(parts[1]) -> {
                values["cipher"] = parts[0]; values["uuid"] = parts[1]
            }
            else -> values["uuid"] = userInfo
        }
        val preserved = ArrayList<Pair<String, String>>()
        for (pair in query.split('&')) {
            if (pair.isEmpty()) continue
            val key = percent(pair.substringBefore('='))
            val value = percent(pair.substringAfter('=', ""))
            when (key.lowercase()) {
                "type", "network", "net" -> values["network"] = value.ifBlank { "tcp" }
                "security", "tls" -> values["security"] =
                    if (value.equals("tls", true)) "tls" else "none"
                "path" -> values["path"] = value
                "host" -> values["hostHeader"] = value
                "sni", "servername" -> values["sni"] = value
                "fp", "fingerprint" -> values["fp"] = value
                "alpn" -> values["alpn"] = value
                "servicename" -> values["serviceName"] = value
                "mode" -> values["mode"] = value
                "authority" -> values["authority"] = value
                "headertype" -> values["headerType"] = value
                "seed" -> values["seed"] = value
                "flow" -> values["flow"] = value
                "encryption", "scy", "cipher" -> values["cipher"] = value
                "aid", "alterid" -> values["aid"] = value
                "remarks", "ps", "name" -> if (values["name"].isNullOrBlank()) values["name"] = value
                else -> preserved.add("json.$key" to MiniJson.stringify(value))
            }
        }
        if (values["name"].isNullOrBlank()) values["name"] = host
        return Decoded(values["name"].orEmpty(), "url", values, preserved, validate(values))
    }

    private fun baseValues(): LinkedHashMap<String, String> = linkedMapOf(
        "name" to "", "address" to "", "port" to "443", "uuid" to "",
        "aid" to "0", "cipher" to "auto", "version" to "2", "network" to "tcp",
        "headerType" to "none", "path" to "", "hostHeader" to "",
        "security" to "none", "sni" to "", "fp" to "", "alpn" to "",
        "serviceName" to "", "mode" to "", "authority" to "", "seed" to "",
        "flow" to ""
    )

    private fun validate(values: Map<String, String>): List<String> {
        val errors = ArrayList<String>()
        if (values["address"].isNullOrBlank()) errors.add("VMess server address is missing.")
        val port = values["port"]?.toIntOrNull()
        if (port == null || port !in 1..65535) errors.add("VMess port must be 1-65535.")
        if (!isUuid(values["uuid"].orEmpty())) errors.add("VMess UUID is not valid.")
        return errors
    }

    fun isUuid(value: String): Boolean =
        value.matches(Regex("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"))

    /** Always rebuilds the standard base64-JSON form (both forms connect). */
    fun rebuild(values: Map<String, String>, preserved: List<Pair<String, String>> = emptyList()): String {
        val obj = LinkedHashMap<String, Any?>()
        for ((k, rawJson) in preserved) {
            if (k.startsWith("json.")) {
                obj[k.removePrefix("json.")] =
                    runCatching { MiniJson.parse(rawJson) }.getOrNull() ?: rawJson
            }
        }
        obj["v"] = values["version"].orEmpty().ifBlank { "2" }
        obj["ps"] = values["name"].orEmpty()
        obj["add"] = values["address"].orEmpty()
        obj["port"] = values["port"].orEmpty().ifBlank { "443" }
        obj["id"] = values["uuid"].orEmpty()
        obj["aid"] = values["aid"].orEmpty().ifBlank { "0" }
        obj["scy"] = values["cipher"].orEmpty().ifBlank { "auto" }
        obj["net"] = values["network"].orEmpty().ifBlank { "tcp" }
        obj["type"] = values["headerType"].orEmpty().ifBlank { "none" }
        obj["host"] = values["hostHeader"].orEmpty()
        obj["path"] = values["path"].orEmpty()
        obj["tls"] = if (values["security"] == "tls") "tls" else ""
        obj["sni"] = values["sni"].orEmpty()
        for (extra in listOf("fp", "alpn", "serviceName", "mode", "authority", "seed", "flow")) {
            val v = values[extra].orEmpty()
            if (v.isNotBlank()) obj[extra] = v
        }
        return "vmess://" + TolerantBase64.encodeStd(
            MiniJson.stringify(obj).toByteArray(Charsets.UTF_8)
        )
    }

    private fun splitHostPort(value: String): Pair<String, String> {
        val v = value.trim()
        if (v.startsWith("[")) {
            val end = v.indexOf(']')
            if (end > 0) return v.substring(1, end) to v.substring(end + 1).removePrefix(":")
        }
        val i = v.lastIndexOf(':')
        return if (i > 0 && v.count { it == ':' } == 1) v.substring(0, i) to v.substring(i + 1)
        else v to ""
    }

    private fun percent(value: String): String =
        runCatching { URLDecoder.decode(value.replace("+", "%2B"), "UTF-8") }.getOrDefault(value)

    @Suppress("unused")
    private fun enc(value: String): String =
        URLEncoder.encode(value, "UTF-8").replace("+", "%20")
}

// ---------------------------------------------------------------------------
// TirexNet DNS query types: independent toggles, user order preserved
// ---------------------------------------------------------------------------

object QueryTypes {
    /** Every selectable type (engine v3). NULL/SVCB are opt-in: many
     *  filtered resolvers drop them, so they are NOT in [DEFAULT]. */
    val ALL = listOf("TXT", "NULL", "HTTPS", "SVCB", "AAAA", "CNAME", "MX", "SRV", "A")

    /** Backward-compatible default rotation (pre-v3 configs). */
    val DEFAULT = listOf("TXT", "AAAA", "HTTPS", "CNAME", "MX", "SRV", "A")

    /** Parse any stored form; unknown types dropped, order kept, no dupes. */
    fun parse(raw: String): List<String> =
        raw.split(',', '\n', ';', ' ', '\t')
            .map { it.trim().uppercase() }
            .filter { it in ALL }
            .distinct()

    fun parse(list: List<String>): List<String> =
        list.map { it.trim().uppercase() }.filter { it in ALL }.distinct()

    /**
     * Toggle one type. Turning on appends at the end (rotation order is the
     * order the user picked). The last active type cannot be turned off:
     * the engine needs at least one, and the UI shows why.
     */
    fun toggle(selected: List<String>, type: String): List<String> {
        val t = type.uppercase()
        if (t !in ALL) return parse(selected)
        val cur = parse(selected)
        return if (t in cur) {
            if (cur.size == 1) cur else cur - t
        } else cur + t
    }

    fun serialize(selected: List<String>): String = parse(selected).joinToString(",")

    fun validate(selected: List<String>): String? =
        if (parse(selected).isEmpty())
            "Select at least one DNS query type (TXT, NULL, HTTPS, SVCB, AAAA, CNAME, MX, SRV or A)."
        else null
}

// ---------------------------------------------------------------------------
// SlipNet positional segments (plaintext form) + enc header inspection
// ---------------------------------------------------------------------------

object SlipNetSegments {
    data class Segment(val index: Int, val label: String, val value: String, val secret: Boolean)

    private val labels = mapOf(
        0 to "Format version", 1 to "Protocol", 2 to "Profile name",
        3 to "Tunnel domain", 4 to "DNS resolvers", 6 to "Keep-alive (ms)",
        7 to "Congestion control", 8 to "Local TCP port", 9 to "Listen address",
        11 to "Server public key", 12 to "SOCKS username", 13 to "SOCKS password",
        15 to "SSH username", 16 to "SSH password", 17 to "SSH port",
        19 to "SSH host", 21 to "DoH URL", 22 to "DNS transport",
        23 to "SSH auth type", 24 to "SSH private key (base64)",
        25 to "SSH key passphrase (base64)", 26 to "Tor bridges (base64)",
        27 to "DNSTT authoritative", 39 to "DNS payload size",
        41 to "VayDNS compatibility", 42 to "VayDNS record type",
        60 to "Resolver strategy", 79 to "Soar discovery", 80 to "Soar country",
        81 to "Soar TCP mode", 82 to "Soar discovery source",
        83 to "Soar custom candidates"
    )

    private val secretIndices = setOf(11, 12, 13, 15, 16, 24, 25)

    /** Every positional field, labelled; unknown indices kept raw. */
    fun split(plaintext: String): List<Segment> =
        plaintext.trimEnd('|').split('|').mapIndexed { index, value ->
            Segment(
                index,
                labels[index] ?: "Field $index",
                value,
                index in secretIndices
            )
        }

    /**
     * No lock concept in TIREXNET: owner lock / hidden-resolver / expiry
     * restriction fields are cleared so every section stays visible,
     * editable, copyable and shareable. A hidden resolver is first moved
     * into the visible resolver field so nothing needed to connect is lost.
     */
    fun unlock(segments: List<Segment>): List<Segment> {
        val fields = segments.map { it.value }.toMutableList()
        while (fields.size < 84) fields.add("")
        if (fields[4].isBlank() && fields[37].isNotBlank()) fields[4] = fields[37]
        fields[31] = "0"  // locked flag
        fields[32] = ""   // lock password hash
        fields[36] = "0"  // sharing / restriction flag
        fields[37] = ""   // hidden resolver (now visible in field 4)
        return split(fields.joinToString("|"))
    }

    fun rebuild(segments: List<Segment>): String {
        val max = maxOf(83, segments.maxOfOrNull { it.index } ?: 83)
        val fields = MutableList(max + 1) { "" }
        for (s in segments) fields[s.index] = s.value.replace("|", "")
        return "slipnet://" + TolerantBase64.encodeStd(
            fields.joinToString("|").toByteArray(Charsets.UTF_8)
        )
    }

    data class EncHeader(val version: Int, val nonceBytes: Int, val cipherBytes: Int, val totalBytes: Int)

    /**
     * slipnet-enc:// wire shape, readable without any key:
     * version(1) + nonce(12) + AES-GCM ciphertext+tag. The plaintext is
     * decrypted by the existing in-app decoder; this header lets the UI
     * show the parts honestly even before/without decryption.
     */
    fun encHeader(raw: String): EncHeader? {
        val body = raw.trim().substringAfter("://").substringBefore('#')
        val bytes = TolerantBase64.decode(body) ?: return null
        if (bytes.size < 29) return null
        return EncHeader(
            version = bytes[0].toInt() and 0xFF,
            nonceBytes = 12,
            cipherBytes = bytes.size - 13,
            totalBytes = bytes.size
        )
    }
}

// ---------------------------------------------------------------------------
// WireGuard / AmneziaWG + OpenVPN connect-path validation (clear errors)
// ---------------------------------------------------------------------------

object VpnProfileCheck {
    /** Secret-free problems; empty = the connect path can start. */
    fun wireGuard(raw: String): List<String> {
        val errors = ArrayList<String>()
        val sections = LinkedHashMap<String, MutableList<Pair<String, String>>>()
        var current: String? = null
        for (line in raw.lineSequence()) {
            val t = line.trim()
            if (t.startsWith("[") && t.endsWith("]")) {
                current = t.trim('[', ']').lowercase()
                sections.getOrPut(current) { ArrayList() }
            } else if (current != null && t.contains('=') &&
                !t.startsWith("#") && !t.startsWith(";")
            ) {
                sections[current]?.add(
                    t.substringBefore('=').trim() to t.substringAfter('=').trim()
                )
            }
        }
        val iface = sections["interface"].orEmpty()
        val peers = sections["peer"].orEmpty()
        fun value(lines: List<Pair<String, String>>, key: String): String =
            lines.firstOrNull { it.first.equals(key, true) }?.second.orEmpty()

        if (iface.isEmpty()) errors.add("WireGuard profile has no [Interface] section.")
        if (peers.isEmpty()) errors.add("WireGuard profile has no [Peer] section.")
        val priv = value(iface, "PrivateKey")
        if (priv.isBlank()) errors.add("WireGuard interface private key is missing.")
        else if (TolerantBase64.decode(priv)?.size != 32)
            errors.add("WireGuard private key is not a valid 32-byte base64 key.")
        if (value(iface, "Address").isBlank())
            errors.add("WireGuard interface address is missing (for example 10.0.0.2/32).")
        val pub = value(peers, "PublicKey")
        if (pub.isBlank()) errors.add("WireGuard peer public key is missing.")
        else if (TolerantBase64.decode(pub)?.size != 32)
            errors.add("WireGuard peer public key is not a valid 32-byte base64 key.")
        val psk = value(peers, "PresharedKey")
        if (psk.isNotBlank() && TolerantBase64.decode(psk)?.size != 32)
            errors.add("WireGuard preshared key is not a valid 32-byte base64 key.")
        val endpoint = value(peers, "Endpoint")
        if (endpoint.isBlank()) errors.add("WireGuard peer endpoint is missing.")
        else {
            val port = endpoint.substringAfterLast(':', "").toIntOrNull()
            if (port == null || port !in 1..65535)
                errors.add("WireGuard endpoint must be host:port with a port from 1 to 65535.")
        }
        if (value(peers, "AllowedIPs").isBlank())
            errors.add("WireGuard AllowedIPs is missing (use 0.0.0.0/0, ::/0 for a full tunnel).")
        // AmneziaWG obfuscation numbers must be numbers, or the native
        // parser rejects the whole profile with an opaque error.
        for (key in listOf("Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4")) {
            val v = value(iface, key)
            if (v.isNotBlank() && v.toIntOrNull() == null)
                errors.add("AmneziaWG $key must be a number.")
        }
        val mtu = value(iface, "MTU")
        if (mtu.isNotBlank() && (mtu.toIntOrNull()?.let { it in 576..9000 } != true))
            errors.add("WireGuard MTU must be between 576 and 9000.")
        return errors
    }

    data class OpenVpnCheck(
        val errors: List<String>,
        val needsCredentials: Boolean,
        val remote: String,
        val proto: String
    )

    private val dangerous = Regex(
        "(?im)^\\s*(up|down|route-up|route-pre-down|ipchange|tls-verify|" +
            "auth-user-pass-verify|client-connect|client-disconnect|" +
            "learn-address|plugin|script-security|management)\\b"
    )

    fun openVpn(raw: String): OpenVpnCheck {
        val errors = ArrayList<String>()
        val remote = Regex("(?im)^\\s*remote\\s+(\\S+)(?:\\s+(\\d+))?")
            .find(raw)?.groupValues?.get(1).orEmpty()
        if (remote.isBlank()) errors.add("OpenVPN profile has no remote server line.")
        if (dangerous.containsMatchIn(raw))
            errors.add("OpenVPN profile uses script/plugin directives, which are not allowed.")
        val hasCa = raw.contains("<ca>", true) || raw.contains("<pkcs12>", true) ||
            Regex("(?im)^\\s*ca\\s+\\S+").containsMatchIn(raw)
        if (!hasCa) errors.add("OpenVPN profile has no CA certificate (inline <ca> block expected).")
        val proto = Regex("(?im)^\\s*proto\\s+(\\S+)").find(raw)
            ?.groupValues?.get(1)?.lowercase() ?: "udp"
        val needsCredentials = Regex("(?im)^\\s*auth-user-pass\\b").containsMatchIn(raw) &&
            !raw.contains("<auth-user-pass>", true)
        return OpenVpnCheck(errors, needsCredentials, remote, proto)
    }
}
