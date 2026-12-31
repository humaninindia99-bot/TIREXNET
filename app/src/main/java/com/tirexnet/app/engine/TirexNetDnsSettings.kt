package com.tirexnet.app.engine

/**
 * Dedicated TirexNet DNS settings: one place that knows every field of a
 * tirexnet:// profile (v1 + v2 + v3 engine fields), how to validate it, and
 * how it maps to/from the decoder/manual form values.
 *
 * The decoder, the manual-add form and the settings section all render
 * [fieldSpecs]; query types render as toggle chips (FieldKind.MULTI_CHOICE,
 * see QueryTypeChips) instead of a comma-separated text box. The engine
 * rotates exactly the selected types, in the order stored here.
 *
 * v3 fields (all optional in the config, old configs keep working):
 * resolver_mode, mtu_min/mtu_max/mtu_mode, parallel, hedge_ms, fec,
 * keepalive_ms, compression, case_randomize, discovery, resume_grace_ms,
 * queue_kb, doh[], dot[]. Transport dns_tcp accepts the canonical
 * auto|udp|tcp|doh|dot plus the legacy auto|on|only|off spellings.
 */
data class TirexNetDnsSettings(
    val name: String = "TirexNet DNS",
    val domain: String = "",
    val pubkey: String = "",
    val token: String = "",
    val resolvers: List<String> = listOf(
        "217.218.127.127", "217.218.155.155", "8.8.8.8", "1.1.1.1"
    ),
    /** Selected query types, rotation order = list order. Never empty. */
    val queryTypes: List<String> = QueryTypes.DEFAULT,
    val mtu: Int = 110,
    val mtuMin: Int = 70,
    val mtuMax: Int = 180,
    val mtuMode: String = "auto",
    val parallel: Int = 2,
    val hedgeMs: Int = 350,
    val fec: Int = 4,
    val keepaliveMs: Long = 15_000,
    /** auto | udp | tcp | doh | dot (legacy on/only/off also accepted) */
    val dnsTcp: String = "auto",
    val mode: String = "nin",
    val resolverMode: String = "mixed",
    val doh: List<String> = listOf(
        "https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"
    ),
    val dot: List<String> = listOf("dns.google:853", "one.one.one.one:853"),
    val compression: Boolean = true,
    val caseRandomize: Boolean = false,
    val discovery: Boolean = false,
    val resumeGraceMs: Long = 20_000,
    val queueKb: Int = 512,
    val version: Int = 1,
    val tag: String = "tirexnet",
    val quota: Long = 0,
    val expiry: Long = 0
) {
    /** Secret-free validation messages, keyed by form field. */
    fun validate(): Map<String, String> {
        val errors = LinkedHashMap<String, String>()
        if (!WhiteDnsProfiles.isHostname(domain) || domain.contains(':'))
            errors["domain"] = "Enter the tunnel domain from the TirexNet DNS panel."
        val keyBytes = TolerantBase64.decode(pubkey)
        if (keyBytes == null || keyBytes.size != 32)
            errors["pubkey"] = "Server public key must be the base64url 32-byte X25519 key from the panel."
        if (token.isBlank())
            errors["token"] = "Enter the user token from the TirexNet DNS panel."
        if (resolvers.isEmpty())
            errors["resolvers"] = "Add at least one DNS resolver."
        resolvers.firstOrNull { !WhiteDnsProfiles.isResolver(it) }?.let {
            errors["resolvers"] = "Resolver \"$it\" is not a valid IP or IP:port."
        }
        QueryTypes.validate(queryTypes)?.let { errors["queryTypes"] = it }
        if (mtu !in 50..4096) errors["mtu"] = "MTU must be between 50 and 4096."
        if (mtuMin !in 50..220) errors["mtuMin"] = "Minimum MTU must be between 50 and 220."
        if (mtuMax !in 50..220) errors["mtuMax"] = "Maximum MTU must be between 50 and 220."
        if (mtuMin > mtuMax) errors["mtuMin"] = "Minimum MTU cannot be above maximum MTU."
        if (mtuMode !in setOf("auto", "fixed")) errors["mtuMode"] = "Choose auto or fixed MTU."
        if (parallel !in 1..6) errors["parallel"] = "Parallel poll workers must be 1-6."
        if (hedgeMs !in 0..5000) errors["hedgeMs"] = "Hedge delay must be 0-5000 ms."
        if (fec !in 0..16) errors["fec"] = "FEC group size must be 0-16 (0 = off)."
        if (keepaliveMs !in 2000..120_000)
            errors["keepaliveMs"] = "Keep-alive must be 2000-120000 ms."
        if (dnsTcp !in setOf("auto", "udp", "tcp", "doh", "dot", "on", "only", "off"))
            errors["dnsTcp"] = "Choose auto, udp, tcp, doh or dot."
        if (resolverMode !in setOf("mixed", "ir", "global", "custom"))
            errors["resolverMode"] = "Choose mixed, ir, global or custom resolvers."
        doh.firstOrNull { !it.startsWith("https://", true) }?.let {
            errors["doh"] = "DoH endpoints must start with https://"
        }
        if (resumeGraceMs !in 0..120_000)
            errors["resumeGraceMs"] = "Resume grace must be 0-120000 ms."
        if (queueKb !in 64..8192) errors["queueKb"] = "Send queue must be 64-8192 KB."
        if (tag != "tirexnet")
            errors["tag"] = "Config tag must be \"tirexnet\" or the engine will reject the profile."
        return errors
    }

    fun toValues(): LinkedHashMap<String, String> = linkedMapOf(
        "name" to name,
        "domain" to domain,
        "pubkey" to pubkey,
        "token" to token,
        "resolvers" to resolvers.joinToString("\n"),
        "queryTypes" to QueryTypes.serialize(queryTypes),
        "mtu" to mtu.toString(),
        "mtuMin" to mtuMin.toString(),
        "mtuMax" to mtuMax.toString(),
        "mtuMode" to mtuMode,
        "parallel" to parallel.toString(),
        "hedgeMs" to hedgeMs.toString(),
        "fec" to fec.toString(),
        "keepaliveMs" to keepaliveMs.toString(),
        "dnsTcp" to dnsTcp,
        "mode" to mode,
        "resolverMode" to resolverMode,
        "doh" to doh.joinToString("\n"),
        "dot" to dot.joinToString("\n"),
        "compression" to compression.toString(),
        "caseRandomize" to caseRandomize.toString(),
        "discovery" to discovery.toString(),
        "resumeGraceMs" to resumeGraceMs.toString(),
        "queueKb" to queueKb.toString(),
        "version" to version.toString(),
        "tag" to tag,
        "quota" to quota.toString(),
        "expiry" to expiry.toString()
    )

    companion object {
        private fun bool(v: String?, default: Boolean): Boolean = when (v?.trim()?.lowercase()) {
            "true", "on", "1", "yes" -> true
            "false", "off", "0", "no" -> false
            else -> default
        }

        fun fromValues(v: Map<String, String>): TirexNetDnsSettings =
            TirexNetDnsSettings(
                name = v["name"].orEmpty().ifBlank { "TirexNet DNS" },
                domain = v["domain"].orEmpty().trim().trim('.'),
                pubkey = v["pubkey"].orEmpty().trim(),
                token = v["token"].orEmpty().trim(),
                resolvers = v["resolvers"].orEmpty()
                    .split('\n', ',', ';').map { it.trim() }.filter { it.isNotEmpty() },
                queryTypes = QueryTypes.parse(v["queryTypes"].orEmpty())
                    .ifEmpty { QueryTypes.DEFAULT },
                mtu = v["mtu"]?.toIntOrNull() ?: 110,
                mtuMin = v["mtuMin"]?.toIntOrNull() ?: 70,
                mtuMax = v["mtuMax"]?.toIntOrNull() ?: 180,
                mtuMode = v["mtuMode"].orEmpty().ifBlank { "auto" },
                parallel = v["parallel"]?.toIntOrNull() ?: 2,
                hedgeMs = v["hedgeMs"]?.toIntOrNull() ?: 350,
                fec = v["fec"]?.toIntOrNull() ?: 4,
                keepaliveMs = v["keepaliveMs"]?.toLongOrNull() ?: 15_000,
                dnsTcp = v["dnsTcp"].orEmpty().ifBlank { "auto" },
                mode = v["mode"].orEmpty().ifBlank { "nin" },
                resolverMode = v["resolverMode"].orEmpty().ifBlank { "mixed" },
                doh = v["doh"]?.split('\n', ',', ';')?.map { it.trim() }
                    ?.filter { it.startsWith("https://", true) }
                    ?: listOf("https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"),
                dot = v["dot"]?.split('\n', ',', ';')?.map { it.trim() }
                    ?.filter { it.isNotEmpty() }
                    ?: listOf("dns.google:853", "one.one.one.one:853"),
                compression = bool(v["compression"], true),
                caseRandomize = bool(v["caseRandomize"], false),
                discovery = bool(v["discovery"], false),
                resumeGraceMs = v["resumeGraceMs"]?.toLongOrNull() ?: 20_000,
                queueKb = v["queueKb"]?.toIntOrNull() ?: 512,
                version = v["version"]?.toIntOrNull() ?: 1,
                tag = v["tag"].orEmpty().ifBlank { "tirexnet" },
                quota = v["quota"]?.toLongOrNull() ?: 0,
                expiry = v["expiry"]?.toLongOrNull() ?: 0
            )

        /**
         * Form fields for decoder + manual + settings. `kind` names match
         * FieldKind plus MULTI_CHOICE (toggle chips) used for queryTypes;
         * other multi-choice settings use the same renderer.
         */
        val fieldSpecs: List<WhiteDnsProfiles.FieldSpec> = listOf(
            WhiteDnsProfiles.FieldSpec("name", "Profile name", "Profile"),
            WhiteDnsProfiles.FieldSpec("domain", "Tunnel domain", "Server", required = true),
            WhiteDnsProfiles.FieldSpec("pubkey", "Server public key (pubkey)", "Server", "secret", required = true),
            WhiteDnsProfiles.FieldSpec("token", "User token", "Server", "secret", required = true),
            WhiteDnsProfiles.FieldSpec("resolvers", "DNS resolvers (one per line)", "DNS", "multiline", required = true),
            WhiteDnsProfiles.FieldSpec(
                "queryTypes", "Query types", "DNS", "multi_choice",
                choices = QueryTypes.ALL, required = true
            ),
            WhiteDnsProfiles.FieldSpec(
                "dnsTcp", "Transport", "DNS", "choice",
                choices = listOf("auto", "udp", "tcp", "doh", "dot", "on", "only", "off")
            ),
            WhiteDnsProfiles.FieldSpec(
                "resolverMode", "Resolver mode", "DNS", "choice",
                choices = listOf("mixed", "ir", "global", "custom")
            ),
            WhiteDnsProfiles.FieldSpec("doh", "DoH endpoints (one per line)", "DNS", "multiline"),
            WhiteDnsProfiles.FieldSpec("dot", "DoT endpoints (one per line)", "DNS", "multiline"),
            WhiteDnsProfiles.FieldSpec("mode", "Mode", "Engine"),
            WhiteDnsProfiles.FieldSpec("mtu", "MTU", "Engine", "number"),
            WhiteDnsProfiles.FieldSpec("mtuMin", "Adaptive MTU minimum", "Engine", "number"),
            WhiteDnsProfiles.FieldSpec("mtuMax", "Adaptive MTU maximum", "Engine", "number"),
            WhiteDnsProfiles.FieldSpec(
                "mtuMode", "MTU mode", "Engine", "choice",
                choices = listOf("auto", "fixed")
            ),
            WhiteDnsProfiles.FieldSpec("parallel", "Parallel poll workers (1-6)", "Engine", "number"),
            WhiteDnsProfiles.FieldSpec("hedgeMs", "Hedge delay (ms)", "Engine", "number"),
            WhiteDnsProfiles.FieldSpec("fec", "FEC group size (0 = off)", "Engine", "number"),
            WhiteDnsProfiles.FieldSpec("keepaliveMs", "Keep-alive (ms)", "Engine", "number"),
            WhiteDnsProfiles.FieldSpec(
                "compression", "Compression (TX2H)", "Engine", "choice",
                choices = listOf("true", "false")
            ),
            WhiteDnsProfiles.FieldSpec(
                "caseRandomize", "0x20 case randomization", "Engine", "choice",
                choices = listOf("false", "true")
            ),
            WhiteDnsProfiles.FieldSpec(
                "discovery", "Resolver discovery", "Engine", "choice",
                choices = listOf("false", "true")
            ),
            WhiteDnsProfiles.FieldSpec("resumeGraceMs", "Session resume grace (ms)", "Engine", "number"),
            WhiteDnsProfiles.FieldSpec("queueKb", "Send queue (KB)", "Engine", "number"),
            WhiteDnsProfiles.FieldSpec("version", "Config version (v)", "Profile format", "number"),
            WhiteDnsProfiles.FieldSpec("tag", "Config tag", "Profile format"),
            WhiteDnsProfiles.FieldSpec("quota", "Quota (bytes, 0 = unlimited)", "Account", "number"),
            WhiteDnsProfiles.FieldSpec("expiry", "Expiry (unix time, 0 = none)", "Account", "number")
        )
    }
}
