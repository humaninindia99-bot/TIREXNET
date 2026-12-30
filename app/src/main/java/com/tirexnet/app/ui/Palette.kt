package com.tirexnet.app.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.provider.Settings
import android.view.MotionEvent
import android.view.View
import android.widget.TextView

/**
 * TIREXNET design tokens — "Paper & Burgundy" retro console (DS v4).
 * Full specification: design/DESIGN.md.
 *
 * Identity (retro console, after the HRMP reference)
 *  - Paper: warm grey page (#CBCCC6) with lighter panels, 2dp near-black borders, 3-8dp corners.
 *  - Burgundy (#8E2554) is the single action colour: primary buttons, selection, live state.
 *  - Olive panels (#A9AF7C) hold information such as logs and notes; labels are monospace caps.
 *  - Flat only: no glass, glow, blur or gradients. A dark "terminal" variant mirrors every token.
 *
 * Every screen reads these tokens at build time, so changing this file restyles the whole app.
 * Legacy names (cyan, blue, mint, amber, red, violet, ice, glass…) are kept as aliases so existing
 * call sites keep compiling; their VALUES are the new identity.
 */
object Palette {
    /** Switch between the dark ("terminal") and light ("paper") variants. */
    @Volatile var dark: Boolean = false

    private fun pick(d: Int, l: Int) = if (dark) d else l

    // ───────────────────────── Canvas & surfaces ─────────────────────────
    /** Page. Paper #CBCCC6 · Terminal #1E1F1C. */
    val bg0 get() = pick(Color.rgb(30, 31, 28), Color.rgb(203, 204, 198))
    /** Panel / card. Paper #DEDED9 · Terminal #2A2B27. */
    val bg1 get() = pick(Color.rgb(42, 43, 39), Color.rgb(222, 222, 217))
    /** Inset / pressed / track. Paper #BDBEB8 · Terminal #363733. */
    val bg2 get() = pick(Color.rgb(54, 55, 51), Color.rgb(189, 190, 184))

    val bg0Light get() = Color.rgb(203, 204, 198)
    val bg1Light get() = Color.rgb(222, 222, 217)

    // ───────────────────────── Brand ─────────────────────────
    /** Burgundy #8E2554 (paper) · Rose #D8568C (terminal). Primary action, selection, live state. */
    val accent get() = pick(Color.rgb(216, 86, 140), Color.rgb(142, 37, 84))
    /** Pressed burgundy. */
    val accentDeep get() = pick(Color.rgb(184, 62, 114), Color.rgb(111, 24, 64))
    val mesh get() = accent
    /** Ink for icons on panels. Paper #2A2B28 · Terminal #E3E4DC. */
    val ice get() = pick(Color.rgb(227, 228, 220), Color.rgb(42, 43, 40))
    /** Olive text / secondary hue. Paper #56661F · Terminal #B5C26A. */
    val violet get() = pick(Color.rgb(181, 194, 106), Color.rgb(86, 102, 31))
    /** Olive panel surface (info boxes, logs). Paper #A9AF7C · Terminal #444A27. */
    val olive get() = pick(Color.rgb(68, 74, 39), Color.rgb(169, 175, 124))

    val cyan get() = accent
    val blue get() = accentDeep

    // ───────────────────────── Status ─────────────────────────
    /** Connected / success. Paper #2F7D32 · Terminal #7FD18A. */
    val mint get() = pick(Color.rgb(127, 209, 138), Color.rgb(47, 125, 50))
    /** Warning / in progress. Paper #A66A00 · Terminal #FFB547. */
    val amber get() = pick(Color.rgb(255, 181, 71), Color.rgb(166, 106, 0))
    /** Error. Paper #B3261E · Terminal #FF7A6B. */
    val red get() = pick(Color.rgb(255, 122, 107), Color.rgb(179, 38, 30))
    val success get() = mint
    val warning get() = amber
    val error get() = red

    // ───────────────────────── Text ─────────────────────────
    val text get() = pick(Color.rgb(232, 232, 226), Color.rgb(26, 26, 26))
    val textLight get() = Color.rgb(26, 26, 26)
    val muted get() = pick(Color.rgb(179, 181, 172), Color.rgb(64, 65, 61))
    val mutedLight get() = Color.rgb(64, 65, 61)
    val dim get() = pick(Color.rgb(135, 137, 128), Color.rgb(98, 99, 94))
    val dimLight get() = Color.rgb(98, 99, 94)

    // ───────────────────────── Lines & fields ─────────────────────────
    /** Heavy 2dp border used on panels, buttons and inputs. Paper #2E2F2C · Terminal #6A6B63. */
    val stroke get() = pick(Color.rgb(106, 107, 99), Color.rgb(46, 47, 44))
    val strokeInk get() = stroke
    /** Quiet divider / inactive tick. Paper #9C9D96 · Terminal #4A4B45. */
    val strokeSoft get() = pick(Color.rgb(74, 75, 69), Color.rgb(156, 157, 150))
    val strokeActive get() = accent
    /** Input fill. Paper #A7A9A4 · Terminal #161714. */
    val fieldFill get() = pick(Color.rgb(22, 23, 20), Color.rgb(167, 169, 164))
    /** Text on [accent] fills. */
    val onPrimary get() = pick(Color.rgb(20, 20, 18), Color.WHITE)

    val glassTop get() = bg1
    val glassBottom get() = bg1

    // ───────────────────────── Geometry ─────────────────────────
    /** Radius scale (dp): 3 · 4 · 5 · 6 · 8. Callers pass any value; it snaps to the scale. */
    fun snapRadius(dp: Float): Float = when {
        dp <= 10f -> 3f
        dp <= 15f -> 4f
        dp <= 19f -> 5f
        dp <= 26f -> 6f
        dp <= 32f -> 8f
        else -> 6f // former "pill" requests become squared 6dp boxes
    }

    /**
     * Flat solid surface with a hairline. [top]/[bottom] differing gives a very soft tint
     * (used for selected / semantic states), identical gives a pure flat fill.
     */
    fun glass(
        ctx: Context,
        radiusDp: Float,
        strokeColor: Int = stroke,
        top: Int = glassTop,
        bottom: Int = glassBottom
    ): GradientDrawable {
        val density = ctx.resources.displayMetrics.density
        val d = if (top == bottom) GradientDrawable() else GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM, intArrayOf(top, bottom))
        return d.apply {
            if (top == bottom) setColor(top)
            cornerRadius = snapRadius(radiusDp) * density
            setStroke((2f * density).toInt().coerceAtLeast(2), strokeColor)
        }
    }

    /** Solid accent fill (primary buttons, selected chips). */
    fun accentFill(ctx: Context, radiusDp: Float): GradientDrawable =
        GradientDrawable().apply {
            setColor(accent)
            cornerRadius = snapRadius(radiusDp) * ctx.resources.displayMetrics.density
            setStroke((2f * ctx.resources.displayMetrics.density).toInt().coerceAtLeast(2), stroke)
        }

    /** Dashed outline tile (add / drop targets). */
    fun dashed(ctx: Context, radiusDp: Float, color: Int = stroke): GradientDrawable {
        val d = ctx.resources.displayMetrics.density
        return GradientDrawable().apply {
            setColor(Color.TRANSPARENT)
            cornerRadius = snapRadius(radiusDp) * d
            setStroke((2f * d).toInt().coerceAtLeast(2), color, 6f * d, 4f * d)
        }
    }

    fun withAlpha(color: Int, a: Int): Int =
        Color.argb(a.coerceIn(0, 255), Color.red(color), Color.green(color), Color.blue(color))

    fun lerp(a: Int, b: Int, t: Float): Int {
        fun m(x: Int, y: Int) = (x + (y - x) * t).toInt()
        return Color.argb(
            m(Color.alpha(a), Color.alpha(b)), m(Color.red(a), Color.red(b)),
            m(Color.green(a), Color.green(b)), m(Color.blue(a), Color.blue(b))
        )
    }
}

fun Context.dp(v: Float): Float = v * resources.displayMetrics.density
fun Context.dpi(v: Int): Int = (v * resources.displayMetrics.density + 0.5f).toInt()
fun View.dpf(v: Float): Float = context.dp(v)

/** Honours the system "remove animations" switch / animator scale 0. */
object Motion {
    fun reduced(ctx: Context): Boolean = runCatching {
        Settings.Global.getFloat(ctx.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) == 0f
    }.getOrDefault(false)
}

/**
 * Typography. If the optional Vazirmatn font files were bundled (res/font/vazirmatn_*.ttf)
 * they are used for every weight, which gives correct Persian + Latin rendering; otherwise the
 * platform families are used. Lookup is by name so the project still builds without the files.
 */
object Fonts {
    private val cache = HashMap<String, Typeface>()
    private val missing = HashSet<String>()

    private fun bundled(ctx: Context, name: String): Typeface? {
        cache[name]?.let { return it }
        if (name in missing) return null
        val tf = runCatching {
            val id = ctx.resources.getIdentifier(name, "font", ctx.packageName)
            if (id != 0) ctx.resources.getFont(id) else null
        }.getOrNull()
        if (tf == null) missing.add(name) else cache[name] = tf
        return tf
    }

    /** weight: 0 regular · 1 medium · 2 bold · 3 light/display · 4 monospace */
    fun face(ctx: Context, weight: Int): Typeface = when (weight) {
        1 -> bundled(ctx, "vazirmatn_medium") ?: Typeface.create("sans-serif-medium", Typeface.NORMAL)
        2 -> bundled(ctx, "vazirmatn_bold") ?: Typeface.create("sans-serif", Typeface.BOLD)
        3 -> bundled(ctx, "vazirmatn_bold") ?: Typeface.create("sans-serif-medium", Typeface.BOLD)
        4 -> Typeface.create("monospace", Typeface.BOLD)
        else -> bundled(ctx, "vazirmatn_regular") ?: Typeface.DEFAULT
    }
}

/** Tiny press-scale feedback. Never consumes the touch, so clicks keep working. */
@Suppress("ClickableViewAccessibility")
fun View.pressable(scale: Float = 0.96f) {
    setOnTouchListener { v, e ->
        if (!Motion.reduced(v.context)) when (e.actionMasked) {
            MotionEvent.ACTION_DOWN -> v.animate().scaleX(scale).scaleY(scale).setDuration(90).start()
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL ->
                v.animate().scaleX(1f).scaleY(1f).setDuration(160).start()
        }
        false
    }
}

/** weight: 0 regular, 1 medium, 2 bold, 3 light (display), 4 monospace */
fun Context.tv(value: CharSequence, sp: Float, color: Int, weight: Int = 0): TextView = TextView(this).apply {
    text = value
    textSize = sp
    setTextColor(color)
    includeFontPadding = false
    typeface = Fonts.face(context, weight)
}
