package com.tirexnet.app.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.MotionEvent
import android.view.View
import android.widget.TextView

/**
 * TIREXNET design tokens — Redesign Edition (DS v2, enhanced).
 * See design/DESIGN.md for the full design system.
 * 
 * Core principle: deep navy canvas, #0070F3 primary, mesh cyan reserved
 * for decorative orb/badge glows only. AA text/muted/dim in both themes.
 * Windows App.xaml mirrors these exact values under the same keys.
 * Changing this object restyles every screen (home/connect, servers,
 * stats, profile/settings, login), which all read Palette instead of
 * hardcoding colors.
 *
 * Light-android values are the complementary light-theme entries; Windows
 * stays dark‑only so the design is tuned for tunnel‑client usability.
 */
object Palette {
    /** Switch between dark and light theme (Android only). */
    @Volatile var dark: Boolean = true

    /** Picks the dark or light value according to [dark]. */
    private fun pick(d: Int, l: Int) = if (dark) d else l

    /** ===== Canvas / Surface ===== */

    /** Dark: #05070D — near-black navy for low‑light comfort. */
    val bg0 get() = pick(Color.rgb(5, 7, 13), Color.rgb(255, 255, 255))

    /** Dark: #0A0F1A — secondary surfaces, panels, card backgrounds. */
    val bg1 get() = pick(Color.rgb(10, 15, 26), Color.rgb(249, 249, 249))

    /** Dark: #111827 — elevated cards, modals, dialog backgrounds. */
    val bg2 get() = pick(Color.rgb(17, 24, 39), Color.rgb(240, 242, 245))

    /** Light: #F8F9FA — primary surface, replaces bg0 in light theme. */
    val bg0Light get() = Color.rgb(248, 249, 250)

    /** Light: #E9EDEF — secondary surfaces in light theme. */
    val bg1Light get() = Color.rgb(233, 237, 239)

    /** ===== Primary Accent Ramp ===== */

    /** Brand primary: #0070F3 — buttons, active states, highlights. */
    val accent get() = pick(Color.rgb(0, 112, 243), Color.rgb(0, 112, 243))

    /** Mesh cyan: #38BDF8 — reserved for decorative orb/badge glows ONLY.
     *  Do NOT use as a general UI accent color. */
    val mesh get() = pick(Color.rgb(56, 189, 248), Color.rgb(0, 223, 216))

    /** Ice accent: #7DD3FC — subtle highlights, hover states. */
    val ice get() = pick(Color.rgb(125, 211, 252), Color.rgb(108, 139, 213))

    /** Violet accent: #7928CA — secondary actions, links, error/warning. */
    val violet get() = pick(Color.rgb(121, 40, 202), Color.rgb(167, 139, 250))

    // Compatibility aliases: pre-redesign names still referenced across Kit/Widgets/screens.
    val cyan get() = pick(Color.rgb(56, 189, 248), Color.rgb(0, 112, 243))
    val blue get() = pick(Color.rgb(0, 112, 243), Color.rgb(0, 112, 243))
    val mint get() = pick(Color.rgb(52, 202, 151), Color.rgb(22, 158, 111))
    val amber get() = pick(Color.rgb(245, 166, 35), Color.rgb(171, 87, 10))
    val red get() = pick(Color.rgb(238, 90, 106), Color.rgb(197, 0, 0))

    /** ===== Status / Action Colors ===== */

    /** Success: #34CA97 — confirmations, successful operations. */
    val success get() = pick(Color.rgb(52, 202, 151), Color.rgb(33, 186, 69))

    /** Warning: #F5A623 — warnings, caution notices. */
    val warning get() = pick(Color.rgb(245, 166, 35), Color.rgb(242, 201, 76))

    /** Error: #EE5A6A — error states, destructive actions. */
    val error get() = pick(Color.rgb(238, 90, 106), Color.rgb(234, 91, 60))

    /** ===== Text Colors ===== */

    /** Primary body text: #F2F5FA — dark, primary on bg0. */
    val text get() = pick(Color.rgb(242, 245, 250), Color.rgb(23, 23, 23))

    /** Light: #171717 — primary on bg0Light. */
    val textLight get() = Color.rgb(23, 23, 23)

    /** Secondary text, placeholders, disabled states: #A8B3C7. */
    val muted get() = pick(Color.rgb(168, 179, 199), Color.rgb(77, 77, 77))

    /** Light: #4D4D4D. */
    val mutedLight get() = Color.rgb(77, 77, 77)

    /** Subtle dividers, inactive elements: #8A99B5. */
    val dim get() = pick(Color.rgb(138, 153, 181), Color.rgb(102, 102, 102))

    /** Light: #666666. */
    val dimLight get() = Color.rgb(102, 102, 102)

    /** ===== Glass Morphism ===== */

    /** Glass top‑left color: 48% cyan at 50% opacity over dark, 50% white at full over light. */
    val glassTop get() = pick(Color.argb(48, 0, 144, 255), Color.argb(246, 255, 255, 255))

    /** Glass bottom‑right color: 24% navy at 30% opacity over dark, 20% charcoal at full over light. */
    val glassBottom get() = pick(Color.argb(24, 10, 20, 40), Color.argb(20, 30, 30, 35))

    /** Stroke: #7896BE @30% dark, #A0A0A0 light. */
    val stroke get() = pick(Color.argb(76, 120, 150, 190), Color.argb(255, 160, 160, 160))

    /** Stroke active (focus): #DC0090FF dark, #0090FF light. */
    val strokeActive get() = pick(Color.argb(220, 0, 144, 255), Color.argb(225, 0, 112, 243))

    /** Field fill (input background): #5C03060C dark, #FFFFFF light. */
    val fieldFill get() = pick(Color.argb(92, 3, 6, 12), Color.argb(255, 255, 255, 255))

    /** on-primary text: #FFFFFF on primary buttons. */
    val onPrimary get() = Color.WHITE

    fun glass(
        ctx: Context,
        radiusDp: Float,
        strokeColor: Int = stroke,
        top: Int = glassTop,
        bottom: Int = glassBottom
    ): GradientDrawable {
        val density = ctx.resources.displayMetrics.density
        return GradientDrawable(GradientDrawable.Orientation.TL_BR, intArrayOf(top, bottom)).apply {
            cornerRadius = radiusDp * density
            setStroke(density.toInt().coerceAtLeast(1), strokeColor)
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

/** Tiny press-scale feedback. Never consumes the touch, so clicks keep working. */
@Suppress("ClickableViewAccessibility")
fun View.pressable(scale: Float = 0.96f) {
    setOnTouchListener { v, e ->
        when (e.actionMasked) {
            MotionEvent.ACTION_DOWN -> v.animate().scaleX(scale).scaleY(scale).setDuration(90).start()
            MotionEvent.ACTION_UP, MotionEvent.ACTION_CANCEL ->
                v.animate().scaleX(1f).scaleY(1f).setDuration(160).start()
        }
        false
    }
}

/** weight: 0 regular, 1 medium, 2 bold, 3 light, 4 monospace */
fun Context.tv(value: CharSequence, sp: Float, color: Int, weight: Int = 0): TextView = TextView(this).apply {
    text = value
    textSize = sp
    setTextColor(color)
    includeFontPadding = false
    typeface = when (weight) {
        1 -> Typeface.create("sans-serif-medium", Typeface.NORMAL)
        2 -> Typeface.create("sans-serif", Typeface.BOLD)
        3 -> Typeface.create("sans-serif-light", Typeface.NORMAL)
        4 -> Typeface.MONOSPACE
        else -> Typeface.DEFAULT
    }
}
