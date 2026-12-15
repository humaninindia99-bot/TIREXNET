package com.tirexnet.app.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.MotionEvent
import android.view.View
import android.widget.TextView

/**
 * TIREXNET design tokens (DS v2) — see design/DESIGN.md. Vercel-inspired
 * system mapped onto dark tunnel surfaces: deepened near-black navy,
 * unified #0070F3 primary ramp, mesh accents reserved for orb/badges,
 * AA text/muted/dim in both themes. Windows mirrors these exact values
 * under the same keys in App.xaml. Changing this object restyles every
 * screen (home/connect, servers, stats, profile/settings, login), which
 * all read Palette instead of hardcoding colors.
 */
object Palette {
    @Volatile var dark: Boolean = true

    private fun pick(d: Int, l: Int) = if (dark) d else l

    val bg0 get() = pick(Color.rgb(5, 7, 13), Color.rgb(255, 255, 255))
    val bg1 get() = pick(Color.rgb(10, 15, 26), Color.rgb(250, 250, 250))
    val bg2 get() = pick(Color.rgb(17, 24, 39), Color.rgb(240, 242, 245))

    // Primary action and interactive accents.
    val cyan get() = pick(Color.rgb(56, 189, 248), Color.rgb(0, 112, 243))
    val ice get() = pick(Color.rgb(125, 211, 252), Color.rgb(7, 97, 209))
    val blue get() = pick(Color.rgb(0, 112, 243), Color.rgb(0, 112, 243))
    val violet get() = pick(Color.rgb(121, 40, 202), Color.rgb(121, 40, 202))

    // Connection/status colors.
    val mint get() = pick(Color.rgb(52, 202, 151), Color.rgb(22, 158, 111))
    val amber get() = pick(Color.rgb(245, 166, 35), Color.rgb(171, 87, 10))
    val red get() = pick(Color.rgb(238, 90, 106), Color.rgb(197, 0, 0))

    val text get() = pick(Color.rgb(242, 245, 250), Color.rgb(23, 23, 23))
    val muted get() = pick(Color.rgb(168, 179, 199), Color.rgb(77, 77, 77))
    val dim get() = pick(Color.rgb(138, 153, 181), Color.rgb(102, 102, 102))

    val glassTop get() = pick(Color.argb(48, 0, 144, 255), Color.argb(246, 255, 255, 255))
    val glassBottom get() = pick(Color.argb(24, 10, 20, 40), Color.argb(220, 240, 243, 248))
    val stroke get() = pick(Color.argb(76, 120, 150, 190), Color.argb(94, 160, 170, 190))
    val strokeActive get() = pick(Color.argb(220, 0, 144, 255), Color.argb(225, 0, 112, 243))
    val fieldFill get() = pick(Color.argb(92, 3, 6, 12), Color.argb(255, 255, 255, 255))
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
