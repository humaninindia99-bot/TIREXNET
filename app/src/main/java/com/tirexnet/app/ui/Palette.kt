package com.tirexnet.app.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.MotionEvent
import android.view.View
import android.widget.TextView

/**
 * TIREXNET burgundy/pink + olive/cream palette, reconstructed from the
 * owner's installed-app video: black-olive dark surfaces, cream/sage light
 * surfaces, flat bordered cards, burgundy (#8E1F47) / pink (#D94F7A)
 * primary actions and an olive connected state. Centralized so changing it
 * never leaves individual screens with old colors.
 */
object Palette {
    @Volatile var dark: Boolean = true

    private fun pick(d: Int, l: Int) = if (dark) d else l

    val bg0 get() = pick(Color.rgb(25, 27, 22), Color.rgb(238, 239, 230))
    val bg1 get() = pick(Color.rgb(28, 30, 25), Color.rgb(230, 231, 218))
    val bg2 get() = pick(Color.rgb(41, 44, 36), Color.rgb(218, 220, 203))

    // Primary action and interactive accents.
    val cyan get() = pick(Color.rgb(217, 79, 122), Color.rgb(142, 31, 71))
    val ice get() = pick(Color.rgb(240, 166, 190), Color.rgb(176, 62, 102))
    val blue get() = pick(Color.rgb(142, 31, 71), Color.rgb(122, 24, 60))
    val violet get() = pick(Color.rgb(168, 92, 122), Color.rgb(146, 74, 104))

    // Connection/status colors.
    val mint get() = pick(Color.rgb(163, 190, 110), Color.rgb(96, 128, 58))
    val amber get() = pick(Color.rgb(245, 158, 46), Color.rgb(201, 110, 18))
    val red get() = pick(Color.rgb(240, 110, 140), Color.rgb(190, 45, 82))

    val text get() = pick(Color.rgb(245, 240, 226), Color.rgb(38, 40, 31))
    val muted get() = pick(Color.rgb(196, 196, 178), Color.rgb(96, 98, 82))
    val dim get() = pick(Color.rgb(145, 147, 130), Color.rgb(128, 130, 112))

    val glassTop get() = pick(Color.rgb(41, 44, 36), Color.rgb(248, 246, 238))
    val glassBottom get() = pick(Color.rgb(35, 38, 31), Color.rgb(240, 238, 226))
    val stroke get() = pick(Color.argb(150, 190, 190, 168), Color.argb(150, 110, 112, 94))
    val strokeActive get() = pick(Color.argb(235, 217, 79, 122), Color.argb(235, 142, 31, 71))
    val fieldFill get() = pick(Color.rgb(22, 24, 19), Color.rgb(252, 250, 244))
    val onPrimary get() = Color.WHITE

    fun glass(
        ctx: Context,
        radiusDp: Float,
        strokeColor: Int = stroke,
        top: Int = glassTop,
        bottom: Int = glassBottom
    ): GradientDrawable {
        val density = ctx.resources.displayMetrics.density
        return GradientDrawable().apply {
            setColor(top)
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
