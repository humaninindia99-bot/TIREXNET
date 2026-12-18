package com.tirexnet.app.ui

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.DashPathEffect
import android.graphics.LinearGradient
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.RectF
import android.graphics.Shader
import android.graphics.Typeface
import android.os.SystemClock
import android.view.View
import android.view.animation.DecelerateInterpolator
import android.widget.LinearLayout
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

/** Flat solid surface with a hairline (the former "glass" card). */
open class GlassCard(
    ctx: Context,
    radius: Float = 20f,
    stroke: Int = Palette.stroke,
    pad: Int = 14
) : LinearLayout(ctx) {
    init {
        orientation = VERTICAL
        background = Palette.glass(ctx, radius, stroke)
        val q = ctx.dpi(pad)
        setPadding(q, q, q, q)
    }
}

/** Quiet shimmer placeholder shown while configurations load. Static when animations are off. */
class SkeletonView(ctx: Context, private val radiusDp: Float = 18f) : View(ctx) {
    private val base = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = Palette.bg1 }
    private val edge = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE; strokeWidth = ctx.dp(2f); color = Palette.strokeSoft
    }
    private val shine = Paint(Paint.ANTI_ALIAS_FLAG)
    private val m = Matrix()
    private var shader: LinearGradient? = null
    private val rect = RectF()
    private val inset = RectF()
    private var windowVisible = true
    private val still = Motion.reduced(ctx)

    override fun onSizeChanged(w: Int, h: Int, ow: Int, oh: Int) {
        val hi = Palette.withAlpha(Palette.ice, if (Palette.dark) 26 else 40)
        shader = LinearGradient(
            0f, 0f, w.toFloat(), 0f,
            intArrayOf(Color.TRANSPARENT, hi, Color.TRANSPARENT),
            floatArrayOf(0f, 0.5f, 1f), Shader.TileMode.CLAMP
        )
        shine.shader = shader
        rect.set(0f, 0f, w.toFloat(), h.toFloat())
        inset.set(rect); inset.inset(dpf(0.5f), dpf(0.5f))
    }

    override fun onDraw(c: Canvas) {
        val r = Palette.snapRadius(radiusDp).let { dpf(it) }
        c.drawRoundRect(inset, r, r, base)
        if (!still) {
            val phase = (SystemClock.uptimeMillis() % 1500L) / 1500f
            m.setTranslate(-width + phase * width * 2f, 0f)
            shader?.setLocalMatrix(m)
            c.drawRoundRect(inset, r, r, shine)
        }
        c.drawRoundRect(inset, r, r, edge)
        if (!still && isAttachedToWindow && windowVisible) postInvalidateDelayed(33)
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        windowVisible = visibility == VISIBLE
        if (windowVisible) invalidate()
    }
}

/** Empty-state illustration: dotted orbit around an outlined server tile. Static, costs nothing. */
class EmptyArt(ctx: Context) : View(ctx) {
    private val p = Paint(Paint.ANTI_ALIAS_FLAG)
    private val box = RectF()

    override fun onDraw(c: Canvas) {
        val cx = width / 2f; val cy = height / 2f; val r0 = min(width, height) / 2f
        p.style = Paint.Style.STROKE; p.strokeCap = Paint.Cap.ROUND
        // dotted orbits
        val radii = floatArrayOf(0.62f, 0.98f)
        for (i in radii.indices) {
            p.strokeWidth = dpf(1.2f)
            p.color = Palette.withAlpha(Palette.muted, 90 - i * 30)
            p.pathEffect = DashPathEffect(floatArrayOf(dpf(1.5f), dpf(7f)), 0f)
            c.drawCircle(cx, cy, r0 * radii[i], p)
        }
        p.pathEffect = null
        // satellite dots
        p.style = Paint.Style.FILL
        val dots = listOf(Pair(0.98f, 38.0), Pair(0.62f, 200.0), Pair(0.98f, 285.0))
        for ((i, d) in dots.withIndex()) {
            val a = Math.toRadians(d.second)
            p.color = if (i == 0) Palette.accent else Palette.dim
            c.drawCircle(cx + (cos(a) * r0 * d.first).toFloat(), cy + (sin(a) * r0 * d.first).toFloat(), dpf(if (i == 0) 4f else 3f), p)
        }
        // server tile
        val w = r0 * 0.62f; val h = r0 * 0.5f
        box.set(cx - w / 2f, cy - h / 2f, cx + w / 2f, cy + h / 2f)
        p.style = Paint.Style.FILL; p.color = Palette.bg1
        c.drawRoundRect(box, dpf(12f), dpf(12f), p)
        p.style = Paint.Style.STROKE; p.strokeWidth = dpf(1.6f); p.color = Palette.ice
        c.drawRoundRect(box, dpf(12f), dpf(12f), p)
        p.strokeWidth = dpf(1.4f); p.color = Palette.withAlpha(Palette.ice, 120)
        val y1 = cy - h * 0.12f; val y2 = cy + h * 0.2f
        c.drawLine(box.left + w * 0.18f, cy, box.right - w * 0.18f, cy, p)
        p.style = Paint.Style.FILL; p.color = Palette.accent
        c.drawCircle(box.left + w * 0.24f, y1 - h * 0.1f, dpf(2.4f), p)
        c.drawCircle(box.left + w * 0.24f, y2 + h * 0.02f, dpf(2.4f), p)
    }
}

/**
 * Circular usage meter: a tick ring (60 ticks, lit up to the used fraction) around a solid arc.
 * Flat accent; turns saffron past 70% and coral past 90%. The centre uses a monospace face.
 */
class UsageRing(ctx: Context) : View(ctx) {
    private val p = Paint(Paint.ANTI_ALIAS_FLAG)
    private val big = Paint(Paint.ANTI_ALIAS_FLAG).apply { textAlign = Paint.Align.CENTER; typeface = Fonts.face(ctx, 4) }
    private val small = Paint(Paint.ANTI_ALIAS_FLAG).apply { textAlign = Paint.Align.CENTER; typeface = Fonts.face(ctx, 1) }
    private val rect = RectF()
    private var shown = 0f
    private var hasFraction = false
    private var anim: ValueAnimator? = null
    private var center = "—"
    private var sub = ""

    fun update(fraction: Float?, centerText: String, subText: String) {
        center = centerText; sub = subText
        hasFraction = fraction != null
        val target = (fraction ?: 0f).coerceIn(0f, 1f)
        anim?.cancel()
        if (Motion.reduced(context)) { shown = target; invalidate(); return }
        anim = ValueAnimator.ofFloat(shown, target).apply {
            duration = 800
            interpolator = DecelerateInterpolator()
            addUpdateListener { shown = it.animatedValue as Float; invalidate() }
            start()
        }
        invalidate()
    }

    override fun onDraw(c: Canvas) {
        val cx = width / 2f; val cy = height / 2f
        val half = min(width, height) / 2f
        val tickOuter = half - dpf(2f)
        val tickInner = tickOuter - dpf(7f)
        val lit = if (hasFraction) shown else 0f
        val tone = when {
            lit >= 0.9f -> Palette.red
            lit >= 0.7f -> Palette.amber
            else -> Palette.accent
        }
        // tick ring
        p.style = Paint.Style.STROKE; p.strokeCap = Paint.Cap.ROUND; p.strokeWidth = dpf(1.8f)
        for (i in 0 until 60) {
            val a = Math.toRadians(i * 6.0 - 90.0)
            val on = hasFraction && (i + 0.5f) / 60f <= lit
            p.color = if (on) tone else Palette.strokeSoft
            c.drawLine(
                cx + (cos(a) * tickInner).toFloat(), cy + (sin(a) * tickInner).toFloat(),
                cx + (cos(a) * tickOuter).toFloat(), cy + (sin(a) * tickOuter).toFloat(), p
            )
        }
        // arc
        val w = dpf(9f)
        val r = tickInner - dpf(12f) - w / 2f
        rect.set(cx - r, cy - r, cx + r, cy + r)
        p.strokeWidth = w
        p.color = Palette.bg2
        c.drawCircle(cx, cy, r, p)
        if (hasFraction && shown > 0.004f) {
            p.color = tone
            c.drawArc(rect, -90f, 360f * shown, false, p)
        }
        big.color = Palette.text; big.textSize = dpf(24f)
        c.drawText(center, cx, cy + dpf(6f), big)
        small.color = Palette.muted; small.textSize = dpf(10.5f)
        c.drawText(sub, cx, cy + dpf(26f), small)
    }

    override fun onDetachedFromWindow() { anim?.cancel(); super.onDetachedFromWindow() }
}

/** Slim flat progress bar (saffron past 70%, coral past 90%). */
class LinearMeter(ctx: Context) : View(ctx) {
    private val p = Paint(Paint.ANTI_ALIAS_FLAG)
    private val rect = RectF()
    private var shown = 0f
    private var anim: ValueAnimator? = null

    fun set(fraction: Float) {
        val target = fraction.coerceIn(0f, 1f)
        anim?.cancel()
        if (Motion.reduced(context)) { shown = target; invalidate(); return }
        anim = ValueAnimator.ofFloat(shown, target).apply {
            duration = 700
            interpolator = DecelerateInterpolator()
            addUpdateListener { shown = it.animatedValue as Float; invalidate() }
            start()
        }
    }

    override fun onDraw(c: Canvas) {
        val r = height / 2f
        p.style = Paint.Style.FILL; p.color = Palette.bg2
        rect.set(0f, 0f, width.toFloat(), height.toFloat())
        c.drawRoundRect(rect, r, r, p)
        if (shown > 0.004f) {
            p.color = when { shown >= 0.9f -> Palette.red; shown >= 0.7f -> Palette.amber; else -> Palette.accent }
            rect.set(0f, 0f, (width * shown).coerceAtLeast(height.toFloat()), height.toFloat())
            c.drawRoundRect(rect, r, r, p)
        }
    }

    override fun onDetachedFromWindow() { anim?.cancel(); super.onDetachedFromWindow() }
}
