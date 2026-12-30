package com.tirexnet.app.ui

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.os.SystemClock
import android.view.MotionEvent
import android.view.View
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

enum class OrbState { DISCONNECTED, CONNECTING, CONNECTED, DISCONNECTING, FAILED, PERMISSION }

/**
 * The "signal dial": a solid power disc inside a ring of 72 ticks.
 *  - Disconnected: quiet outlined disc, dim ticks (fully static, zero redraws).
 *  - Connecting / disconnecting: saffron tick sweep rotates around the dial.
 *  - Connected: disc fills with the accent, every tick is lit, two sonar rings expand outward.
 *  - Failed: coral ticks + outline. Permission: saffron outline.
 * No gradients, glows or blurs. Honours the system "remove animations" setting.
 */
class ConnectOrb(ctx: Context) : View(ctx) {
    var onToggle: (() -> Unit)? = null

    var state: OrbState = OrbState.DISCONNECTED
        set(value) {
            if (field == value) return
            field = value
            contentDescription = describe(value)
            invalidate()
        }

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val oval = RectF()
    private var pressScale = 1f
    private var pressAnimator: ValueAnimator? = null
    private var visibleOnWindow = true
    private val still = Motion.reduced(ctx)

    init {
        contentDescription = describe(state)
        isFocusable = true
    }

    private fun describe(s: OrbState) = when (s) {
        OrbState.CONNECTED -> "Connection is on. Double tap to disconnect."
        OrbState.CONNECTING -> "Connecting"
        OrbState.DISCONNECTING -> "Disconnecting"
        OrbState.FAILED -> "Connection failed. Double tap to try again."
        OrbState.PERMISSION -> "VPN permission needed. Double tap to continue."
        OrbState.DISCONNECTED -> "Connection is off. Double tap to connect."
    }

    private fun tone(): Int = when (state) {
        OrbState.CONNECTED -> Palette.accent
        OrbState.CONNECTING, OrbState.DISCONNECTING, OrbState.PERMISSION -> Palette.amber
        OrbState.FAILED -> Palette.red
        OrbState.DISCONNECTED -> Palette.dim
    }

    private fun animating() = !still && (state == OrbState.CONNECTED || state == OrbState.CONNECTING || state == OrbState.DISCONNECTING)

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val side = min(width, height).toFloat()
        if (side <= 0f) return
        val cx = width / 2f
        val cy = height / 2f
        val t = SystemClock.uptimeMillis()
        val tone = tone()
        val ticks = 72
        val outer = side * 0.49f
        val inner = outer - dpf(9f)
        val discR = side * 0.29f * pressScale

        // ── tick ring ──
        paint.style = Paint.Style.STROKE
        paint.strokeCap = Paint.Cap.ROUND
        paint.strokeWidth = dpf(2f)
        val sweepHead = ((t % 2400L) / 2400f) * ticks
        for (i in 0 until ticks) {
            val a = Math.toRadians(i * (360.0 / ticks) - 90.0)
            val lit: Boolean
            var alpha = 255
            when (state) {
                OrbState.CONNECTED -> { lit = true; alpha = 255 }
                OrbState.CONNECTING, OrbState.DISCONNECTING -> {
                    val d = ((sweepHead - i) % ticks + ticks) % ticks
                    lit = d < 18f
                    alpha = if (lit) (255 - (d / 18f * 215f)).toInt() else 255
                }
                OrbState.FAILED -> { lit = true; alpha = 200 }
                else -> lit = false
            }
            paint.color = if (lit) Palette.withAlpha(tone, alpha) else Palette.strokeSoft
            val r2 = if (lit) outer else outer - dpf(2f)
            canvas.drawLine(
                cx + (cos(a) * inner).toFloat(), cy + (sin(a) * inner).toFloat(),
                cx + (cos(a) * r2).toFloat(), cy + (sin(a) * r2).toFloat(), paint
            )
        }

        // ── sonar rings (connected only) ──
        if (state == OrbState.CONNECTED && !still) {
            paint.strokeWidth = dpf(1.5f)
            for (k in 0..1) {
                val ph = (((t % 3600L) / 3600f) + k * 0.5f) % 1f
                val rr = discR + (inner - dpf(6f) - discR) * ph
                paint.color = Palette.withAlpha(Palette.accent, ((1f - ph) * 120f).toInt())
                canvas.drawCircle(cx, cy, rr, paint)
            }
        }

        // ── disc ──
        paint.style = Paint.Style.FILL
        paint.color = if (state == OrbState.CONNECTED) Palette.accent else Palette.bg1
        canvas.drawCircle(cx, cy, discR, paint)
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dpf(1.5f)
        paint.color = if (state == OrbState.CONNECTED) Palette.accent else if (state == OrbState.DISCONNECTED) Palette.strokeInk else tone
        canvas.drawCircle(cx, cy, discR, paint)

        // ── power glyph ──
        canvas.save()
        canvas.translate(cx, cy)
        val gs = discR * 0.86f
        paint.color = when (state) {
            OrbState.CONNECTED -> Palette.onPrimary
            OrbState.DISCONNECTED -> Palette.text
            else -> tone
        }
        Icons.draw(canvas, Icon.POWER, gs, paint)
        canvas.restore()

        paint.style = Paint.Style.FILL
        if (animating() && isAttachedToWindow && visibleOnWindow) postInvalidateOnAnimation()
    }

    private fun animatePress(target: Float) {
        pressAnimator?.cancel()
        if (still) { pressScale = target; invalidate(); return }
        pressAnimator = ValueAnimator.ofFloat(pressScale, target).apply {
            duration = 150L
            addUpdateListener { pressScale = it.animatedValue as Float; invalidate() }
            start()
        }
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        val radius = min(width, height) * 0.46f
        val dx = event.x - width / 2f
        val dy = event.y - height / 2f
        val inside = dx * dx + dy * dy <= radius * radius
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                if (!inside) return false
                parent?.requestDisallowInterceptTouchEvent(true)
                animatePress(0.96f)
                return true
            }
            MotionEvent.ACTION_MOVE -> return true
            MotionEvent.ACTION_UP -> {
                parent?.requestDisallowInterceptTouchEvent(false)
                animatePress(1f)
                if (inside) performClick()
                return true
            }
            MotionEvent.ACTION_CANCEL -> {
                parent?.requestDisallowInterceptTouchEvent(false)
                animatePress(1f)
                return true
            }
        }
        return super.onTouchEvent(event)
    }

    override fun performClick(): Boolean {
        super.performClick()
        onToggle?.invoke()
        return true
    }

    override fun onWindowVisibilityChanged(visibility: Int) {
        super.onWindowVisibilityChanged(visibility)
        visibleOnWindow = visibility == VISIBLE
        if (visibleOnWindow) invalidate()
    }

    override fun onDetachedFromWindow() {
        pressAnimator?.cancel()
        super.onDetachedFromWindow()
    }
}
