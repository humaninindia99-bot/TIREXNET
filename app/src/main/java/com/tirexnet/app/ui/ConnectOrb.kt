package com.tirexnet.app.ui

import android.animation.ValueAnimator
import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.RectF
import android.view.MotionEvent
import android.view.View
import android.view.animation.DecelerateInterpolator
import kotlin.math.min
import kotlin.math.sin

enum class OrbState { DISCONNECTED, CONNECTING, CONNECTED, DISCONNECTING, FAILED, PERMISSION }

/** Flat burgundy power ring with tick marks, reconstructed from the owner video. */
class ConnectOrb(ctx: Context) : View(ctx) {
    var onToggle: (() -> Unit)? = null

    var state: OrbState = OrbState.DISCONNECTED
        set(value) {
            if (field == value) return
            field = value
            invalidate()
        }

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)
    private val oval = RectF()
    private var pressScale = 1f
    private var pressAnimator: ValueAnimator? = null
    private var pulseAnimator: ValueAnimator? = null
    private var pulse = 0f
    private var visibleOnWindow = true

    init {
        contentDescription = "Connection status"
        isFocusable = true
        pulseAnimator = ValueAnimator.ofFloat(0f, 1f).apply {
            duration = 5200L
            repeatCount = ValueAnimator.INFINITE
            interpolator = DecelerateInterpolator()
            addUpdateListener { pulse = it.animatedValue as Float; invalidate() }
            start()
        }
    }

    private fun ringColor(): Int = when (state) {
        OrbState.CONNECTED -> Palette.mint
        OrbState.CONNECTING, OrbState.DISCONNECTING -> Palette.amber
        OrbState.FAILED, OrbState.PERMISSION -> Palette.red
        OrbState.DISCONNECTED -> Palette.cyan
    }

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val side = min(width, height).toFloat()
        if (side <= 0f) return
        val radius = side * 0.405f * pressScale
        val cx = width / 2f
        val cy = height / 2f
        val breathe = 1f + 0.012f * sin(pulse * Math.PI * 2.0).toFloat()
        val accent = ringColor()

        canvas.save()
        canvas.translate(cx, cy)
        canvas.scale(breathe, breathe)

        // Tick marks around the ring, as in the owner's app.
        paint.shader = null
        paint.style = Paint.Style.STROKE
        paint.strokeCap = Paint.Cap.ROUND
        for (i in 0 until 48) {
            val a = Math.toRadians(i * 7.5 - 90.0)
            val major = i % 4 == 0
            val r1 = radius * 1.10f
            val r2 = radius * if (major) 1.20f else 1.155f
            paint.strokeWidth = dpf(if (major) 2.4f else 1.4f)
            paint.color = Palette.withAlpha(accent, if (major) 190 else 90)
            canvas.drawLine(
                (r1 * kotlin.math.cos(a)).toFloat(), (r1 * kotlin.math.sin(a)).toFloat(),
                (r2 * kotlin.math.cos(a)).toFloat(), (r2 * kotlin.math.sin(a)).toFloat(), paint
            )
        }

        // Flat inner disc (bordered card surface, no pastel sphere).
        paint.style = Paint.Style.FILL
        paint.color = Palette.glassTop
        canvas.drawCircle(0f, 0f, radius, paint)

        // Power ring: full track + state arc.
        oval.set(-radius, -radius, radius, radius)
        paint.style = Paint.Style.STROKE
        paint.strokeWidth = dpf(7f)
        paint.color = Palette.withAlpha(Palette.muted, 70)
        canvas.drawOval(oval, paint)
        val sweep = when (state) {
            OrbState.CONNECTED -> 360f
            OrbState.CONNECTING, OrbState.DISCONNECTING -> 140f + 160f * pulse
            OrbState.FAILED, OrbState.PERMISSION -> 90f
            OrbState.DISCONNECTED -> 300f
        }
        paint.color = accent
        canvas.drawArc(oval, -90f, sweep, false, paint)

        // Power glyph in the centre.
        paint.strokeWidth = dpf(6f)
        paint.color = if (state == OrbState.CONNECTED) Palette.mint else Palette.text
        val gr = radius * 0.42f
        oval.set(-gr, -gr, gr, gr)
        canvas.drawArc(oval, -55f, 290f, false, paint)
        canvas.drawLine(0f, -radius * 0.58f, 0f, -radius * 0.10f, paint)

        canvas.restore()
        paint.shader = null
        paint.style = Paint.Style.FILL

        if (isAttachedToWindow && visibleOnWindow) postInvalidateDelayed(45L)
    }

    private fun animatePress(target: Float) {
        pressAnimator?.cancel()
        pressAnimator = ValueAnimator.ofFloat(pressScale, target).apply {
            duration = 150L
            addUpdateListener { pressScale = it.animatedValue as Float; invalidate() }
            start()
        }
    }

    override fun onTouchEvent(event: MotionEvent): Boolean {
        val radius = min(width, height) * 0.45f
        val dx = event.x - width / 2f
        val dy = event.y - height / 2f
        val inside = dx * dx + dy * dy <= radius * radius
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                if (!inside) return false
                parent?.requestDisallowInterceptTouchEvent(true)
                animatePress(0.97f)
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
        pulseAnimator?.cancel()
        pressAnimator?.cancel()
        super.onDetachedFromWindow()
    }
}
