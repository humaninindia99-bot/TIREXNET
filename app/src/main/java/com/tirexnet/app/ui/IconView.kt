package com.tirexnet.app.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.view.View
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin

/**
 * An Android View that renders a [Icon] enum value as a vector drawing.
 * The icon size is determined by the view's dimensions, and the [tint] color
 * is applied as the stroke color.
 *
 * Usage: [IconView](context, [Icon.HOME], [Palette.cyan])
 *        or add directly to a layout: layout.addView(IconView(context, icon, tint))
 */
class IconView(
    ctx: Context,
    private var icon: Icon,
    private var tint: Int = Palette.cyan,
    private val glow: Boolean = false
) : View(ctx) {

    // Ensure minimum size so the icon is visible
    init {
        minimumWidth = 24
        minimumHeight = 24
        setWillNotDraw(false)
    }

    /**
     * Sets the icon to display. The [icon] parameter is an [Icon] enum value.
     * When changed, the view is invalidated to trigger redrawing.
     */
    fun setIcon(icon: Icon) {
        this.icon = icon
        invalidate()
    }

    /**
     * Sets the tint color for the icon stroke.
     * When changed, the view is invalidated to trigger redrawing.
     */
    fun setTint(color: Int) {
        this.tint = color
        invalidate()
    }

    /** Returns the currently displayed [Icon] enum value. */
    fun getIcon(): Icon = icon

    /** Returns the currently applied tint color. */
    fun getTint(): Int = tint

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)

        val p = Paint().apply {
            style = Paint.Style.STROKE
            strokeWidth = 2f
            color = tint
            setStrokeCap(Paint.Cap.ROUND)
            setStrokeJoin(Paint.Join.MITER)
            strokeMiter = 4f
        }

        val s = min(width.toFloat(), height.toFloat()) * 0.9f

        val glowPasses = if (glow) intArrayOf(50, 255) else intArrayOf(255)
        for (alpha in glowPasses) {
            p.alpha = alpha
            p.strokeWidth = if (alpha == 255) 2f else 5f
        when (icon) {
            Icon.HOME -> {
                path.reset()
                path.moveTo(-0.95f * s, -0.05f * s)
                path.lineTo(0f, -0.9f * s)
                path.lineTo(0.95f * s, -0.05f * s)
                path.moveTo(-0.65f * s, -0.2f * s)
                path.lineTo(-0.65f * s, 0.85f * s)
                path.lineTo(0.65f * s, 0.85f * s)
                path.lineTo(0.65f * s, -0.2f * s)
                path.moveTo(-0.2f * s, 0.85f * s)
                path.lineTo(-0.2f * s, 0.3f * s)
                path.close()
                canvas.drawPath(path, p)
            }
            Icon.SERVERS -> {
                path.reset()
                path.moveTo(-0.7f * s, -0.6f * s)
                path.lineTo(-0.7f * s, -0.2f * s)
                path.moveTo(0f, -0.6f * s)
                path.lineTo(0f, -0.2f * s)
                path.moveTo(0.7f * s, -0.6f * s)
                path.lineTo(0.7f * s, -0.2f * s)
                path.moveTo(-0.7f * s, -0.4f * s)
                path.lineTo(0.7f * s, -0.4f * s)
                path.moveTo(-0.7f * s, -0.3f * s)
                path.lineTo(0.7f * s, -0.3f * s)
                path.moveTo(-0.7f * s, 0f)
                path.lineTo(0.7f * s, 0f)
                path.moveTo(-0.7f * s, 0.3f * s)
                path.lineTo(0.7f * s, 0.3f * s)
                path.moveTo(-0.7f * s, 0.4f * s)
                path.lineTo(0.7f * s, 0.4f * s)
                canvas.drawPath(path, p)
            }
            Icon.STATS -> {
                path.reset()
                path.moveTo(-0.8f * s, -0.3f * s)
                path.quadTo(-0.5f * s, -0.7f * s, 0f, -0.3f * s)
                path.quadTo(0.5f * s, -0.7f * s, 0.8f * s, -0.3f * s)
                path.close()
                canvas.drawPath(path, p)
            }
            Icon.PROFILE -> {
                path.reset()
                path.addOval(RectF(-0.5f * s, -0.6f * s, 0.5f * s, 0.6f * s), Path.Direction.CW)
                path.moveTo(0f, -0.65f * s)
                path.lineTo(0f, -0.8f * s)
                val eyeR = 0.08f * s
                path.addCircle(0.2f * s, -0.1f * s, eyeR, Path.Direction.CW)
                path.addCircle(-0.2f * s, -0.1f * s, eyeR, Path.Direction.CW)
                path.moveTo(-0.3f * s, 0.05f * s)
                path.quadTo(0f, 0.1f * s, 0.3f * s, 0.05f * s)
                canvas.drawPath(path, p)
            }
            Icon.POWER -> {
                path.reset()
                val inset = 0.15f * s
                path.addRect(
                    -0.5f * s + inset, -0.2f * s,
                    0.5f * s - inset, 0.2f * s,
                    Path.Direction.CW
                )
                path.addCircle(0f, 0f, 0.1f * s, Path.Direction.CW)
                canvas.drawPath(path, p)
            }
            Icon.REFRESH -> {
                path.reset()
                val r = 0.3f * s
                val cx = s / 2f
                val cy = s / 2f
                path.addArc(RectF(cx - r, cy - r, cx + r, cy + r), 45f, 270f)
                canvas.drawPath(path, p)
                canvas.drawCircle(cx, cy, 0.06f * s, p)
            }
            Icon.GEAR -> {
                path.reset()
                path.addCircle(0f, 0f, 0.35f * s, Path.Direction.CW)
                for (i in 0..11) {
                    val a = i * 2f * 3.14159265f / 12f
                    val or = 0.35f * s
                    val ir = 0.2f * s
                    val ox = cos(a) * or + s / 2f
                    val oy = sin(a) * or + s / 2f
                    val ix = cos(a) * ir + s / 2f
                    val iy = sin(a) * ir + s / 2f
                    if (i == 0) path.moveTo(ix, iy) else path.lineTo(ix, iy)
                    path.lineTo(ox, oy)
                }
                path.close()
                canvas.drawPath(path, p)
            }
            Icon.CHEVRON -> {
                path.reset()
                path.moveTo(-0.4f * s + s / 2f, s / 2f)
                path.lineTo(s / 2f, 0f)
                path.lineTo(0.4f * s + s / 2f, s / 2f)
                canvas.drawPath(path, p)
            }
            Icon.SEARCH -> {
                path.reset()
                path.addCircle(0f, 0.05f * s, 0.3f * s, Path.Direction.CW)
                path.moveTo(0f, 0.35f * s)
                path.lineTo(0f, 0.5f * s)
                path.arcTo(RectF(-0.25f * s, 0.5f * s, 0.25f * s, 0.6f * s), 0f, 180f)
                canvas.drawPath(path, p)
            }
            Icon.LOGOUT -> {
                path.reset()
                path.addRect(RectF(-0.4f * s + s / 2f, -0.2f * s, 0.4f * s + s / 2f, 0.2f * s), Path.Direction.CW)
                path.moveTo(0.3f * s + s / 2f, s / 2f)
                path.lineTo(0.55f * s + s / 2f, -0.3f * s)
                path.lineTo(0.55f * s + s / 2f, 0.3f * s)
                canvas.drawPath(path, p)
            }
            Icon.COPY -> {
                path.reset()
                path.addRect(RectF(-0.4f * s + s / 2f, -0.1f * s, 0.1f * s + s / 2f, 0.1f * s), Path.Direction.CW)
                path.moveTo(0.1f * s + s / 2f, s / 2f)
                path.lineTo(0.5f * s + s / 2f, s / 2f)
                path.lineTo(0.5f * s + s / 2f, 0.3f * s)
                canvas.drawPath(path, p)
            }
            Icon.TRASH -> {
                path.reset()
                path.addRect(RectF(-0.3f * s + s / 2f, -0.4f * s, 0.3f * s + s / 2f, 0.1f * s), Path.Direction.CW)
                path.moveTo(s / 2f, -0.4f * s)
                path.lineTo(s / 2f, -0.6f * s)
                for (i in 0..3) {
                    val t = i.toFloat() / 3f
                    val x = -0.35f * s + t * 0.25f * s + s / 2f
                    path.moveTo(x, -0.45f * s)
                    path.lineTo(x, -0.55f * s)
                }
                canvas.drawPath(path, p)
            }
            Icon.CHECK -> {
                path.reset()
                path.moveTo(-0.3f * s + s / 2f, s / 2f)
                path.lineTo(0.1f * s + s / 2f, 0.3f * s + s / 2f)
                path.lineTo(0.25f * s + s / 2f, 0.3f * s + s / 2f)
                canvas.drawPath(path, p)
            }
            Icon.INFO -> {
                path.reset()
                path.addCircle(0f, 0f, 0.3f * s, Path.Direction.CW)
                path.moveTo(0f, -0.4f * s)
                path.lineTo(0f, -0.25f * s)
                path.addCircle(0.18f * s, -0.38f * s, 0.06f * s, Path.Direction.CW)
                canvas.drawPath(path, p)
            }
            Icon.SHIELD -> {
                path.reset()
                path.moveTo(-0.5f * s + s / 2f, s / 2f)
                path.lineTo(-0.5f * s + s / 2f, 0.5f * s + s / 2f)
                path.quadTo(-0.5f * s + s / 2f, 0.8f * s + s / 2f, 0f, 0.9f * s + s / 2f)
                path.quadTo(0.5f * s + s / 2f, 0.8f * s + s / 2f, 0.5f * s + s / 2f, s / 2f)
                path.lineTo(0.5f * s + s / 2f, s / 2f)
                canvas.drawPath(path, p)
            }
            Icon.SUN -> {
                path.reset()
                path.addCircle(0f, 0f, 0.3f * s, Path.Direction.CW)
                for (i in 0..7) {
                    val a = i.toFloat() * 3.14159265f / 4f
                    val x1 = cos(a) * 0.25f * s + s / 2f
                    val y1 = sin(a) * 0.25f * s + s / 2f
                    val x2 = cos(a) * 0.45f * s + s / 2f
                    val y2 = sin(a) * 0.45f * s + s / 2f
                    path.moveTo(x1, y1)
                    path.lineTo(x2, y2)
                }
                canvas.drawPath(path, p)
            }
            Icon.MOON -> {
                path.reset()
                path.arcTo(
                    RectF(-0.5f * s + s / 2f, -0.05f * s + s / 2f, 0.5f * s + s / 2f, 0.05f * s + s / 2f),
                    0f, 180f
                )
                path.arcTo(
                    RectF(-0.5f * s + s / 2f, 0.05f * s + s / 2f, 0.5f * s + s / 2f, -0.05f * s + s / 2f),
                    180f, 180f
                )
                canvas.drawPath(path, p)
            }
            Icon.PLUS -> {
                path.reset()
                path.moveTo(-0.2f * s + s / 2f, s / 2f)
                path.lineTo(0.2f * s + s / 2f, s / 2f)
                path.moveTo(s / 2f, -0.2f * s + s / 2f)
                path.lineTo(s / 2f, 0.2f * s + s / 2f)
                canvas.drawPath(path, p)
            }
            Icon.GLOBE -> {
                path.reset()
                path.addCircle(0f, 0f, 0.35f * s, Path.Direction.CW)
                path.moveTo(0f, -0.5f * s + s / 2f)
                path.lineTo(0f, 0.5f * s + s / 2f)
                canvas.drawPath(path, p)
            }
            Icon.BACK -> {
                path.reset()
                path.moveTo(-0.5f * s + s / 2f, -0.3f * s + s / 2f)
                path.lineTo(-0.5f * s + s / 2f, 0.3f * s + s / 2f)
                path.lineTo(-0.2f * s + s / 2f, s / 2f)
                canvas.drawPath(path, p)
            }
            Icon.FILE -> {
                path.reset()
                path.addRect(RectF(-0.4f * s + s / 2f, -0.3f * s, 0.4f * s + s / 2f, 0.15f * s), Path.Direction.CW)
                path.moveTo(0.35f * s + s / 2f, -0.3f * s)
                path.lineTo(0.4f * s + s / 2f, -0.1f * s)
                path.lineTo(0.4f * s + s / 2f, 0.3f * s)
                canvas.drawPath(path, p)
            }
            Icon.PASTE -> {
                path.reset()
                path.addRect(RectF(-0.3f * s + s / 2f, 0f, 0.3f * s + s / 2f, 0.2f * s), Path.Direction.CW)
                path.moveTo(0.25f * s + s / 2f, -0.05f * s)
                path.lineTo(0.45f * s + s / 2f, 0.1f * s)
                path.lineTo(0.45f * s + s / 2f, -0.1f * s)
                canvas.drawPath(path, p)
            }
            Icon.EDIT -> {
                path.reset()
                path.moveTo(-0.3f * s + s / 2f, 0.2f * s + s / 2f)
                path.lineTo(0.3f * s + s / 2f, -0.2f * s + s / 2f)
                path.moveTo(-0.3f * s + s / 2f, -0.2f * s + s / 2f)
                path.lineTo(0.3f * s + s / 2f, 0.2f * s + s / 2f)
                path.lineTo(0f, 0.5f * s + s / 2f)
                path.lineTo(0.3f * s + s / 2f, -0.2f * s + s / 2f)
                canvas.drawPath(path, p)
            }
            Icon.BOLT -> {
                path.reset()
                path.moveTo(-0.5f * s + s / 2f, s / 2f)
                path.lineTo(-0.25f * s + s / 2f, 0.4f * s + s / 2f)
                path.lineTo(0f + s / 2f, s / 2f)
                path.lineTo(0.25f * s + s / 2f, -0.4f * s + s / 2f)
                path.lineTo(0.5f * s + s / 2f, s / 2f)
                canvas.drawPath(path, p)
            }
        }
        }
    }

    // Private path field for drawing
    private val path = Path()
}
