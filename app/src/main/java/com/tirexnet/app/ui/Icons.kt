package com.tirexnet.app.ui

import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.view.View
import kotlin.math.cos
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sin

/**
 * Vector icons drawn with plain strokes.
 * All icons are 24dp stroke height at full render size.
 * `s` is the full extent: render at s=48 for 48dp, s=24 for 24dp, etc.
 * 
 * Usage: Icons.draw(canvas, Icon.HOME, 48f, paint) or
 *        badge(ctx, Icon.INFO, Palette.cyan, 32) — which internally calls draw.
 */
object Icons {
    /** Paint for all icons: 2dp stroke, round caps, miter join. */
    companion object {
        const val strokeWidth = 2f
        const val cap = Paint.Cap.ROUND
        const val join = Paint.Join.MITER
        const val miter = 4f
    }

    private val p = Paint().apply {
        style = Paint.Style.STROKE
        strokeWidth = strokeWidth
        setStrokeCap(cap)
        setStrokeJoin(join)
        strokeMiter = miter
    }

    private val path = Path()
    private val rect = RectF()

    /** Draw any icon at size s with the given paint. */
    fun draw(c: Canvas, icon: Icon, s: Float, p: Paint = p) {
        val old = p.style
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
                c.drawPath(path, p)
            }
            Icon.SERVERS -> {
                path.reset()
                // Three server stacks with cross-bars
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
                c.drawPath(path, p)
            }
            Icon.STATS -> {
                path.reset()
                // Simple ascending sparkline
                path.moveTo(-0.8f * s, -0.3f * s)
                path.quadTo(-0.5f * s, -0.7f * s, 0f, -0.3f * s)
                path.quadTo(0.5f * s, -0.7f * s, 0.8f * s, -0.3f * s)
                path.close()
                c.drawPath(path, p)
            }
            Icon.PROFILE -> {
                path.reset()
                // Head outline + features
                path.addOval(RectF(-0.5f * s, -0.6f * s, 0.5f * s, 0.6f * s), Path.Direction.CW)
                path.moveTo(0f, -0.65f * s)
                path.lineTo(0f, -0.8f * s)
                val eyeR = 0.08f * s
                path.addCircle(0.2f * s, -0.1f * s, eyeR, Path.Direction.CW)
                path.addCircle(-0.2f * s, -0.1f * s, eyeR, Path.Direction.CW)
                path.moveTo(-0.3f * s, 0.05f * s)
                path.quadTo(0f, 0.1f * s, 0.3f * s, 0.05f * s)
                c.drawPath(path, p)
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
                c.drawPath(path, p)
            }
            Icon.REFRESH -> {
                path.reset()
                val r = 0.3f * s
                val cx = s / 2f
                val cy = s / 2f
                path.addArc(RectF(cx - r, cy - r, cx + r, cy + r), 45f, 270f)
                c.drawPath(path, p)
                c.drawCircle(cx, cy, 0.06f * s, p)
            }
            Icon.GEAR -> {
                path.reset()
                path.addCircle(0f, 0f, 0.35f * s, Path.Direction.CW)
                // 12 teeth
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
                c.drawPath(path, p)
            }
            Icon.CHEVRON -> {
                path.reset()
                path.moveTo(-0.4f * s + s / 2f, s / 2f)
                path.lineTo(s / 2f, 0f)
                path.lineTo(0.4f * s + s / 2f, s / 2f)
                c.drawPath(path, p)
            }
            Icon.SEARCH -> {
                path.reset()
                // Magnifying glass
                path.addCircle(0f, 0.05f * s, 0.3f * s, Path.Direction.CW)
                path.moveTo(0f, 0.35f * s)
                path.lineTo(0f, 0.5f * s)
                path.arcTo(RectF(-0.25f * s, 0.5f * s, 0.25f * s, 0.6f * s), 0f, 180f)
                c.drawPath(path, p)
            }
            Icon.LOGOUT -> {
                path.reset()
                path.addRect(RectF(-0.4f * s + s / 2f, -0.2f * s, 0.4f * s + s / 2f, 0.2f * s), Path.Direction.CW)
                path.moveTo(0.3f * s + s / 2f, s / 2f)
                path.lineTo(0.55f * s + s / 2f, -0.3f * s)
                path.lineTo(0.55f * s + s / 2f, 0.3f * s)
                c.drawPath(path, p)
            }
            Icon.COPY -> {
                path.reset()
                // Document with arrow pointing right
                path.addRect(RectF(-0.4f * s + s / 2f, -0.1f * s, 0.1f * s + s / 2f, 0.1f * s), Path.Direction.CW)
                path.moveTo(0.1f * s + s / 2f, s / 2f)
                path.lineTo(0.5f * s + s / 2f, s / 2f)
                path.lineTo(0.5f * s + s / 2f, 0.3f * s)
                c.drawPath(path, p)
            }
            Icon.TRASH -> {
                path.reset()
                // Trash can
                path.addRect(RectF(-0.3f * s + s / 2f, -0.4f * s, 0.3f * s + s / 2f, 0.1f * s), Path.Direction.CW)
                path.moveTo(s / 2f, -0.4f * s)
                path.lineTo(s / 2f, -0.6f * s)
                // Three teeth
                for (i in 0..3) {
                    val t = i.toFloat() / 3f
                    val x = -0.35f * s + t * 0.25f * s + s / 2f
                    path.moveTo(x, -0.45f * s)
                    path.lineTo(x, -0.55f * s)
                }
                c.drawPath(path, p)
            }
            Icon.CHECK -> {
                path.reset()
                // Check mark
                path.moveTo(-0.3f * s + s / 2f, s / 2f)
                path.lineTo(0.1f * s + s / 2f, 0.3f * s + s / 2f)
                path.lineTo(0.25f * s + s / 2f, 0.3f * s + s / 2f)
                c.drawPath(path, p)
            }
            Icon.INFO -> {
                path.reset()
                // Circle with info 'i'
                path.addCircle(0f, 0f, 0.3f * s, Path.Direction.CW)
                path.moveTo(0f, -0.4f * s)
                path.lineTo(0f, -0.25f * s)
                path.addCircle(0.18f * s, -0.38f * s, 0.06f * s, Path.Direction.CW)
                c.drawPath(path, p)
            }
            Icon.SHIELD -> {
                path.reset()
                // Shield: wide top, pointed bottom
                path.moveTo(-0.5f * s + s / 2f, s / 2f)
                path.lineTo(-0.5f * s + s / 2f, 0.5f * s + s / 2f)
                path.quadTo(-0.5f * s + s / 2f, 0.8f * s + s / 2f, 0f, 0.9f * s + s / 2f)
                path.quadTo(0.5f * s + s / 2f, 0.8f * s + s / 2f, 0.5f * s + s / 2f, 0.5f * s + s / 2f)
                path.lineTo(0.5f * s + s / 2f, s / 2f)
                c.drawPath(path, p)
            }
            Icon.SUN -> {
                path.reset()
                // Sun with 8 rays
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
                c.drawPath(path, p)
            }
            Icon.MOON -> {
                path.reset()
                // Crescent moon
                path.arcTo(
                    RectF(-0.5f * s + s / 2f, -0.05f * s + s / 2f, 0.5f * s + s / 2f, 0.05f * s + s / 2f),
                    0f, 180f
                )
                path.arcTo(
                    RectF(-0.5f * s + s / 2f, 0.05f * s + s / 2f, 0.5f * s + s / 2f, -0.05f * s + s / 2f),
                    180f, 180f
                )
                c.drawPath(path, p)
            }
            Icon.PLUS -> {
                path.reset()
                path.moveTo(-0.2f * s + s / 2f, s / 2f)
                path.lineTo(0.2f * s + s / 2f, s / 2f)
                path.moveTo(s / 2f, -0.2f * s + s / 2f)
                path.lineTo(s / 2f, 0.2f * s + s / 2f)
                c.drawPath(path, p)
            }
            Icon.GLOBE -> {
                path.reset()
                // Simple globe outline
                path.addCircle(0f, 0f, 0.35f * s, Path.Direction.CW)
                path.moveTo(0f, -0.5f * s + s / 2f)
                path.lineTo(0f, 0.5f * s + s / 2f)
                c.drawPath(path, p)
            }
            Icon.BACK -> {
                path.reset()
                // Left arrow
                path.moveTo(-0.5f * s + s / 2f, -0.3f * s + s / 2f)
                path.lineTo(-0.5f * s + s / 2f, 0.3f * s + s / 2f)
                path.lineTo(-0.2f * s + s / 2f, s / 2f)
                c.drawPath(path, p)
            }
            Icon.FILE -> {
                path.reset()
                // File with folded corner
                path.addRect(RectF(-0.4f * s + s / 2f, -0.3f * s, 0.4f * s + s / 2f, 0.15f * s), Path.Direction.CW)
                path.moveTo(0.35f * s + s / 2f, -0.3f * s)
                path.lineTo(0.4f * s + s / 2f, -0.1f * s)
                path.lineTo(0.4f * s + s / 2f, 0.3f * s)
                c.drawPath(path, p)
            }
            Icon.PASTE -> {
                path.reset()
                // Clipboard with arrow
                path.addRect(RectF(-0.3f * s + s / 2f, 0f, 0.3f * s + s / 2f, 0.2f * s), Path.Direction.CW)
                path.moveTo(0.25f * s + s / 2f, -0.05f * s)
                path.lineTo(0.45f * s + s / 2f, 0.1f * s)
                path.lineTo(0.45f * s + s / 2f, -0.1f * s)
                c.drawPath(path, p)
            }
            Icon.EDIT -> {
                path.reset()
                // Pencil/edit icon
                path.moveTo(-0.3f * s + s / 2f, 0.2f * s + s / 2f)
                path.lineTo(0.3f * s + s / 2f, -0.2f * s + s / 2f)
                path.moveTo(-0.3f * s + s / 2f, -0.2f * s + s / 2f)
                path.lineTo(0.3f * s + s / 2f, 0.2f * s + s / 2f)
                // Pencil tip
                path.lineTo(0f, 0.5f * s + s / 2f)
                path.lineTo(0.3f * s + s / 2f, -0.2f * s + s / 2f)
                c.drawPath(path, p)
            }
            Icon.BOLT -> {
                path.reset()
                // Lightning bolt
                path.moveTo(-0.5f * s + s / 2f, s / 2f)
                path.lineTo(-0.25f * s + s / 2f, 0.4f * s + s / 2f)
                path.lineTo(0f + s / 2f, s / 2f)
                path.lineTo(0.25f * s + s / 2f, -0.4f * s + s / 2f)
                path.lineTo(0.5f * s + s / 2f, s / 2f)
                c.drawPath(path, p)
            }
        }
        p.style = old
    }

    /** Convenience: draw a named icon at size 48dp with a tint color. */
    fun drawIcon(c: Canvas, icon: Int, tint: Int = Palette.cyan): Unit {
        // Assume icon parameter is the ordinal index into the Icon enum
        // This is a simplified overload; use draw(canvas, icon, 48f) directly
        val values = Icon.values()
        if (icon >= 0 && icon < values.size) {
            draw(c, values[icon], 48f)
        }
    }
}

/** Enum of all available vector icons — matches the icons used in badges/chips. */
enum class Icon {
    HOME, SERVERS, STATS, PROFILE, POWER, REFRESH, GEAR, CHEVRON,
    SEARCH, LOGOUT, COPY, TRASH, CHECK, INFO, SHIELD, SUN, MOON, PLUS,
    GLOBE, BACK, FILE, PASTE, EDIT, BOLT
}