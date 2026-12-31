package com.tirexnet.app.ui

import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import kotlin.math.cos
import kotlin.math.sin

/**
 * Line icons on a 24 x 24 grid (24 units = full icon extent).
 *
 * [Icons.draw] draws the icon CENTRED on the canvas origin and `s` is its full width/height,
 * so callers either translate to the centre of the target box first (IconView does) or pass a
 * canvas that is already translated. Stroke width, caps, joins and style are set here (1.9 grid
 * units, round) so every icon in the app has the same weight; the caller's paint colour is kept
 * and its other settings are restored afterwards.
 */
object Icons {
    private const val G = 24f
    private const val W = 1.9f
    private val path = Path()
    private val rect = RectF()

    /** Draw [icon] centred on the origin of [c] with full extent [s] using the colour of [p]. */
    fun draw(c: Canvas, icon: Icon, s: Float, p: Paint) {
        val oldStyle = p.style
        val oldW = p.strokeWidth
        val oldCap = p.strokeCap
        val oldJoin = p.strokeJoin
        p.style = Paint.Style.STROKE
        p.strokeWidth = W
        p.strokeCap = Paint.Cap.ROUND
        p.strokeJoin = Paint.Join.ROUND
        c.save()
        val k = s / G
        c.scale(k, k)
        c.translate(-G / 2f, -G / 2f)
        shape(c, icon, p)
        c.restore()
        p.style = oldStyle
        p.strokeWidth = oldW
        p.strokeCap = oldCap
        p.strokeJoin = oldJoin
    }

    private fun line(c: Canvas, x1: Float, y1: Float, x2: Float, y2: Float, p: Paint) = c.drawLine(x1, y1, x2, y2, p)

    private fun dot(c: Canvas, x: Float, y: Float, r: Float, p: Paint) {
        val st = p.style
        p.style = Paint.Style.FILL
        c.drawCircle(x, y, r, p)
        p.style = st
    }

    private fun poly(c: Canvas, p: Paint, close: Boolean, vararg v: Float) {
        path.reset()
        path.moveTo(v[0], v[1])
        var i = 2
        while (i < v.size) { path.lineTo(v[i], v[i + 1]); i += 2 }
        if (close) path.close()
        c.drawPath(path, p)
    }

    private fun shape(c: Canvas, icon: Icon, p: Paint) {
        when (icon) {
            Icon.HOME -> {
                poly(c, p, false, 3f, 11f, 12f, 3.5f, 21f, 11f)
                poly(c, p, false, 5.5f, 9.5f, 5.5f, 20.5f, 10f, 20.5f, 10f, 14.5f, 14f, 14.5f, 14f, 20.5f, 18.5f, 20.5f, 18.5f, 9.5f)
            }
            Icon.SERVERS -> {
                rect.set(3f, 4f, 21f, 10.5f); c.drawRoundRect(rect, 1.5f, 1.5f, p)
                rect.set(3f, 13.5f, 21f, 20f); c.drawRoundRect(rect, 1.5f, 1.5f, p)
                dot(c, 7f, 7.25f, 1.1f, p); dot(c, 7f, 16.75f, 1.1f, p)
                line(c, 11f, 7.25f, 17f, 7.25f, p); line(c, 11f, 16.75f, 17f, 16.75f, p)
            }
            Icon.STATS -> {
                line(c, 5f, 20f, 5f, 13f, p); line(c, 12f, 20f, 12f, 5f, p); line(c, 19f, 20f, 19f, 9f, p)
                line(c, 3f, 20.5f, 21f, 20.5f, p)
            }
            Icon.PROFILE -> {
                c.drawCircle(12f, 8f, 4f, p)
                path.reset(); path.moveTo(4.5f, 21f); path.cubicTo(4.5f, 16.8f, 7.8f, 14f, 12f, 14f); path.cubicTo(16.2f, 14f, 19.5f, 16.8f, 19.5f, 21f)
                c.drawPath(path, p)
            }
            Icon.POWER -> {
                rect.set(4f, 4f, 20f, 20f)
                path.reset(); path.addArc(rect, -50f, 280f); c.drawPath(path, p)
                line(c, 12f, 2.5f, 12f, 11.5f, p)
            }
            Icon.REFRESH -> {
                path.reset(); path.moveTo(21f, 12f)
                rect.set(3f, 3f, 21f, 21f); path.arcTo(rect, 0f, 270f)
                path.cubicTo(14.5f, 3f, 16.9f, 4f, 18.7f, 5.7f); path.lineTo(21f, 8f)
                c.drawPath(path, p)
                poly(c, p, false, 21f, 3f, 21f, 8f, 16f, 8f)
            }
            Icon.GEAR -> { // sliders
                line(c, 4f, 7f, 6.8f, 7f, p); line(c, 11.2f, 7f, 20f, 7f, p); c.drawCircle(9f, 7f, 2.2f, p)
                line(c, 4f, 17f, 12.8f, 17f, p); line(c, 17.2f, 17f, 20f, 17f, p); c.drawCircle(15f, 17f, 2.2f, p)
            }
            Icon.CHEVRON -> poly(c, p, false, 9f, 5f, 16f, 12f, 9f, 19f)
            Icon.SEARCH -> {
                c.drawCircle(10.5f, 10.5f, 6.5f, p); line(c, 15.5f, 15.5f, 20.5f, 20.5f, p)
            }
            Icon.LOGOUT -> {
                poly(c, p, false, 9.5f, 4f, 5f, 4f, 5f, 20f, 9.5f, 20f)
                line(c, 10.5f, 12f, 20f, 12f, p); poly(c, p, false, 16f, 8f, 20f, 12f, 16f, 16f)
            }
            Icon.COPY -> {
                rect.set(8f, 8f, 20f, 20f); c.drawRoundRect(rect, 1.5f, 1.5f, p)
                poly(c, p, false, 4f, 16f, 4f, 4f, 16f, 4f, 16f, 8f)
            }
            Icon.TRASH -> {
                line(c, 4f, 7f, 20f, 7f, p)
                poly(c, p, false, 9f, 7f, 9f, 4f, 15f, 4f, 15f, 7f)
                poly(c, p, false, 6f, 7f, 7f, 20f, 17f, 20f, 18f, 7f)
                line(c, 10f, 11f, 10f, 16f, p); line(c, 14f, 11f, 14f, 16f, p)
            }
            Icon.CHECK -> poly(c, p, false, 5f, 12.5f, 10f, 17.5f, 19f, 7f)
            Icon.INFO -> {
                c.drawCircle(12f, 12f, 9f, p); line(c, 12f, 11f, 12f, 16.5f, p); dot(c, 12f, 7.9f, 1.15f, p)
            }
            Icon.SHIELD -> {
                path.reset(); path.moveTo(12f, 3f); path.lineTo(19.5f, 6f); path.lineTo(19.5f, 11.5f)
                path.cubicTo(19.5f, 16.2f, 16.5f, 19.4f, 12f, 21f)
                path.cubicTo(7.5f, 19.4f, 4.5f, 16.2f, 4.5f, 11.5f); path.lineTo(4.5f, 6f); path.close()
                c.drawPath(path, p)
                poly(c, p, false, 8.8f, 12f, 11f, 14.2f, 15.4f, 9.6f)
            }
            Icon.SUN -> {
                c.drawCircle(12f, 12f, 4f, p)
                for (i in 0 until 8) {
                    val a = i * Math.PI / 4
                    line(c, 12f + (6.8 * cos(a)).toFloat(), 12f + (6.8 * sin(a)).toFloat(),
                        12f + (9.3 * cos(a)).toFloat(), 12f + (9.3 * sin(a)).toFloat(), p)
                }
            }
            Icon.MOON -> {
                path.reset(); path.moveTo(21f, 12f)
                rect.set(3f, 3f, 21f, 21f); path.arcTo(rect, 0f, 270f)
                path.cubicTo(12f, 7.5f, 16.5f, 12f, 21f, 12f); path.close()
                c.drawPath(path, p)
            }
            Icon.PLUS -> { line(c, 12f, 5f, 12f, 19f, p); line(c, 5f, 12f, 19f, 12f, p) }
            Icon.GLOBE -> {
                c.drawCircle(12f, 12f, 9f, p); line(c, 3f, 12f, 21f, 12f, p)
                rect.set(8f, 3f, 16f, 21f); c.drawOval(rect, p)
            }
            Icon.BACK -> { line(c, 19f, 12f, 5f, 12f, p); poly(c, p, false, 11f, 6f, 5f, 12f, 11f, 18f) }
            Icon.FILE -> {
                poly(c, p, true, 14f, 3f, 6f, 3f, 6f, 21f, 18f, 21f, 18f, 7f)
                poly(c, p, false, 14f, 3f, 14f, 7f, 18f, 7f)
                line(c, 9f, 13f, 15f, 13f, p); line(c, 9f, 17f, 15f, 17f, p)
            }
            Icon.PASTE -> {
                rect.set(5f, 5f, 19f, 21f); c.drawRoundRect(rect, 1.5f, 1.5f, p)
                rect.set(9f, 3f, 15f, 7f); c.drawRoundRect(rect, 1f, 1f, p)
                line(c, 9f, 12f, 15f, 12f, p); line(c, 9f, 16f, 15f, 16f, p)
            }
            Icon.EDIT -> {
                poly(c, p, true, 4f, 20f, 4f, 16f, 16f, 4f, 20f, 8f, 8f, 20f)
                line(c, 13f, 7f, 17f, 11f, p)
            }
            Icon.BOLT -> poly(c, p, true, 13f, 2.5f, 4.5f, 13.5f, 11.5f, 13.5f, 10.5f, 21.5f, 19.5f, 10f, 12.5f, 10f)
            Icon.TELEGRAM -> {
                // Real Telegram mark: filled disc (caller colour, burgundy in
                // this app) with the paper plane knocked out of it, so the
                // plane reads in the background colour like the official logo.
                val st = p.style
                p.style = Paint.Style.FILL
                path.reset()
                path.fillType = Path.FillType.EVEN_ODD
                path.addCircle(12f, 12f, 10f, Path.Direction.CW)
                // Paper plane silhouette, nose at upper right.
                path.moveTo(18.1f, 5.9f)
                path.lineTo(5.6f, 10.7f)
                path.lineTo(9.7f, 12.2f)
                path.lineTo(8.2f, 17.6f)
                path.lineTo(11.2f, 14.8f)
                path.lineTo(15.0f, 17.7f)
                path.lineTo(16.9f, 8.6f)
                path.close()
                c.drawPath(path, p)
                // Fold line from the plane's belly to its nose, in disc colour.
                p.style = Paint.Style.STROKE
                line(c, 11.2f, 14.8f, 18.1f, 5.9f, p)
                p.style = st
            }
            Icon.FEED -> {
                path.reset(); path.moveTo(5f, 19f)
                rect.set(5f, 5f, 19f, 19f); path.arcTo(rect, 90f, 90f)
                c.drawPath(path, p)
                path.reset(); path.moveTo(5f, 14.5f)
                rect.set(5f, 9.5f, 14.5f, 19f); path.arcTo(rect, 90f, 90f)
                c.drawPath(path, p)
                dot(c, 6.4f, 17.6f, 1.5f, p)
            }
            Icon.MIRROR -> {
                rect.set(3.5f, 4f, 15.5f, 16f); c.drawRoundRect(rect, 1.5f, 1.5f, p)
                poly(c, p, false, 8.5f, 20f, 20.5f, 20f, 20.5f, 8f)
                line(c, 7f, 9f, 12f, 9f, p); line(c, 7f, 12.5f, 10.5f, 12.5f, p)
            }
            Icon.CHAT -> {
                path.reset()
                path.moveTo(4f, 5.5f); path.lineTo(20f, 5.5f); path.lineTo(20f, 16f)
                path.lineTo(12f, 16f); path.lineTo(7f, 20f); path.lineTo(7f, 16f); path.lineTo(4f, 16f)
                path.close(); c.drawPath(path, p)
                dot(c, 8.5f, 10.75f, 1.1f, p); dot(c, 12f, 10.75f, 1.1f, p); dot(c, 15.5f, 10.75f, 1.1f, p)
            }
            Icon.QR -> {
                rect.set(3.5f, 3.5f, 10.5f, 10.5f); c.drawRoundRect(rect, 1f, 1f, p)
                rect.set(13.5f, 3.5f, 20.5f, 10.5f); c.drawRoundRect(rect, 1f, 1f, p)
                rect.set(3.5f, 13.5f, 10.5f, 20.5f); c.drawRoundRect(rect, 1f, 1f, p)
                dot(c, 7f, 7f, 1.4f, p); dot(c, 17f, 7f, 1.4f, p); dot(c, 7f, 17f, 1.4f, p)
                line(c, 14f, 14f, 17f, 14f, p); line(c, 20.5f, 14f, 20.5f, 17.5f, p)
                line(c, 14f, 17.5f, 17f, 17.5f, p); line(c, 17f, 20.5f, 20.5f, 20.5f, p)
            }
        }
    }

    /** Convenience for ad-hoc use. */
    fun drawIcon(c: Canvas, icon: Int, tint: Int = Palette.accent) {
        val values = Icon.values()
        if (icon in values.indices) {
            val p = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = tint }
            draw(c, values[icon], 24f, p)
        }
    }
}

/** Enum of all available vector icons. */
enum class Icon {
    HOME, SERVERS, STATS, PROFILE, POWER, REFRESH, GEAR, CHEVRON,
    SEARCH, LOGOUT, COPY, TRASH, CHECK, INFO, SHIELD, SUN, MOON, PLUS,
    GLOBE, BACK, FILE, PASTE, EDIT, BOLT, QR, TELEGRAM, FEED, MIRROR, CHAT
}
