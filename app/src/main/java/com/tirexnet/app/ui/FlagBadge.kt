package com.tirexnet.app.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RadialGradient
import android.graphics.Shader
import android.graphics.SweepGradient
import android.view.View
import java.util.Locale
import kotlin.math.min

/**
 * Flag tile: a rounded square (radius 12) with the country flag on a flat surface and a hairline outline.
 * Unknown country = outlined globe. Selected profiles get an accent outline and a check dot.
 * Everything is Canvas-drawn; shaders are rebuilt only when size, accent or state change (never in onDraw).
 */
class FlagBadge(ctx: Context) : View(ctx) {
    private var emoji = ""
    private var accent = Palette.cyan
    private var selectedState = false

    private val d = ctx.resources.displayMetrics.density
    private val glow = Paint(Paint.ANTI_ALIAS_FLAG)
    private val disc = Paint(Paint.ANTI_ALIAS_FLAG)
    private val ring = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val shine = Paint(Paint.ANTI_ALIAS_FLAG)
    private val text = Paint(Paint.ANTI_ALIAS_FLAG).apply { textAlign = Paint.Align.CENTER }
    private val iconPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE; strokeCap = Paint.Cap.ROUND; strokeJoin = Paint.Join.ROUND
    }
    private val dotFill = Paint(Paint.ANTI_ALIAS_FLAG)
    private val dotStroke = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.STROKE }
    private val clip = Path()
    private val check = Path()

    fun setCountry(code: String) {
        val c = code.trim().uppercase(Locale.US)
        emoji = if (c.length == 2 && c.all { it in 'A'..'Z' }) {
            String(Character.toChars(0x1F1E6 + (c[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (c[1] - 'A')))
        } else ""
        contentDescription = if (emoji.isEmpty()) "Country unknown" else "Country $c"
        invalidate()
    }

    fun setAccent(color: Int) { accent = color; rebuild(); invalidate() }

    fun setSelectedState(on: Boolean) { selectedState = on; rebuild(); invalidate() }

    override fun onSizeChanged(w: Int, h: Int, ow: Int, oh: Int) { super.onSizeChanged(w, h, ow, oh); rebuild() }

    private fun rebuild() {
        val w = width.toFloat(); val h = height.toFloat()
        if (w <= 0f) return
        disc.color = Palette.bg2
        ring.strokeWidth = (if (selectedState) 3f else 2f) * d
        ring.color = if (selectedState) Palette.accent else Palette.stroke
        iconPaint.color = Palette.muted; iconPaint.strokeWidth = 1.6f * d
        dotFill.color = Palette.accent
        dotStroke.color = Palette.bg0; dotStroke.strokeWidth = 1.6f * d
        val inset = ring.strokeWidth / 2f
        rectF.set(inset, inset, w - inset, h - inset)
        val rad = 5f * d
        clip.reset(); clip.addRoundRect(rectF, rad, rad, Path.Direction.CW)
        text.textSize = min(w, h) * 0.52f
    }

    private val rectF = android.graphics.RectF()

    override fun onDraw(c: Canvas) {
        val w = width.toFloat(); val h = height.toFloat()
        val cx = w / 2f; val cy = h / 2f
        val rad = 5f * d
        c.drawRoundRect(rectF, rad, rad, disc)
        c.save()
        c.clipPath(clip)
        if (emoji.isNotEmpty()) {
            val fm = text.fontMetrics
            c.drawText(emoji, cx, cy - (fm.ascent + fm.descent) / 2f, text)
        } else {
            c.save(); c.translate(cx, cy); Icons.draw(c, Icon.GLOBE, min(w, h) * 0.5f, iconPaint); c.restore()
        }
        c.restore()
        c.drawRoundRect(rectF, rad, rad, ring)
        if (selectedState) {
            val dr = min(w, h) * 0.17f
            val dx = w - dr * 0.9f; val dy = h - dr * 0.9f
            c.drawCircle(dx, dy, dr, dotFill)
            c.drawCircle(dx, dy, dr, dotStroke)
            check.reset()
            check.moveTo(dx - dr * 0.45f, dy); check.lineTo(dx - dr * 0.1f, dy + dr * 0.38f); check.lineTo(dx + dr * 0.5f, dy - dr * 0.34f)
            iconPaint.color = Palette.onPrimary; c.drawPath(check, iconPaint); iconPaint.color = Palette.muted
        }
    }
}
