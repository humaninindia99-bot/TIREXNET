package com.tirexnet.app.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.view.View
import kotlin.math.min

/**
 * Renders an [Icon] centred in the view, scaled to ~86% of the smaller side so strokes never
 * touch the edges. The [tint] is the stroke colour. See [Icons] for the drawing grid.
 */
class IconView(
    ctx: Context,
    private var icon: Icon,
    private var tint: Int = Palette.accent,
    @Suppress("unused") private val glow: Boolean = false
) : View(ctx) {

    private val paint = Paint(Paint.ANTI_ALIAS_FLAG)

    init {
        minimumWidth = (24 * ctx.resources.displayMetrics.density).toInt()
        minimumHeight = minimumWidth
        setWillNotDraw(false)
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    fun setIcon(icon: Icon) { this.icon = icon; invalidate() }
    fun setTint(color: Int) { this.tint = color; invalidate() }
    fun getIcon(): Icon = icon
    fun getTint(): Int = tint

    override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        val s = min(width, height) * 0.86f
        if (s <= 0f) return
        paint.color = tint
        canvas.save()
        canvas.translate(width / 2f, height / 2f)
        Icons.draw(canvas, icon, s, paint)
        canvas.restore()
    }
}
