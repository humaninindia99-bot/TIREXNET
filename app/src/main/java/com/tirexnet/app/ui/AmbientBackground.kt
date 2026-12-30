package com.tirexnet.app.ui

import android.content.Context
import android.graphics.Canvas
import android.graphics.Paint
import android.view.View

/**
 * Canvas for every screen: flat ink / bone with a faint "signal grid" of dots that fades out
 * toward the lower half. Fully static (no animation loop, no battery cost); redrawn only on layout.
 */
class AmbientBackground(ctx: Context) : View(ctx) {
    private val p = Paint(Paint.ANTI_ALIAS_FLAG).apply { style = Paint.Style.FILL }

    override fun onDraw(c: Canvas) {
        c.drawColor(Palette.bg0)
        val step = dpf(26f)
        val fadeEnd = height * 0.55f
        val r = dpf(1.1f)
        val base = if (Palette.dark) 46 else 60
        var y = step * 0.5f
        while (y < fadeEnd) {
            val a = (base * (1f - y / fadeEnd)).toInt()
            if (a > 2) {
                p.color = Palette.withAlpha(Palette.muted, a)
                var x = step * 0.5f
                while (x < width) { c.drawCircle(x, y, r, p); x += step }
            }
            y += step
        }
    }
}
