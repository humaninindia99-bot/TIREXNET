package com.tirexnet.app.ui

import android.content.Context
import android.util.AttributeSet
import android.view.Gravity
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import com.tirexnet.app.R

/**
 * TIREXNET brand mark: the hexagon-T glyph on a solid accent tile (radius 12).
 * Dark ink glyph on Citron in dark mode, white glyph on Forest in light mode.
 */
class BrandMark(ctx: Context, attrs: AttributeSet? = null) : LinearLayout(ctx, attrs) {

    init {
        orientation = HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL

        val tile = FrameLayout(ctx).apply {
            background = Palette.accentFill(ctx, 12f)
        }
        val iv = ImageView(ctx).apply {
            setImageResource(R.drawable.ic_stat_tirex)
            contentDescription = "TIREXNET"
            scaleType = ImageView.ScaleType.FIT_CENTER
            setColorFilter(Palette.onPrimary)
        }
        tile.addView(iv, FrameLayout.LayoutParams(ctx.dpi(26), ctx.dpi(26), Gravity.CENTER))
        addView(tile, LinearLayout.LayoutParams(ctx.dpi(40), ctx.dpi(40)))
    }
}
