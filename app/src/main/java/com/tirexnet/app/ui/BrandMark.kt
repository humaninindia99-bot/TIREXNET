package com.tirexnet.app.ui

import android.content.Context
import android.util.AttributeSet
import android.view.Gravity
import android.view.View
import android.widget.ImageView
import android.widget.LinearLayout
import com.tirexnet.app.R
import com.tirexnet.app.ui.Palette

/**
 * BrandMark - Brand identifier display for the TIREXNET header.
 * 
 * A 44x4dp inline brand element placed in the top app bar header.
 * Displays the TIREXNET vector logo in the brand position.
 */
class BrandMark(ctx: Context, attrs: AttributeSet? = null) : LinearLayout(ctx, attrs) {

    init {
        orientation = HORIZONTAL
        gravity = Gravity.CENTER_VERTICAL
        setPadding(0, 0, ctx.dpi(8), 0)

        val iv = ImageView(ctx).apply {
            setImageResource(R.drawable.ic_stat_tirex)
            contentDescription = "TIREXNET brand"
            layoutParams = LinearLayout.LayoutParams(
                ctx.dpi(44),
                ctx.dpi(44)
            )
            setScaleType(ImageView.ScaleType.FIT_CENTER)
        }

        addView(iv)
    }
}
