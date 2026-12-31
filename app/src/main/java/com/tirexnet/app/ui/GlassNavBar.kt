package com.tirexnet.app.ui

import android.content.Context
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.LayerDrawable
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Bottom navigation — Home, Servers, Stats, Telegram, Profile.
 * Flat bar on the surface colour with a hairline on top. The active destination gets a soft accent
 * pill behind its icon and an accent label; inactive ones are muted. Every cell is at least 48dp tall.
 * (Class name kept for compatibility; it is no longer glass.)
 */
class GlassNavBar(ctx: Context) : LinearLayout(ctx) {

    private data class Tab(val icon: Icon, val title: String)

    private val tabs = listOf(
        Tab(Icon.HOME, "Home"),
        Tab(Icon.SERVERS, "Servers"),
        Tab(Icon.STATS, "Stats"),
        Tab(Icon.TELEGRAM, "Telegram"),
        Tab(Icon.PROFILE, "Profile")
    )

    private val cells = mutableListOf<LinearLayout>()
    private val pills = mutableListOf<FrameLayout>()
    private val icons = mutableListOf<IconView>()
    private val labels = mutableListOf<TextView>()

    private var selectedIndex = -1

    var onSelect: ((Int) -> Unit)? = null

    init {
        orientation = HORIZONTAL
        gravity = Gravity.CENTER
        setPadding(ctx.dpi(4), ctx.dpi(2), ctx.dpi(4), 0)
        background = LayerDrawable(arrayOf(ColorDrawable(Palette.stroke), ColorDrawable(Palette.bg1))).apply {
            setLayerInset(1, 0, ctx.dpi(2), 0, 0)
        }
        clipToPadding = false
        clipChildren = false

        tabs.forEachIndexed { index, tab ->
            val cell = LinearLayout(ctx).apply {
                orientation = VERTICAL
                gravity = Gravity.CENTER
                isClickable = true
                isFocusable = true
                contentDescription = tab.title
                setOnClickListener {
                    select(index)
                    onSelect?.invoke(index)
                }
                pressable(0.95f)
            }

            val pill = FrameLayout(ctx)
            val icon = IconView(ctx, tab.icon, Palette.muted)
            pill.addView(icon, FrameLayout.LayoutParams(ctx.dpi(22), ctx.dpi(22), Gravity.CENTER))
            cell.addView(pill, LinearLayout.LayoutParams(ctx.dpi(52), ctx.dpi(32)))

            val label = ctx.tv(tab.title, 10.5f, Palette.muted, 1).apply {
                gravity = Gravity.CENTER
                maxLines = 1
                setSingleLine(true)
                // Five destinations: the label must never clip ("Telegram" included).
                setPadding(ctx.dpi(1), 0, ctx.dpi(1), 0)
                includeFontPadding = false
            }
            cell.addView(label, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply {
                topMargin = ctx.dpi(2)
            })

            addView(cell, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1f))
            cells.add(cell)
            pills.add(pill)
            icons.add(icon)
            labels.add(label)
        }

        select(0, false)
    }

    fun select(index: Int, animate: Boolean = true) {
        if (tabs.isEmpty()) return
        val target = index.coerceIn(0, tabs.lastIndex)
        val changed = selectedIndex != target
        selectedIndex = target
        val still = Motion.reduced(context)

        tabs.forEachIndexed { i, _ ->
            val active = i == target
            pills[i].background = if (active) GradientDrawable().apply {
                setColor(Palette.withAlpha(Palette.accent, if (Palette.dark) 60 else 40))
                cornerRadius = context.dp(6f)
                setStroke(context.dpi(2), Palette.stroke)
            } else null
            icons[i].setTint(if (active) Palette.accent else Palette.ice)
            labels[i].setTextColor(if (active) Palette.text else Palette.muted)
            labels[i].typeface = Fonts.face(context, if (active) 2 else 1)
            cells[i].isSelected = active
            if (animate && changed && active && !still) {
                pills[i].scaleX = 0.7f
                pills[i].animate().scaleX(1f).setDuration(180).start()
            } else {
                pills[i].scaleX = 1f
            }
        }
    }
}
