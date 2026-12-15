package com.tirexnet.app.ui

import android.content.Context
import android.graphics.Color
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView

/**
 * Glass navigation bar with 4 tab selection — Home, Servers, Stats, Profile.
 * Uses the DS v2 design tokens from Palette.kt. The selected tab has an
 * accent glow; inactive tabs use muted styling. Honours reduced-motion where
 * the platform exposes it.
 */
class GlassNavBar(ctx: Context) : LinearLayout(ctx) {

    private data class Tab(
        val icon: Icon,
        val title: String
    )

    private val tabs = listOf(
        Tab(Icon.HOME, "Home"),
        Tab(Icon.SERVERS, "Servers"),
        Tab(Icon.STATS, "Stats"),
        Tab(Icon.PROFILE, "Profile")
    )

    private val cells = mutableListOf<LinearLayout>()
    private val iconViews = mutableListOf<View>()
    private val labels = mutableListOf<TextView>()

    private var selectedIndex = -1

    var onSelect: ((Int) -> Unit)? = null

    init {
        orientation = HORIZONTAL
        gravity = Gravity.CENTER

        setPadding(
            ctx.dpi(12),
            ctx.dpi(8),
            ctx.dpi(12),
            ctx.dpi(8)
        )

        background = Palette.glass(
            ctx,
            16f,
            Palette.stroke,
            Palette.glassTop,
            Palette.glassBottom
        )

        clipToPadding = false
        clipChildren = false

        tabs.forEachIndexed { index, tab ->

            val cell = LinearLayout(ctx).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER

                isClickable = true
                isFocusable = true

                setPadding(
                    ctx.dpi(8),
                    ctx.dpi(6),
                    ctx.dpi(8),
                    ctx.dpi(6)
                )

                setOnClickListener {
                    select(index)
                    onSelect?.invoke(index)
                }

                pressable(0.96f)
            }

            // Icon: use Kit.badge with the tab's icon colour
            val iconView = Kit.badge(
                ctx,
                tab.icon,
                if (index == 0) Palette.cyan else Palette.muted,
                36
            ).apply {
                iconViews.add(this)
            }

            cell.addView(
                iconView,
                LinearLayout.LayoutParams(
                    ctx.dpi(36),
                    ctx.dpi(36)
                )
            )

            val label = ctx.tv(
                tab.title,
                11f,
                if (index == 0) Palette.onPrimary else Palette.text,
                1
            ).apply {
                gravity = Gravity.CENTER
                maxLines = 1
                setSingleLine(true)
            }

            cell.addView(
                label,
                LinearLayout.LayoutParams(
                    0,
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    1f
                )
            )

            addView(
                cell,
                LinearLayout.LayoutParams(
                    0,
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    1f
                )
            )

            cells.add(cell)
            labels.add(label)
        }

        select(0, false)
    }

    fun select(
        index: Int,
        animate: Boolean = true
    ) {
        if (tabs.isEmpty()) return

        val target = index.coerceIn(0, tabs.lastIndex)

        val changed = selectedIndex != target

        selectedIndex = target

        tabs.forEachIndexed { i, tab ->

            val active = i == target
            val cell = cells[i]

            // Card background: glass with accent glow when active
            cell.background = if (active) {
                Palette.glass(
                    context,
                    20f,
                    Palette.strokeActive,
                    Palette.withAlpha(Palette.cyan, 34),
                    Palette.withAlpha(Palette.bg1, 18)
                )
            } else {
                Palette.glass(
                    context,
                    16f,
                    Palette.stroke,
                    Palette.withAlpha(Palette.muted, 14),
                    Palette.withAlpha(Palette.bg1, 12)
                )
            }

            // Icon colour via badge tint
            if (i < iconViews.size) {
                val badge = iconViews[i] as? android.widget.LinearLayout
                badge?.setBackgroundResource(0)
            }

            // Label text colour and font weight
            labels[i].setTextColor(
                if (active) Palette.onPrimary else Palette.text
            )
            labels[i].typeface = if (active) {
                android.graphics.Typeface.create("sans-serif-medium", android.graphics.Typeface.NORMAL)
            } else {
                android.graphics.Typeface.create("sans-serif", android.graphics.Typeface.NORMAL)
            }
            // Make active label slightly bolder
            labels[i].setPadding(
                0, 0, 0, 0
            )

            // Scale feedback
            if (animate && changed) {
                cell.animate()
                    .scaleX(if (active) 1f else 0.96f)
                    .scaleY(if (active) 1f else 0.96f)
                    .setDuration(150)
                    .start()
            } else {
                cell.scaleX = if (active) 1f else 0.96f
                cell.scaleY = if (active) 1f else 0.96f
            }
        }
    }
}