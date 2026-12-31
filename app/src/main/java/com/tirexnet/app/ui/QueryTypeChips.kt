package com.tirexnet.app.ui

import android.content.Context
import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.view.ViewGroup
import android.widget.LinearLayout
import android.widget.TextView
import com.tirexnet.app.engine.QueryTypes

/**
 * Toggle-chip selector for TirexNet DNS query types.
 *
 * Every type (TXT NULL HTTPS SVCB AAAA CNAME MX SRV A) is its own button: tap to turn
 * it on/off independently, any non-empty subset is valid. Active chips show
 * their rotation order (1, 2, 3…) because the engine rotates in exactly
 * that order; turning a type on appends it to the end of the rotation.
 * The last active chip cannot be turned off — the engine needs one type —
 * and [onRejectedLast] lets the form explain that instead of failing later.
 *
 * Self-contained (no Palette/Kit dependency) so it can drop into the
 * decoder, manual-add and TirexNet DNS settings forms unchanged. Colours
 * follow the Paper & Burgundy app theme.
 */
class QueryTypeChips(
    context: Context,
    initial: List<String>,
    private val onChange: (List<String>) -> Unit,
    private val onRejectedLast: (() -> Unit)? = null
) : LinearLayout(context) {

    private var selected: List<String> =
        QueryTypes.parse(initial).ifEmpty { QueryTypes.DEFAULT }

    private val burgundy = Color.rgb(0x8E, 0x1F, 0x47)
    private val cream = Color.rgb(0xF7, 0xF1, 0xE3)
    private val ink = Color.rgb(0x24, 0x22, 0x1C)
    private val muted = Color.rgb(0x8A, 0x84, 0x74)

    init {
        orientation = VERTICAL
        render()
    }

    fun value(): List<String> = selected

    fun setValue(types: List<String>) {
        selected = QueryTypes.parse(types).ifEmpty { QueryTypes.DEFAULT }
        render()
    }

    private fun dpi(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun render() {
        removeAllViews()
        // Three rows of three — fits narrow phones, NULL/SVCB included.
        val rows = listOf(
            listOf("TXT", "NULL", "HTTPS"),
            listOf("SVCB", "AAAA", "CNAME"),
            listOf("MX", "SRV", "A")
        )
        for (rowTypes in rows) {
            val row = LinearLayout(context).apply { orientation = HORIZONTAL }
            for (type in rowTypes) {
                row.addView(chip(type), LayoutParams(0, dpi(48), 1f).apply {
                    setMargins(dpi(3), dpi(3), dpi(3), dpi(3))
                })
            }
            // Keep chip widths even on the short row.
            repeat(3 - rowTypes.size) {
                row.addView(android.view.View(context), LayoutParams(0, dpi(48), 1f))
            }
            addView(row, LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        val summary = TextView(context).apply {
            text = "Rotation: " + selected.joinToString(" → ") +
                if (selected.size == 1) "  (at least one type stays on)" else ""
            textSize = 11f
            setTextColor(muted)
            setPadding(dpi(4), dpi(6), dpi(4), 0)
        }
        addView(summary)
    }

    private fun chip(type: String): TextView {
        val order = selected.indexOf(type)
        val active = order >= 0
        return TextView(context).apply {
            text = if (active) "${order + 1} · $type" else type
            textSize = 13f
            gravity = Gravity.CENTER
            setTextColor(if (active) Color.WHITE else ink)
            typeface = android.graphics.Typeface.create(
                android.graphics.Typeface.DEFAULT,
                if (active) android.graphics.Typeface.BOLD else android.graphics.Typeface.NORMAL
            )
            background = GradientDrawable().apply {
                cornerRadius = dpi(14).toFloat()
                setColor(if (active) burgundy else cream)
                setStroke(dpi(2), if (active) burgundy else ink)
            }
            isClickable = true
            isFocusable = true
            contentDescription =
                "$type query type, " + if (active) "on, rotation ${order + 1}" else "off"
            setOnClickListener {
                val next = QueryTypes.toggle(selected, type)
                if (next == selected) {
                    // Tried to turn off the last active type.
                    onRejectedLast?.invoke()
                    return@setOnClickListener
                }
                selected = next
                render()
                onChange(selected)
            }
        }
    }
}
