package com.tirexnet.app

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Color
import android.os.Bundle
import android.view.Gravity
import android.view.ViewGroup
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.journeyapps.barcodescanner.BarcodeCallback
import com.journeyapps.barcodescanner.BarcodeResult
import com.journeyapps.barcodescanner.DecoratedBarcodeView
import com.tirexnet.app.engine.ConfigDetector
import com.tirexnet.app.engine.ConfigEngine
import com.tirexnet.app.engine.ManualProfileDecoder
import com.tirexnet.app.ui.Icon
import com.tirexnet.app.ui.Kit
import com.tirexnet.app.ui.Palette
import com.tirexnet.app.ui.dpi
import com.tirexnet.app.ui.tv

/**
 * Live QR scanner for adding a config (VLESS, tirexnet://, SlipNet and every
 * other supported format). Uses the zxing-android-embedded view already in
 * the app; the decoded text is returned to MainActivity, which shows the
 * full structured decoder before anything is saved.
 *
 * Results: RESULT_OK + [EXTRA_QR_TEXT], [RESULT_CAMERA_DENIED] when the
 * camera permission is refused, [RESULT_INVALID_QR] is reserved for callers
 * that pre-validate; cancellation is a plain RESULT_CANCELED.
 */
class QrScanActivity : Activity() {

    private var barcodeView: DecoratedBarcodeView? = null
    private var status: TextView? = null
    private var handled = false
    private var torchOn = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Palette.bg0)
        }
        val bar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dpi(16), dpi(12), dpi(16), dpi(8))
        }
        val titles = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        titles.addView(tv("Scan QR", 22f, Palette.text, 2))
        titles.addView(tv("QR کانفیگ را جلوی دوربین بگیر — VLESS، TirexNet، SlipNet و بقیه فرمت‌ها",
            12f, Palette.muted, 0).apply { setSingleLine(false); maxLines = 2 })
        bar.addView(titles, LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f))
        root.addView(bar, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        val frame = FrameLayout(this).apply {
            setPadding(dpi(16), dpi(8), dpi(16), dpi(8))
        }
        val scanner = DecoratedBarcodeView(this)
        barcodeView = scanner
        scanner.setStatusText("QR را داخل کادر نگه دار")
        frame.addView(scanner, FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT))
        root.addView(frame, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))

        val statusText = tv("", 12.5f, Palette.muted, 1).apply {
            gravity = Gravity.CENTER
            setSingleLine(false)
            maxLines = 3
            setPadding(dpi(20), dpi(4), dpi(20), dpi(4))
        }
        status = statusText
        root.addView(statusText, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))

        // Two actions per row so labels never clip on narrow phones.
        val actions = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(dpi(16), dpi(8), dpi(16), dpi(16))
        }
        actions.addView(Kit.ghostButton(this, "QR image from gallery") { pickGallery() },
            LinearLayout.LayoutParams(0, dpi(52), 1f).apply { rightMargin = dpi(5) })
        actions.addView(Kit.ghostButton(this, "Flashlight") { toggleTorch() },
            LinearLayout.LayoutParams(0, dpi(52), 1f).apply { leftMargin = dpi(5); rightMargin = dpi(5) })
        actions.addView(Kit.ghostButton(this, "Cancel") { finish() },
            LinearLayout.LayoutParams(0, dpi(52), 1f).apply { leftMargin = dpi(5) })
        root.addView(actions, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        setContentView(root)

        scanner.decodeContinuous(object : BarcodeCallback {
            override fun barcodeResult(result: BarcodeResult) {
                val text = result.text?.trim().orEmpty()
                if (text.isEmpty() || handled) return
                if (!isSupportedConfig(text)) {
                    status?.text = "این QR یک کانفیگ پشتیبانی‌شده نیست. QR دیگری را امتحان کن."
                    status?.setTextColor(Palette.red)
                    // Keep scanning: a wrong QR must not end the flow.
                    scanner.postDelayed({ if (!handled) status?.text = "" }, 2600)
                    return
                }
                handled = true
                scanner.pause()
                setResult(RESULT_OK, Intent().putExtra(EXTRA_QR_TEXT, text))
                finish()
            }

            override fun possibleResultPoints(resultPoints: MutableList<com.google.zxing.ResultPoint>) = Unit
        })

        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            status?.text = "برای اسکن زنده اجازه دوربین لازم است."
            requestPermissions(arrayOf(Manifest.permission.CAMERA), CAMERA_REQUEST)
        }
    }

    private fun isSupportedConfig(text: String): Boolean {
        if (text.startsWith("tirexnet://share/", true) ||
            text.startsWith("slipnet-bundle-enc://", true) ||
            text.startsWith("slipnet-enc://", true)) return true
        if (ConfigDetector.detect(text) != ConfigEngine.UNKNOWN) return true
        return ManualProfileDecoder.decode(text)?.values?.isNotEmpty() == true
    }

    private fun pickGallery() {
        val intent = Intent(Intent.ACTION_GET_CONTENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "image/*"
        }
        @Suppress("DEPRECATION")
        startActivityForResult(Intent.createChooser(intent, "QR image"), PICK_QR_IMAGE)
    }

    private fun toggleTorch() {
        torchOn = !torchOn
        if (torchOn) barcodeView?.setTorchOn() else barcodeView?.setTorchOff()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != PICK_QR_IMAGE) return
        val uri = data?.data
        if (resultCode != RESULT_OK || uri == null) return
        status?.text = "در حال خواندن QR از عکس…"
        Thread {
            val text = runCatching {
                contentResolver.openInputStream(uri)?.use { stream ->
                    val bitmap = android.graphics.BitmapFactory.decodeStream(stream)
                        ?: return@use null
                    QrImageDecoder.decode(bitmap)
                }
            }.getOrNull()
            runOnUiThread {
                if (isFinishing || isDestroyed) return@runOnUiThread
                when {
                    text.isNullOrBlank() -> {
                        status?.text = "در این عکس QR خوانایی پیدا نشد. عکس واضح‌تری انتخاب کن."
                        status?.setTextColor(Palette.red)
                    }
                    !isSupportedConfig(text) -> {
                        status?.text = "این QR یک کانفیگ پشتیبانی‌شده نیست."
                        status?.setTextColor(Palette.red)
                    }
                    else -> {
                        handled = true
                        setResult(RESULT_OK, Intent().putExtra(EXTRA_QR_TEXT, text))
                        finish()
                    }
                }
            }
        }.start()
    }

    override fun onRequestPermissionsResult(
        requestCode: Int, permissions: Array<out String>, grantResults: IntArray
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode != CAMERA_REQUEST) return
        if (grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
            status?.text = ""
            barcodeView?.resume()
        } else {
            // Clear message + gallery fallback stays available on this screen.
            status?.text = "اجازه دوربین داده نشد. می‌توانی «QR image from gallery» را بزنی و عکس QR را انتخاب کنی، یا از تنظیمات گوشی اجازه دوربین را فعال کنی."
            status?.setTextColor(Palette.red)
            setResult(RESULT_CAMERA_DENIED)
        }
    }

    override fun onResume() {
        super.onResume()
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            barcodeView?.resume()
        }
    }

    override fun onPause() {
        barcodeView?.pause()
        super.onPause()
    }

    companion object {
        const val EXTRA_QR_TEXT = "qr_text"
        const val RESULT_CAMERA_DENIED = 9101
        const val RESULT_INVALID_QR = 9102
        private const val CAMERA_REQUEST = 9103
        private const val PICK_QR_IMAGE = 9104
    }
}

/** QR decoding from a still image (gallery pick). Pure zxing-core, unit-testable. */
object QrImageDecoder {

    fun decode(bitmap: Bitmap): String? {
        val scaled = scaleDown(bitmap, 1600)
        val width = scaled.width
        val height = scaled.height
        val pixels = IntArray(width * height)
        scaled.getPixels(pixels, 0, width, 0, 0, width, height)
        return decodePixels(pixels, width, height)
    }

    fun decodePixels(pixels: IntArray, width: Int, height: Int): String? {
        val hints = mapOf(
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
            DecodeHintType.TRY_HARDER to true,
            DecodeHintType.CHARACTER_SET to "UTF-8"
        )
        val reader = MultiFormatReader()
        // Normal, then inverted (dark-mode QR screenshots).
        for (invert in listOf(false, true)) {
            val source = RGBLuminanceSource(width, height,
                if (invert) pixels.map { it xor 0x00FFFFFF }.toIntArray() else pixels)
            val binary = BinaryBitmap(HybridBinarizer(source))
            val result = runCatching { reader.decode(binary, hints) }.getOrNull()
            if (result != null && result.text.isNotBlank()) return result.text.trim()
            reader.reset()
        }
        return null
    }

    private fun scaleDown(bitmap: Bitmap, maxSide: Int): Bitmap {
        val longest = maxOf(bitmap.width, bitmap.height)
        if (longest <= maxSide) return bitmap
        val ratio = maxSide.toFloat() / longest
        return Bitmap.createScaledBitmap(bitmap,
            (bitmap.width * ratio).toInt().coerceAtLeast(1),
            (bitmap.height * ratio).toInt().coerceAtLeast(1), true)
    }
}
