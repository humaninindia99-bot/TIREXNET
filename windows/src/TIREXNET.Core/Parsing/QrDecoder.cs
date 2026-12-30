using ZXing;
using ZXing.Common;
using ZXing.QrCode;

namespace TIREXNET.Core.Parsing;

/// <summary>
/// QR decoding for "add profile by scanning": pure-managed ZXing over raw pixels, so the
/// same code path serves an image file, a pasted image and webcam frames, and is unit-tested.
/// </summary>
public static class QrDecoder
{
    /// <summary>Decodes the first QR code in a grayscale image (1 byte per pixel), or null.</summary>
    public static string? DecodeGrayscale(byte[] luminance, int width, int height)
    {
        if (luminance == null || width <= 0 || height <= 0 || luminance.Length < width * height)
            return null;
        var inverted = luminance.Select(b => (byte)(255 - b)).ToArray();
        return Decode(new PlanarYUVLuminanceSource(luminance, width, height, 0, 0, width, height, false)) ??
               Decode(new PlanarYUVLuminanceSource(inverted, width, height, 0, 0, width, height, false));
    }

    /// <summary>Decodes the first QR code in an RGB/BGR(A) image, or null.</summary>
    public static string? DecodeRgb(byte[] pixels, int width, int height, int bytesPerPixel, bool bgr = true)
    {
        if (pixels == null || width <= 0 || height <= 0 || bytesPerPixel is < 3 or > 4 ||
            pixels.Length < width * height * bytesPerPixel)
            return null;
        var luminance = new byte[width * height];
        for (var i = 0; i < luminance.Length; i++)
        {
            var offset = i * bytesPerPixel;
            int r = pixels[offset + (bgr ? 2 : 0)];
            int g = pixels[offset + 1];
            int b = pixels[offset + (bgr ? 0 : 2)];
            luminance[i] = (byte)((r * 299 + g * 587 + b * 114) / 1000);
        }
        return DecodeGrayscale(luminance, width, height);
    }

    private static string? Decode(LuminanceSource source)
    {
        var reader = new QRCodeReader();
        var hints = new Dictionary<DecodeHintType, object>
        {
            [DecodeHintType.TRY_HARDER] = true,
            [DecodeHintType.POSSIBLE_FORMATS] = new[] { BarcodeFormat.QR_CODE },
        };
        try
        {
            var bitmap = new BinaryBitmap(new HybridBinarizer(source));
            var result = reader.decode(bitmap, hints);
            return string.IsNullOrWhiteSpace(result?.Text) ? null : result.Text.Trim();
        }
        catch (ReaderException)
        {
            return null; // no QR code in this image
        }
    }
}
