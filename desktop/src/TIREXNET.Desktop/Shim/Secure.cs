using System.Security.Cryptography;
using System.Text;

namespace TIREXNET.Core;

/// <summary>
/// Linux / macOS replacement for the Windows DPAPI helper. Profiles and panel sessions are encrypted with AES-256-GCM using
/// a random key kept in a file that only the current user can read (mode 0600, inside a 0700 folder). That protects the
/// data from other local users and from copies of the data folder; it is not a hardware or keychain vault.
/// File layout: 'TXE1' | nonce(12) | tag(16) | ciphertext.
/// </summary>
public static class Secure
{
    private static readonly byte[] Magic = Encoding.ASCII.GetBytes("TXE1");
    private static readonly object Gate = new();
    private static byte[]? _key;

    private static string KeyPath => Path.Combine(AppPaths.DataDir, "master.key");

    private static byte[] Key()
    {
        lock (Gate)
        {
            if (_key != null) return _key;
            if (File.Exists(KeyPath))
            {
                var existing = File.ReadAllBytes(KeyPath);
                if (existing.Length == 32) return _key = existing;
            }
            var fresh = RandomNumberGenerator.GetBytes(32);
            var tmp = KeyPath + ".tmp";
            File.WriteAllBytes(tmp, fresh);
            try { if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch { /* best effort */ }
            File.Move(tmp, KeyPath, true);
            return _key = fresh;
        }
    }

    public static byte[] Protect(byte[] plain)
    {
        var nonce = RandomNumberGenerator.GetBytes(12);
        var tag = new byte[16];
        var cipher = new byte[plain.Length];
        using var gcm = new AesGcm(Key(), 16);
        gcm.Encrypt(nonce, plain, cipher, tag, Magic);
        var result = new byte[Magic.Length + 12 + 16 + cipher.Length];
        Buffer.BlockCopy(Magic, 0, result, 0, 4);
        Buffer.BlockCopy(nonce, 0, result, 4, 12);
        Buffer.BlockCopy(tag, 0, result, 16, 16);
        Buffer.BlockCopy(cipher, 0, result, 32, cipher.Length);
        return result;
    }

    public static byte[] Unprotect(byte[] data)
    {
        if (data.Length < 32 || !data.AsSpan(0, 4).SequenceEqual(Magic)) throw new CryptographicException("Unknown data format.");
        var nonce = data.AsSpan(4, 12).ToArray();
        var tag = data.AsSpan(16, 16).ToArray();
        var cipher = data.AsSpan(32).ToArray();
        var plain = new byte[cipher.Length];
        using var gcm = new AesGcm(Key(), 16);
        gcm.Decrypt(nonce, cipher, tag, plain, Magic);
        return plain;
    }

    public static void WriteEncrypted(string path, string plainText)
    {
        var data = Protect(Encoding.UTF8.GetBytes(plainText));
        var tmp = path + ".tmp";
        File.WriteAllBytes(tmp, data);
        try { if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite); } catch { /* best effort */ }
        File.Move(tmp, path, true);
    }

    /// <summary>Returns null when the file is missing. A file that cannot be decrypted is moved aside and reported via <paramref name="corrupt"/>.</summary>
    public static string? ReadEncrypted(string path, out bool corrupt)
    {
        corrupt = false;
        if (!File.Exists(path)) return null;
        try
        {
            return Encoding.UTF8.GetString(Unprotect(File.ReadAllBytes(path)));
        }
        catch (Exception ex) when (ex is CryptographicException or IOException)
        {
            corrupt = true;
            try { File.Move(path, path + ".unreadable", true); } catch { /* ignore */ }
            return null;
        }
    }
}
