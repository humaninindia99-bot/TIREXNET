namespace TIREXNET.Core;

/// <summary>Authenticode is a Windows signature format; the Linux / macOS apps never install Windows updates, so nothing is ever "trusted" here.</summary>
public static class Authenticode
{
    public static bool IsTrusted(string path, out string signer)
    {
        signer = "";
        return false;
    }
}
