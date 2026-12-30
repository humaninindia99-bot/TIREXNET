namespace TIREXNET.Core.Parsing;

/// <summary>
/// Link types the Android app understands but that have no Windows runtime in this build. They are recognised so the user
/// gets an exact explanation instead of "unrecognized entry" - and are never imported, so nothing is shown as supported
/// that cannot run. Every other Android format (MasterDNS, StormDNS, CottenDNS, Patterniha, MHRV, DNS Changer, Soar, …)
/// has a Windows engine and imports normally.
/// </summary>
public static class AndroidOnlyLinks
{
    private static readonly (string Scheme, string Engine, string Why)[] Table =
    {
        ("slipnet-bundle-enc://", "SlipNet encrypted bundle", "Encrypted SlipNet bundles are not supported yet; import the individual slipnet:// links."),
    };

    public static bool TryIdentify(string line, out string engine, out string message)
    {
        foreach (var (scheme, name, why) in Table)
            if (line.TrimStart().StartsWith(scheme, StringComparison.OrdinalIgnoreCase))
            {
                engine = name;
                message = $"{name} link recognised, but it cannot run on Windows yet. {why} It was not imported (it works in the Android app).";
                return true;
            }
        engine = "";
        message = "";
        return false;
    }
}
