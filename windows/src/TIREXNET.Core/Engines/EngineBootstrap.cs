using System.IO.Compression;
using System.Runtime.InteropServices;
using TIREXNET.Core.Models;

namespace TIREXNET.Core.Engines;

/// <summary>
/// Real fallback for a missing engine runtime (e.g. the standalone TIREXNET.exe
/// run without its engines folder, or an older package built before an engine
/// existed): download the official portable package for this architecture from
/// the fixed windows-latest release and extract only its engines\ tree next to
/// the app (or into the per-user data folder when the install dir is not
/// writable; AppPaths then resolves engines from there). Nothing is faked: if
/// the download fails, the caller still reports the runtime as missing.
/// </summary>
public static class EngineBootstrap
{
    public const string ReleaseBase =
        "https://github.com/humaninindia99-bot/TIREXNET/releases/download/windows-latest";

    /// <summary>Opt-out for tests/offline installs: TIREXNET_NO_ENGINE_DOWNLOAD=1
    /// keeps a missing runtime missing instead of downloading the portable zip.</summary>
    public static bool DownloadDisabled =>
        Environment.GetEnvironmentVariable("TIREXNET_NO_ENGINE_DOWNLOAD") == "1";

    /// <summary>Engines that can be restored this way (all ship inside the portable zip).</summary>
    public static bool CanRestore(EngineKind kind) => kind is
        EngineKind.SlipNet or EngineKind.MasterDns or EngineKind.CottenDns or
        EngineKind.StormDns or EngineKind.TheFeed or EngineKind.Xray or EngineKind.Mhrv;

    public static string ArchToken(Architecture arch) => arch switch
    {
        Architecture.X86 => "x86",
        Architecture.Arm64 => "arm64",
        _ => "x64",
    };

    public static string PortableUrl(string arch) =>
        $"{ReleaseBase}/TIREXNET-Windows-{arch}-Portable.zip";

    /// <summary>True for zip entries that belong to the engines tree (zip-slip safe).</summary>
    public static bool IsEngineEntry(string entryName, out string relative)
    {
        relative = "";
        var name = entryName.Replace('\\', '/').TrimStart('/');
        // Portable layout: TIREXNET/engines/... (a bare engines/... is also accepted).
        var idx = name.IndexOf("engines/", StringComparison.OrdinalIgnoreCase);
        if (idx < 0) return false;
        if (idx > 0 && !name[..idx].EndsWith('/')) return false;
        relative = name[(idx + "engines/".Length)..];
        if (relative.Length == 0 || relative.EndsWith('/')) return false;
        if (relative.Split('/').Any(part => part is ".." or "." or "")) return false;
        return true;
    }

    /// <summary>Downloads and installs the engines tree; returns true when the runtime exists afterwards.</summary>
    public static async Task<bool> TryRestoreAsync(EngineKind kind, CancellationToken ct)
    {
        if (DownloadDisabled) return EngineCatalog.IsRuntimeAvailable(kind);
        if (!CanRestore(kind) || EngineCatalog.IsRuntimeAvailable(kind)) return EngineCatalog.IsRuntimeAvailable(kind);
        var arch = ArchToken(RuntimeInformation.ProcessArchitecture);
        var url = PortableUrl(arch);
        Log.Info($"Engine runtime for {kind} is missing; downloading official {arch} portable package to restore engines.");
        var tmp = Path.Combine(Path.GetTempPath(), "tirexnet-engines-" + Guid.NewGuid().ToString("N") + ".zip");
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("TIREXNET");
            await using (var src = await http.GetStreamAsync(url, ct).ConfigureAwait(false))
            await using (var dst = File.Create(tmp))
                await src.CopyToAsync(dst, ct).ConfigureAwait(false);

            // Prefer next to the exe; fall back to per-user data (AppPaths checks both).
            foreach (var root in new[] { AppPaths.AppDir, AppPaths.DataDir })
            {
                try
                {
                    var enginesRoot = Path.Combine(root, "engines");
                    Directory.CreateDirectory(enginesRoot);
                    using var zip = ZipFile.OpenRead(tmp);
                    var extracted = 0;
                    foreach (var entry in zip.Entries)
                    {
                        if (!IsEngineEntry(entry.FullName, out var rel)) continue;
                        var target = Path.GetFullPath(Path.Combine(enginesRoot, rel.Replace('/', Path.DirectorySeparatorChar)));
                        if (!target.StartsWith(Path.GetFullPath(enginesRoot) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                            continue;
                        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                        entry.ExtractToFile(target, overwrite: true);
                        extracted++;
                    }
                    Log.Info($"Restored {extracted} engine files into {enginesRoot}.");
                    if (EngineCatalog.IsRuntimeAvailable(kind)) return true;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    Log.Warn($"Engine restore into {root} failed: {ex.Message}");
                }
            }
            return EngineCatalog.IsRuntimeAvailable(kind);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException)
        {
            Log.Warn($"Engine restore download failed: {ex.Message}");
            return false;
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch (IOException) { }
        }
    }
}
