using System.IO;
using TIREXNET.Core;
using TIREXNET.Core.Engines;
using Xunit;

namespace TIREXNET.Tests;

/// <summary>A process that fails instantly must still report its real error line (regression: only the banner was shown).</summary>
public class ProcessTailTests
{
    [Fact]
    public async Task InstantFailure_ReportsTheErrorLine_NotJustTheBanner()
    {
        var cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        var p = ManagedProcess.Start("test", cmd, new[] { "/c", "echo Xray 1.0 (Xray, Penetrates Everything.) & echo real-error-line 1>&2 & exit /b 3" });
        for (var i = 0; i < 100 && p.IsRunning; i++) await Task.Delay(50);
        var lines = p.LastLines();
        Assert.Contains("real-error-line", lines);
        Assert.DoesNotContain("Penetrates Everything", lines);
        Assert.Equal(3, p.ExitCode);
        p.Dispose();
    }
}
