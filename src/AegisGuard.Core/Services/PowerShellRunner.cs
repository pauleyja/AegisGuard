using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using AegisGuard.Core.Abstractions;

namespace AegisGuard.Core.Services;

public sealed class PowerShellRunner : IShellRunner
{
    public bool IsWindows => RuntimeInformation.IsOSPlatform(OSPlatform.Windows);

    public bool IsElevated
    {
        get
        {
            if (!IsWindows)
                return false;

            try
            {
#pragma warning disable CA1416
                using var identity = WindowsIdentity.GetCurrent();
                var principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
#pragma warning restore CA1416
            }
            catch
            {
                return false;
            }
        }
    }

    public Task<ShellResult> RunPowerShellAsync(string script, TimeSpan? timeout = null, CancellationToken ct = default)
    {
        if (!IsWindows)
        {
            return Task.FromResult(new ShellResult(
                ExitCode: 1,
                StdOut: string.Empty,
                StdErr: "PowerShell Windows security cmdlets require Windows 10/11."));
        }

        // Encode script as UTF-16LE Base64 to completely eliminate command-line quoting/escaping bugs.
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        var args = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}";
        return RunProcessAsync("powershell.exe", args, timeout ?? TimeSpan.FromSeconds(45), ct);
    }

    public async Task<ShellResult> RunProcessAsync(
        string fileName,
        string arguments,
        TimeSpan? timeout = null,
        CancellationToken ct = default)
    {
        var effectiveTimeout = timeout ?? TimeSpan.FromSeconds(30);
        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8
            }
        };

        try
        {
            if (!process.Start())
            {
                return new ShellResult(1, string.Empty, $"Failed to start process '{fileName}'.");
            }
        }
        catch (Exception ex)
        {
            return new ShellResult(1, string.Empty, ex.Message);
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(effectiveTimeout);

        var stdoutTask = process.StandardOutput.ReadToEndAsync(timeoutCts.Token);
        var stderrTask = process.StandardError.ReadToEndAsync(timeoutCts.Token);

        try
        {
            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            var stdout = await stdoutTask.ConfigureAwait(false);
            var stderr = await stderrTask.ConfigureAwait(false);
            return new ShellResult(process.ExitCode, stdout, stderr, TimedOut: false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            try
            {
                if (!process.HasExited)
                    process.Kill(entireProcessTree: true);
            }
            catch
            {
                // Best-effort process cleanup on timeout.
            }

            return new ShellResult(-1, string.Empty, $"Command '{fileName}' timed out after {effectiveTimeout.TotalSeconds:F0}s.", TimedOut: true);
        }
    }
}
