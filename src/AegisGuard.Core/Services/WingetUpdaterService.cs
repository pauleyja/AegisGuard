using System.Text.RegularExpressions;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// Automated Software Patch Updater backed by Windows Package Manager (winget).
/// Scans outdated third-party software and applies silent patches to close vulnerability windows.
/// </summary>
public sealed class WingetUpdaterService : ISoftwareUpdaterService
{
    private readonly IShellRunner _shell;
    private readonly IIncidentStore _store;

    public WingetUpdaterService(IShellRunner shell, IIncidentStore store)
    {
        _shell = shell;
        _store = store;
    }

    public async Task<IReadOnlyList<OutdatedApp>> CheckOutdatedAppsAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return Array.Empty<OutdatedApp>();

        var result = await _shell.RunProcessAsync(
            "winget",
            "upgrade --include-unknown --accept-source-agreements --disable-interactivity",
            TimeSpan.FromSeconds(45),
            ct).ConfigureAwait(false);

        if (string.IsNullOrWhiteSpace(result.StdOut))
            return Array.Empty<OutdatedApp>();

        return ParseWingetUpgradeTable(result.StdOut);
    }

    public async Task<OperationResult> UpgradeAppAsync(string appId, CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return OperationResult.Fail("Winget software updates require Windows 10/11.");

        if (string.IsNullOrWhiteSpace(appId))
            return OperationResult.Fail("Invalid application ID.");

        var result = await _shell.RunProcessAsync(
            "winget",
            $"upgrade --id \"{appId}\" --exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity",
            TimeSpan.FromMinutes(5),
            ct).ConfigureAwait(false);

        if (!result.Succeeded)
        {
            return OperationResult.Fail($"Upgrade failed for {appId}: {(string.IsNullOrWhiteSpace(result.StdErr) ? result.StdOut : result.StdErr).Trim()}");
        }

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Software Updater",
            Severity = RiskLevel.Clean,
            Title = $"Patched application '{appId}'",
            Details = "Updated silently via Windows Package Manager (winget).",
            Resolved = true
        }, ct).ConfigureAwait(false);

        return OperationResult.Ok($"Successfully updated {appId}.");
    }

    public async Task<OperationResult> UpgradeAllAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return OperationResult.Fail("Winget software updates require Windows 10/11.");

        var result = await _shell.RunProcessAsync(
            "winget",
            "upgrade --all --silent --accept-package-agreements --accept-source-agreements --disable-interactivity",
            TimeSpan.FromMinutes(10),
            ct).ConfigureAwait(false);

        if (!result.Succeeded && !result.StdOut.Contains("Successfully installed", StringComparison.OrdinalIgnoreCase))
        {
            return OperationResult.Fail($"Bulk update encountered errors: {(string.IsNullOrWhiteSpace(result.StdErr) ? result.StdOut : result.StdErr).Trim()}");
        }

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Software Updater",
            Severity = RiskLevel.Clean,
            Title = "Bulk application patch cycle completed",
            Details = "Executed silent winget upgrade across outdated apps.",
            Resolved = true
        }, ct).ConfigureAwait(false);

        return OperationResult.Ok("All eligible outdated applications have been updated.");
    }

    /// <summary>
    /// Parses column-aligned `winget upgrade` stdout robustly, skipping spinner lines and summary footers.
    /// </summary>
    public static List<OutdatedApp> ParseWingetUpgradeTable(string output)
    {
        var apps = new List<OutdatedApp>();
        if (string.IsNullOrWhiteSpace(output))
            return apps;

        var lines = output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        var separatorIndex = -1;

        for (var i = 0; i < lines.Length; i++)
        {
            var trimmed = lines[i].Trim();
            if (trimmed.Length >= 10 && trimmed.All(c => c == '-' || c == '─'))
            {
                separatorIndex = i;
                break;
            }
        }

        if (separatorIndex < 1)
            return apps;

        for (var i = separatorIndex + 1; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (string.IsNullOrWhiteSpace(line))
                continue;

            // Stop at footer like "3 upgrades available." or "The following packages..."
            if (Regex.IsMatch(line, @"^\d+\s+upgrade", RegexOptions.IgnoreCase) ||
                line.StartsWith("The following", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("No installed", StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            // Split on 2+ spaces since winget formats fixed-width columns separated by multiple spaces.
            var cols = Regex.Split(line, @"\s{2,}")
                .Select(c => c.Trim())
                .Where(c => !string.IsNullOrEmpty(c))
                .ToArray();

            if (cols.Length < 4)
                continue;

            // Typical layout: [Name, Id, Version, Available, Source?]
            var name = cols[0];
            var id = cols[1];
            var installed = cols[2];
            var available = cols[3];
            var source = cols.Length >= 5 ? cols[4] : "winget";

            if (string.Equals(installed, available, StringComparison.OrdinalIgnoreCase))
                continue;

            apps.Add(new OutdatedApp
            {
                Name = name,
                Id = id,
                InstalledVersion = installed,
                AvailableVersion = available,
                Source = source,
                IsSelected = true
            });
        }

        return apps;
    }
}
