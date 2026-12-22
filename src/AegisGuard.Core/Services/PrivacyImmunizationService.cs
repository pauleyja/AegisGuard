using System.Text;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// System-wide Privacy, Adware &amp; Tracking Immunization service.
/// Manages a clean, reversible blocklist section inside the Windows hosts file and applies
/// OS-level privacy hardening against advertising trackers and telemetry.
/// </summary>
public sealed class PrivacyImmunizationService : IPrivacyImmunizationService
{
    private const string BeginMarker = "# BEGIN AEGISGUARD IMMUNIZATION";
    private const string EndMarker = "# END AEGISGUARD IMMUNIZATION";

    private readonly IShellRunner _shell;
    private readonly IIncidentStore _store;
    private readonly string _hostsFilePath;

    // Curated tracking, malvertising, browser-hijack, telemetry & cryptomining domains
    private static readonly IReadOnlyList<string> ManagedBlocklist =
    [
        "coinhive.com",
        "coin-hive.com",
        "authedmine.com",
        "cryptoloot.pro",
        "minero.cc",
        "webminepool.com",
        "jsecoin.com",
        "adservice.googleadservices.com",
        "pagead2.googlesyndication.com",
        "doubleclick.net",
        "ad.doubleclick.net",
        "stats.g.doubleclick.net",
        "ads.yahoo.com",
        "analytics.yahoo.com",
        "ads.pubmatic.com",
        "adnxs.com",
        "ib.adnxs.com",
        "outbrain.com",
        "widgets.outbrain.com",
        "taboola.com",
        "trc.taboola.com",
        "scorecardresearch.com",
        "sb.scorecardresearch.com",
        "quantserve.com",
        "pixel.quantserve.com",
        "criteo.com",
        "static.criteo.net",
        "rubiconproject.com",
        "fastlane.rubiconproject.com",
        "openx.net",
        "casalemedia.com",
        "popads.net",
        "popcash.net",
        "propellerads.com",
        "onclickads.net",
        "revcontent.com",
        "mgid.com",
        "telemetry.microsoft.com",
        "vortex.data.microsoft.com",
        "watson.telemetry.microsoft.com",
        "oca.telemetry.microsoft.com",
        "ads.msn.com",
        "rad.msn.com",
        "pixel.advertising.com",
        "tracking.miui.com"
    ];

    public PrivacyImmunizationService(IShellRunner shell, IIncidentStore store, string? customHostsPath = null)
    {
        _shell = shell;
        _store = store;
        _hostsFilePath = string.IsNullOrWhiteSpace(customHostsPath)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts")
            : customHostsPath;
    }

    public IReadOnlyList<string> GetManagedBlocklistDomains() => ManagedBlocklist;

    public async Task<ImmunizationStatus> GetStatusAsync(CancellationToken ct = default)
    {
        var hostsImmunized = false;
        var blockedCount = 0;

        if (File.Exists(_hostsFilePath))
        {
            try
            {
                var content = await File.ReadAllTextAsync(_hostsFilePath, ct).ConfigureAwait(false);
                if (content.Contains(BeginMarker, StringComparison.Ordinal) &&
                    content.Contains(EndMarker, StringComparison.Ordinal))
                {
                    hostsImmunized = true;
                    var start = content.IndexOf(BeginMarker, StringComparison.Ordinal);
                    var end = content.IndexOf(EndMarker, start, StringComparison.Ordinal);
                    if (end > start)
                    {
                        var section = content[start..end];
                        blockedCount = section.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
                            .Count(l => l.TrimStart().StartsWith("0.0.0.0 ", StringComparison.Ordinal));
                    }
                }
            }
            catch
            {
            }
        }

        var adIdDisabled = false;
        var telemetryReduced = false;

        if (_shell.IsWindows)
        {
            const string script = """
                $ErrorActionPreference = 'SilentlyContinue'
                $ad = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' -Name Enabled).Enabled
                $tailored = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' -Name TailoredExperiencesWithDiagnosticDataEnabled).TailoredExperiencesWithDiagnosticDataEnabled
                "$($ad -eq 0)|$($tailored -eq 0)"
                """;
            var res = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
            if (res.Succeeded && !string.IsNullOrWhiteSpace(res.StdOut))
            {
                var parts = res.StdOut.Trim().Split('|');
                if (parts.Length == 2)
                {
                    adIdDisabled = parts[0].Equals("True", StringComparison.OrdinalIgnoreCase);
                    telemetryReduced = parts[1].Equals("True", StringComparison.OrdinalIgnoreCase);
                }
            }
        }

        return new ImmunizationStatus
        {
            HostsImmunized = hostsImmunized,
            BlockedDomainCount = blockedCount,
            AdvertisingIdDisabled = adIdDisabled,
            TelemetryReduced = telemetryReduced,
            HostsFilePath = _hostsFilePath,
            Summary = hostsImmunized
                ? $"System immunized: {blockedCount} tracking, adware & cryptomining domains blocked at the OS hosts layer."
                : "System hosts immunization is not yet active. Click Immunize System to block trackers & malvertising system-wide."
        };
    }

    public async Task<OperationResult> ApplyHostsImmunizationAsync(CancellationToken ct = default)
    {
        try
        {
            var dir = Path.GetDirectoryName(_hostsFilePath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            var existing = File.Exists(_hostsFilePath)
                ? await File.ReadAllTextAsync(_hostsFilePath, ct).ConfigureAwait(false)
                : string.Empty;

            var cleaned = StripManagedSection(existing);
            var sb = new StringBuilder(cleaned.TrimEnd());
            if (sb.Length > 0)
                sb.AppendLine().AppendLine();

            sb.AppendLine(BeginMarker);
            sb.AppendLine($"# Managed by AegisGuard Privacy Shield ({DateTime.UtcNow:yyyy-MM-dd})");
            foreach (var domain in ManagedBlocklist)
            {
                sb.AppendLine($"0.0.0.0 {domain}");
            }
            sb.AppendLine(EndMarker);

            await File.WriteAllTextAsync(_hostsFilePath, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), ct).ConfigureAwait(false);

            if (_shell.IsWindows)
            {
                await _shell.RunProcessAsync("ipconfig", "/flushdns", TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
            }

            await _store.RecordAsync(new IncidentEvent
            {
                Module = "Privacy Immunization",
                Severity = RiskLevel.Clean,
                Title = $"Immunized system hosts file ({ManagedBlocklist.Count} domains blocked)",
                Details = "Blocked known tracking, malvertising, and cryptojacking domains.",
                Resolved = true
            }, ct).ConfigureAwait(false);

            return OperationResult.Ok($"System immunized! Blocked {ManagedBlocklist.Count} tracking, adware, and cryptominer domains.");
        }
        catch (UnauthorizedAccessException)
        {
            return OperationResult.Fail("Modifying the system hosts file requires Administrator privileges.", requiresElevation: true);
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"Hosts immunization failed: {ex.Message}", requiresElevation: !_shell.IsElevated);
        }
    }

    public async Task<OperationResult> RemoveHostsImmunizationAsync(CancellationToken ct = default)
    {
        try
        {
            if (!File.Exists(_hostsFilePath))
                return OperationResult.Ok("Hosts file already clean.");

            var existing = await File.ReadAllTextAsync(_hostsFilePath, ct).ConfigureAwait(false);
            var cleaned = StripManagedSection(existing);
            await File.WriteAllTextAsync(_hostsFilePath, cleaned, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), ct).ConfigureAwait(false);

            if (_shell.IsWindows)
            {
                await _shell.RunProcessAsync("ipconfig", "/flushdns", TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
            }

            return OperationResult.Ok("Removed AegisGuard immunization block from hosts file.");
        }
        catch (UnauthorizedAccessException)
        {
            return OperationResult.Fail("Restoring the hosts file requires Administrator privileges.", requiresElevation: true);
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"Failed to restore hosts file: {ex.Message}", requiresElevation: !_shell.IsElevated);
        }
    }

    public async Task<OperationResult> ApplyPrivacyHardeningAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return OperationResult.Fail("Windows privacy registry hardening requires Windows 10/11.");

        const string script = """
            $ErrorActionPreference = 'Stop'
            New-Item -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' -Force | Out-Null
            Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo' -Name Enabled -Type DWord -Value 0

            New-Item -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' -Force | Out-Null
            Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Privacy' -Name TailoredExperiencesWithDiagnosticDataEnabled -Type DWord -Value 0

            New-Item -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Force | Out-Null
            Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Name SubscribedContent-338393Enabled -Type DWord -Value 0
            Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager' -Name SubscribedContent-353694Enabled -Type DWord -Value 0
            """;

        var res = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
        if (!res.Succeeded)
            return OperationResult.Fail($"Privacy hardening failed: {res.StdErr.Trim()}");

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Privacy Immunization",
            Severity = RiskLevel.Clean,
            Title = "Applied OS Privacy Hardening",
            Details = "Disabled Windows Advertising ID, tailored diagnostic prompts, and suggested ad content.",
            Resolved = true
        }, ct).ConfigureAwait(false);

        return OperationResult.Ok("Privacy hardening applied: Advertising ID and diagnostic ad prompts disabled.");
    }

    private static string StripManagedSection(string content)
    {
        var start = content.IndexOf(BeginMarker, StringComparison.Ordinal);
        if (start < 0)
            return content;

        var end = content.IndexOf(EndMarker, start, StringComparison.Ordinal);
        if (end < 0)
            return content[..start].TrimEnd() + Environment.NewLine;

        var afterEnd = end + EndMarker.Length;
        var before = content[..start].TrimEnd();
        var after = content[afterEnd..].TrimStart();
        return string.IsNullOrEmpty(after)
            ? before + Environment.NewLine
            : before + Environment.NewLine + Environment.NewLine + after;
    }
}
