using System.Text.Json;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// Managed Microsoft Defender &amp; Windows Firewall orchestration service.
/// Mirrors Huntress Managed AV capabilities: real-time health telemetry, signature updates,
/// threat history, and one-click hardening (PUA blocking, Controlled Folder Access, Network Protection, Cloud MAPS).
/// </summary>
public sealed class WindowsDefenderService : IDefenderService
{
    private readonly IShellRunner _shell;
    private readonly IIncidentStore _store;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public WindowsDefenderService(IShellRunner shell, IIncidentStore store)
    {
        _shell = shell;
        _store = store;
    }

    public async Task<DefenderStatus> GetStatusAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
        {
            return new DefenderStatus
            {
                IsAvailable = false,
                DiagnosticMessage = "Microsoft Defender telemetry is available on Windows 10/11."
            };
        }

        const string script = """
            $ErrorActionPreference = 'SilentlyContinue'
            $status = Get-MpComputerStatus
            $pref = Get-MpPreference
            $fw = Get-NetFirewallProfile
            $threats = @(Get-MpThreat)

            if (-not $status) {
                [PSCustomObject]@{ IsAvailable = $false; DiagnosticMessage = 'Microsoft Defender service did not respond (a third-party AV may be active or Defender service is stopped).' } | ConvertTo-Json -Compress
                exit 0
            }

            $fwDomain = ($fw | Where-Object Name -eq 'Domain' | Select-Object -First 1).Enabled
            $fwPrivate = ($fw | Where-Object Name -eq 'Private' | Select-Object -First 1).Enabled
            $fwPublic = ($fw | Where-Object Name -eq 'Public' | Select-Object -First 1).Enabled

            [PSCustomObject]@{
                IsAvailable = $true
                RealTimeProtectionEnabled = [bool]$status.RealTimeProtectionEnabled
                AntivirusEnabled = [bool]$status.AntivirusEnabled
                AntispywareEnabled = [bool]$status.AntispywareEnabled
                BehaviorMonitorEnabled = [bool]$status.BehaviorMonitorEnabled
                IoavProtectionEnabled = [bool]$status.IoavProtectionEnabled
                TamperProtectionEnabled = [bool]$status.IsTamperProtected
                CloudProtectionEnabled = ($pref -and ($pref.MAPSReporting -ge 1))
                PuaProtectionEnabled = ($pref -and ($pref.PUAProtection -eq 1))
                ControlledFolderAccessEnabled = ($pref -and ($pref.EnableControlledFolderAccess -eq 1))
                NetworkProtectionEnabled = ($pref -and ($pref.EnableNetworkProtection -eq 1))
                FirewallDomainEnabled = [bool]$fwDomain
                FirewallPrivateEnabled = [bool]$fwPrivate
                FirewallPublicEnabled = [bool]$fwPublic
                AntivirusSignatureVersion = [string]$status.AntivirusSignatureVersion
                AntivirusSignatureLastUpdated = if ($status.AntivirusSignatureLastUpdated) { $status.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o') } else { $null }
                QuickScanAgeDays = if ($null -ne $status.QuickScanAge) { [int]$status.QuickScanAge } else { -1 }
                ActiveThreatCount = $threats.Count
                DiagnosticMessage = 'Microsoft Defender active and reporting normally.'
            } | ConvertTo-Json -Compress
            """;

        var result = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(25), ct).ConfigureAwait(false);
        if (!result.Succeeded || string.IsNullOrWhiteSpace(result.StdOut))
        {
            return new DefenderStatus
            {
                IsAvailable = false,
                DiagnosticMessage = string.IsNullOrWhiteSpace(result.StdErr)
                    ? "Unable to query Microsoft Defender."
                    : result.StdErr.Trim()
            };
        }

        return ParseStatusJson(result.StdOut);
    }

    public async Task<IReadOnlyList<DefenderThreat>> GetRecentThreatsAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return Array.Empty<DefenderThreat>();

        const string script = """
            $ErrorActionPreference = 'SilentlyContinue'
            $items = @(Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 30)
            $out = foreach ($d in $items) {
                $t = Get-MpThreat -ThreatID $d.ThreatID | Select-Object -First 1
                [PSCustomObject]@{
                    ThreatId = [string]$d.ThreatID
                    ThreatName = if ($t) { [string]$t.ThreatName } else { "Threat #$($d.ThreatID)" }
                    Severity = switch ($t.SeverityID) { 5 { 'Critical' } 4 { 'High' } 2 { 'Medium' } default { 'Low' } }
                    Category = if ($t) { [string]$t.CategoryID } else { 'Malware' }
                    ActionSuccess = [bool]$d.ActionSuccess
                    DetectionTimeUtc = if ($d.InitialDetectionTime) { $d.InitialDetectionTime.ToUniversalTime().ToString('o') } else { $null }
                    Resources = ($d.Resources -join ', ')
                }
            }
            @($out) | ConvertTo-Json -Compress
            """;

        var result = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(25), ct).ConfigureAwait(false);
        if (!result.Succeeded || string.IsNullOrWhiteSpace(result.StdOut))
            return Array.Empty<DefenderThreat>();

        return ParseThreatsJson(result.StdOut);
    }

    public async Task<OperationResult> RunQuickScanAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return OperationResult.Fail("Defender scans require Windows 10/11.");

        var result = await _shell.RunPowerShellAsync(
            "Start-MpScan -ScanType QuickScan -ErrorAction Stop",
            TimeSpan.FromMinutes(5),
            ct).ConfigureAwait(false);

        if (!result.Succeeded)
            return OperationResult.Fail($"Quick Scan failed: {result.StdErr.Trim()}");

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Managed Defender",
            Severity = RiskLevel.Clean,
            Title = "Microsoft Defender Quick Scan completed",
            Details = "Real-time protection scan finished cleanly.",
            Resolved = true
        }, ct).ConfigureAwait(false);

        return OperationResult.Ok("Microsoft Defender Quick Scan completed.");
    }

    public async Task<OperationResult> RunFullScanAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return OperationResult.Fail("Defender scans require Windows 10/11.");

        var result = await _shell.RunPowerShellAsync(
            "Start-MpScan -ScanType FullScan -ErrorAction Stop",
            TimeSpan.FromMinutes(30),
            ct).ConfigureAwait(false);

        if (!result.Succeeded)
            return OperationResult.Fail($"Full Scan failed: {result.StdErr.Trim()}");

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Managed Defender",
            Severity = RiskLevel.Clean,
            Title = "Microsoft Defender Full Scan completed",
            Details = "Deep full-disk antivirus scan finished.",
            Resolved = true
        }, ct).ConfigureAwait(false);

        return OperationResult.Ok("Microsoft Defender Full Scan completed.");
    }

    public async Task<OperationResult> UpdateSignaturesAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return OperationResult.Fail("Signature updates require Windows 10/11.");

        var result = await _shell.RunPowerShellAsync(
            "Update-MpSignature -ErrorAction Stop",
            TimeSpan.FromSeconds(60),
            ct).ConfigureAwait(false);

        if (!result.Succeeded)
            return OperationResult.Fail($"Signature update failed: {result.StdErr.Trim()}");

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Managed Defender",
            Severity = RiskLevel.Clean,
            Title = "Updated Microsoft Defender threat definitions",
            Details = "Latest intelligence definitions downloaded.",
            Resolved = true
        }, ct).ConfigureAwait(false);

        return OperationResult.Ok("Defender threat definitions updated to latest version.");
    }

    public async Task<OperationResult> ApplyHardeningSettingAsync(HardeningSetting setting, bool enable, CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return OperationResult.Fail("Windows Defender hardening requires Windows 10/11.");

        var script = setting switch
        {
            HardeningSetting.PuaProtection =>
                $"Set-MpPreference -PUAProtection {(enable ? "Enabled" : "Disabled")} -ErrorAction Stop",
            HardeningSetting.ControlledFolderAccess =>
                $"Set-MpPreference -EnableControlledFolderAccess {(enable ? "Enabled" : "Disabled")} -ErrorAction Stop",
            HardeningSetting.NetworkProtection =>
                $"Set-MpPreference -EnableNetworkProtection {(enable ? "Enabled" : "Disabled")} -ErrorAction Stop",
            HardeningSetting.CloudProtection =>
                enable
                    ? "Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -ErrorAction Stop"
                    : "Set-MpPreference -MAPSReporting Disabled -ErrorAction Stop",
            HardeningSetting.WindowsFirewallAllProfiles =>
                $"Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled {(enable ? "True" : "False")} -ErrorAction Stop",
            _ => string.Empty
        };

        if (string.IsNullOrWhiteSpace(script))
            return OperationResult.Fail("Unknown hardening setting.");

        var result = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(20), ct).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            return OperationResult.Fail(
                $"Failed to update {setting}: {result.StdErr.Trim()}",
                requiresElevation: !_shell.IsElevated);
        }

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Managed Defender",
            Severity = RiskLevel.Clean,
            Title = $"{setting} {(enable ? "enabled" : "disabled")}",
            Details = "Endpoint hardening policy updated via Managed Defender.",
            Resolved = true
        }, ct).ConfigureAwait(false);

        return OperationResult.Ok($"{setting} has been {(enable ? "enabled" : "disabled")}.");
    }

    public async Task<OperationResult> ApplyBaselineHardeningAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return OperationResult.Fail("Baseline hardening requires Windows 10/11.");

        const string script = """
            $ErrorActionPreference = 'Stop'
            Set-MpPreference -PUAProtection Enabled
            Set-MpPreference -EnableControlledFolderAccess Enabled
            Set-MpPreference -EnableNetworkProtection Enabled
            Set-MpPreference -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples
            Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
            """;

        var result = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(30), ct).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            return OperationResult.Fail(
                $"Baseline hardening failed (ensure AegisGuard is running as Administrator and Tamper Protection allows changes): {result.StdErr.Trim()}",
                requiresElevation: !_shell.IsElevated);
        }

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Managed Defender",
            Severity = RiskLevel.Clean,
            Title = "Applied Huntress-style Baseline Hardening",
            Details = "Enabled PUA Blocking, Controlled Folder Access, Network Protection, Cloud MAPS, and all Windows Firewall profiles.",
            Resolved = true
        }, ct).ConfigureAwait(false);

        return OperationResult.Ok("Applied full Huntress-grade Defender & Firewall baseline hardening!");
    }

    public static DefenderStatus ParseStatusJson(string json)
    {
        try
        {
            var status = JsonSerializer.Deserialize<DefenderStatus>(json.Trim(), JsonOptions);
            return status ?? new DefenderStatus { IsAvailable = false, DiagnosticMessage = "Empty Defender status response." };
        }
        catch (Exception ex)
        {
            return new DefenderStatus { IsAvailable = false, DiagnosticMessage = $"Parse error: {ex.Message}" };
        }
    }

    public static List<DefenderThreat> ParseThreatsJson(string json)
    {
        var trimmed = json.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            return new List<DefenderThreat>();

        try
        {
            if (trimmed.StartsWith('['))
                return JsonSerializer.Deserialize<List<DefenderThreat>>(trimmed, JsonOptions) ?? new List<DefenderThreat>();

            if (trimmed.StartsWith('{'))
            {
                var single = JsonSerializer.Deserialize<DefenderThreat>(trimmed, JsonOptions);
                return single is not null ? new List<DefenderThreat> { single } : new List<DefenderThreat>();
            }
        }
        catch
        {
        }

        return new List<DefenderThreat>();
    }
}
