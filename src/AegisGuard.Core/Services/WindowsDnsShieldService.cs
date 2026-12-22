using System.Text.Json;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// Avast-style Web &amp; Phishing Shield powered by privacy-preserving threat-blocking DNS
/// (Cloudflare 1.1.1.2 / 1.1.1.3, Quad9 9.9.9.9) + Windows Defender Network Protection.
/// </summary>
public sealed class WindowsDnsShieldService : IDnsWebShieldService
{
    private readonly IShellRunner _shell;
    private readonly IIncidentStore _store;

    private static readonly IReadOnlyList<DnsProviderProfile> Providers =
    [
        new DnsProviderProfile
        {
            Id = "cloudflare-malware",
            Name = "Cloudflare Malware Shield",
            Description = "Blocks malware, phishing, and command-and-control domains at the DNS layer with ultra-low latency.",
            PrimaryIPv4 = "1.1.1.2",
            SecondaryIPv4 = "1.0.0.2",
            DohTemplate = "https://security.cloudflare-dns.com/dns-query",
            BlocksMalware = true,
            BlocksAdult = false
        },
        new DnsProviderProfile
        {
            Id = "quad9",
            Name = "Quad9 Threat Blocking",
            Description = "Non-profit threat-intelligence DNS blocking malicious hosts, spyware, and botnets with zero IP logging.",
            PrimaryIPv4 = "9.9.9.9",
            SecondaryIPv4 = "149.112.112.112",
            DohTemplate = "https://dns.quad9.net/dns-query",
            BlocksMalware = true,
            BlocksAdult = false
        },
        new DnsProviderProfile
        {
            Id = "cloudflare-family",
            Name = "Cloudflare Family Shield",
            Description = "Blocks malware, phishing, AND adult/NSFW domains across every browser and app on this PC.",
            PrimaryIPv4 = "1.1.1.3",
            SecondaryIPv4 = "1.0.0.3",
            DohTemplate = "https://family.cloudflare-dns.com/dns-query",
            BlocksMalware = true,
            BlocksAdult = true
        },
        new DnsProviderProfile
        {
            Id = "automatic",
            Name = "ISP / Router Automatic (DHCP)",
            Description = "Reverts network adapter DNS to automatic router/ISP settings (no DNS-level malware filtering).",
            PrimaryIPv4 = string.Empty,
            SecondaryIPv4 = string.Empty,
            DohTemplate = string.Empty,
            BlocksMalware = false,
            BlocksAdult = false,
            IsAutomatic = true
        }
    ];

    public WindowsDnsShieldService(IShellRunner shell, IIncidentStore store)
    {
        _shell = shell;
        _store = store;
    }

    public IReadOnlyList<DnsProviderProfile> GetProviders() => Providers;

    public async Task<DnsShieldStatus> GetStatusAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
        {
            return new DnsShieldStatus
            {
                ActiveAdapterName = "Non-Windows Host",
                ActiveProfileId = "automatic",
                ActiveProfileName = "ISP / Default DNS",
                IsProtected = false,
                DiagnosticMessage = "DNS Web Shield requires Windows 10/11 network adapters."
            };
        }

        const string script = """
            $ErrorActionPreference = 'SilentlyContinue'
            $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
            $adapter = if ($route) { Get-NetAdapter -InterfaceIndex $route.InterfaceIndex } else { Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1 }
            $dns = if ($adapter) { (Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4).ServerAddresses } else { @() }
            $pref = Get-MpPreference
            [PSCustomObject]@{
                AdapterName = if ($adapter) { [string]$adapter.Name } else { 'No Active Adapter' }
                DnsServers = @($dns)
                NetworkProtectionEnabled = ($pref -and ($pref.EnableNetworkProtection -eq 1))
            } | ConvertTo-Json -Compress
            """;

        var result = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
        if (!result.Succeeded || string.IsNullOrWhiteSpace(result.StdOut))
        {
            return new DnsShieldStatus
            {
                DiagnosticMessage = string.IsNullOrWhiteSpace(result.StdErr) ? "Unable to query active DNS." : result.StdErr.Trim()
            };
        }

        return ParseStatusJson(result.StdOut);
    }

    public async Task<OperationResult> ApplyProviderAsync(string providerId, CancellationToken ct = default)
    {
        var provider = Providers.FirstOrDefault(p => p.Id.Equals(providerId, StringComparison.OrdinalIgnoreCase));
        if (provider is null)
            return OperationResult.Fail($"Unknown DNS provider '{providerId}'.");

        if (!_shell.IsWindows)
            return OperationResult.Fail("DNS Web Shield configuration requires Windows 10/11.");

        string script;
        if (provider.IsAutomatic)
        {
            script = """
                $ErrorActionPreference = 'Stop'
                $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
                if (-not $route) { throw 'No active default network adapter found.' }
                Set-DnsClientServerAddress -InterfaceIndex $route.InterfaceIndex -ResetServerAddresses
                Clear-DnsClientCache
                """;
        }
        else
        {
            script = $$"""
                $ErrorActionPreference = 'Stop'
                $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1
                if (-not $route) { throw 'No active default network adapter found.' }
                Set-DnsClientServerAddress -InterfaceIndex $route.InterfaceIndex -ServerAddresses ('{{provider.PrimaryIPv4}}','{{provider.SecondaryIPv4}}')
                if (Get-Command Add-DnsClientDohServerAddress -ErrorAction SilentlyContinue) {
                    Add-DnsClientDohServerAddress -ServerAddress '{{provider.PrimaryIPv4}}' -DohTemplate '{{provider.DohTemplate}}' -AllowFallbackToUdp $true -AutoUpgrade $true -ErrorAction SilentlyContinue
                    Add-DnsClientDohServerAddress -ServerAddress '{{provider.SecondaryIPv4}}' -DohTemplate '{{provider.DohTemplate}}' -AllowFallbackToUdp $true -AutoUpgrade $true -ErrorAction SilentlyContinue
                }
                Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction SilentlyContinue
                Clear-DnsClientCache
                """;
        }

        var result = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(25), ct).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            return OperationResult.Fail(
                $"Failed to apply {provider.Name}: {result.StdErr.Trim()}",
                requiresElevation: !_shell.IsElevated);
        }

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Web & DNS Shield",
            Severity = RiskLevel.Clean,
            Title = $"Web Shield DNS set to {provider.Name}",
            Details = provider.IsAutomatic
                ? "Reverted active adapter to automatic DHCP DNS."
                : $"Configured {provider.PrimaryIPv4}, {provider.SecondaryIPv4} with DNS-over-HTTPS auto-upgrade.",
            Resolved = true
        }, ct).ConfigureAwait(false);

        return OperationResult.Ok($"Web Shield configured: {provider.Name}.");
    }

    public static DnsShieldStatus ParseStatusJson(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json.Trim());
            var root = doc.RootElement;
            var adapter = root.TryGetProperty("AdapterName", out var a) ? a.GetString() ?? "Unknown" : "Unknown";
            var netProt = root.TryGetProperty("NetworkProtectionEnabled", out var np) && np.GetBoolean();
            var servers = new List<string>();

            if (root.TryGetProperty("DnsServers", out var ds))
            {
                if (ds.ValueKind == JsonValueKind.Array)
                {
                    foreach (var el in ds.EnumerateArray())
                    {
                        var val = el.GetString();
                        if (!string.IsNullOrWhiteSpace(val))
                            servers.Add(val);
                    }
                }
                else if (ds.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(ds.GetString()))
                {
                    servers.Add(ds.GetString()!);
                }
            }

            var matched = MatchProvider(servers);
            return new DnsShieldStatus
            {
                ActiveAdapterName = adapter,
                CurrentDnsServers = servers,
                ActiveProfileId = matched?.Id ?? "custom",
                ActiveProfileName = matched?.Name ?? (servers.Count == 0 ? "ISP / Default DNS" : "Custom DNS"),
                IsProtected = (matched?.BlocksMalware ?? false) || netProt,
                DefenderNetworkProtectionEnabled = netProt,
                DiagnosticMessage = matched?.BlocksMalware == true
                    ? $"Protected by {matched.Name}."
                    : "Consider enabling Cloudflare Malware Shield (1.1.1.2) or Quad9 (9.9.9.9)."
            };
        }
        catch (Exception ex)
        {
            return new DnsShieldStatus { DiagnosticMessage = $"Parse error: {ex.Message}" };
        }
    }

    public static DnsProviderProfile? MatchProvider(IReadOnlyList<string> dnsServers)
    {
        if (dnsServers.Count == 0)
            return Providers.First(p => p.IsAutomatic);

        foreach (var profile in Providers.Where(p => !p.IsAutomatic))
        {
            if (dnsServers.Contains(profile.PrimaryIPv4, StringComparer.OrdinalIgnoreCase) ||
                dnsServers.Contains(profile.SecondaryIPv4, StringComparer.OrdinalIgnoreCase))
            {
                return profile;
            }
        }

        return null;
    }
}
