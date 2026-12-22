using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// Avast-style Wi-Fi / Home Network Inspector.
/// Enumerates local network devices from the ARP table and audits the router/gateway
/// for commonly exploited open ports (Telnet, SMB, RDP, FTP, UPnP, HTTP Admin).
/// </summary>
public sealed partial class WindowsNetworkInspectorService : INetworkInspectorService
{
    private readonly IShellRunner _shell;

    private static readonly (int Port, string Name, RiskLevel RiskIfOpen, string Advice)[] AuditedGatewayPorts =
    [
        (23, "Telnet (Unencrypted Admin)", RiskLevel.Critical, "Disable Telnet immediately in router settings; credentials travel in plaintext."),
        (445, "SMB File Sharing", RiskLevel.Critical, "Disable router SMB/USB sharing if unused; SMB exposure is a major ransomware vector."),
        (3389, "RDP (Remote Desktop)", RiskLevel.High, "Close RDP port forwarding on your router and use a VPN instead."),
        (21, "FTP", RiskLevel.High, "Disable unencrypted FTP on the gateway."),
        (1900, "UPnP / SSDP", RiskLevel.Medium, "Consider disabling UPnP on your router to prevent malware from opening ports automatically."),
        (80, "HTTP Router Admin", RiskLevel.Low, "Ensure remote WAN management is disabled and router admin password is strong."),
        (8080, "Alt HTTP / Proxy", RiskLevel.Medium, "Verify why port 8080 is open on your gateway and restrict WAN access."),
        (22, "SSH", RiskLevel.Low, "Ensure SSH is LAN-only and key-authenticated if intentionally enabled.")
    ];

    [GeneratedRegex(@"^\s*(?<ip>\d{1,3}(?:\.\d{1,3}){3})\s+(?<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})\s+(?<type>\w+)", RegexOptions.Compiled)]
    private static partial Regex ArpLineRegex();

    public WindowsNetworkInspectorService(IShellRunner shell)
    {
        _shell = shell;
    }

    public async Task<NetworkAuditResult> InspectNetworkAsync(CancellationToken ct = default)
    {
        var audit = new NetworkAuditResult { ScannedAtUtc = DateTime.UtcNow };
        var (adapterName, localIp, gatewayIp) = DiscoverLocalNetwork();

        audit.AdapterName = adapterName;
        audit.LocalIp = localIp ?? "Unavailable";
        audit.GatewayIp = gatewayIp ?? "Unavailable";

        // Query ARP table via OS `arp -a`
        var arpResult = await _shell.RunProcessAsync("arp", "-a", TimeSpan.FromSeconds(10), ct).ConfigureAwait(false);
        var devices = ParseArpTable(arpResult.StdOut, gatewayIp);

        // Ensure local machine & gateway are represented
        if (!string.IsNullOrWhiteSpace(localIp) && !devices.Any(d => d.IpAddress == localIp))
        {
            devices.Insert(0, new NetworkDevice
            {
                IpAddress = localIp,
                MacAddress = "Local Host",
                Hostname = Environment.MachineName,
                DeviceTypeHint = "This PC",
                Status = "Protected"
            });
        }

        // Best-effort parallel DNS reverse lookup for up to 24 discovered devices
        var resolveTasks = devices.Take(24).Select(async dev =>
        {
            if (dev.IpAddress == localIp)
                return;

            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeoutCts.CancelAfter(600);
                var entry = await Dns.GetHostEntryAsync(dev.IpAddress, timeoutCts.Token).ConfigureAwait(false);
                if (!string.IsNullOrWhiteSpace(entry.HostName))
                    dev.Hostname = entry.HostName;
            }
            catch
            {
                // Reverse DNS isn't always available on home routers.
            }
        });
        await Task.WhenAll(resolveTasks).ConfigureAwait(false);
        audit.Devices = devices;

        // Audit gateway ports concurrently if gateway IP is available
        if (!string.IsNullOrWhiteSpace(gatewayIp))
        {
            var portTasks = AuditedGatewayPorts.Select(p => ProbePortAsync(gatewayIp, p.Port, p.Name, p.RiskIfOpen, p.Advice, ct));
            audit.GatewayPorts = (await Task.WhenAll(portTasks).ConfigureAwait(false))
                .OrderByDescending(p => p.IsOpen)
                .ThenByDescending(p => p.RiskLevel)
                .ToList();
        }

        var riskyOpenPorts = audit.GatewayPorts.Count(p => p.IsOpen && p.RiskLevel >= RiskLevel.Medium);
        audit.Summary = riskyOpenPorts > 0
            ? $"Found {audit.Devices.Count} LAN device(s) and {riskyOpenPorts} risky open port(s) on gateway {audit.GatewayIp}."
            : $"Found {audit.Devices.Count} LAN device(s). Gateway {audit.GatewayIp} passed risky port audit.";

        return audit;
    }

    public static List<NetworkDevice> ParseArpTable(string arpOutput, string? gatewayIp = null)
    {
        var devices = new List<NetworkDevice>();
        if (string.IsNullOrWhiteSpace(arpOutput))
            return devices;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawLine in arpOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var match = ArpLineRegex().Match(rawLine);
            if (!match.Success)
                continue;

            var ip = match.Groups["ip"].Value;
            var mac = match.Groups["mac"].Value.ToUpperInvariant().Replace('-', ':');

            // Skip broadcast & multicast ranges
            if (mac is "FF:FF:FF:FF:FF:FF" or "00:00:00:00:00:00")
                continue;
            if (ip.StartsWith("224.") || ip.StartsWith("239.") || ip.EndsWith(".255"))
                continue;
            if (!seen.Add(ip))
                continue;

            var isGateway = !string.IsNullOrWhiteSpace(gatewayIp) && ip.Equals(gatewayIp, StringComparison.OrdinalIgnoreCase);
            devices.Add(new NetworkDevice
            {
                IpAddress = ip,
                MacAddress = mac,
                Hostname = isGateway ? "Default Gateway / Router" : "LAN Device",
                DeviceTypeHint = isGateway ? "Router / Gateway" : "Connected Host",
                IsGateway = isGateway,
                Status = "Active"
            });
        }

        return devices.OrderByDescending(d => d.IsGateway).ThenBy(d => d.IpAddress).ToList();
    }

    private static (string AdapterName, string? LocalIp, string? GatewayIp) DiscoverLocalNetwork()
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;
                if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                    continue;

                var props = nic.GetIPProperties();
                var gw = props.GatewayAddresses
                    .Select(g => g.Address)
                    .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));
                var ip = props.UnicastAddresses
                    .Select(u => u.Address)
                    .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a));

                if (gw is not null && ip is not null)
                {
                    return (nic.Name, ip.ToString(), gw.ToString());
                }
            }
        }
        catch
        {
        }

        return ("Unknown Adapter", null, null);
    }

    private static async Task<PortFinding> ProbePortAsync(
        string host,
        int port,
        string serviceName,
        RiskLevel riskIfOpen,
        string advice,
        CancellationToken ct)
    {
        var isOpen = false;
        try
        {
            using var tcp = new TcpClient();
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(450);
            await tcp.ConnectAsync(host, port, timeoutCts.Token).ConfigureAwait(false);
            isOpen = tcp.Connected;
        }
        catch
        {
            isOpen = false;
        }

        return new PortFinding
        {
            Port = port,
            ServiceName = serviceName,
            IsOpen = isOpen,
            RiskLevel = isOpen ? riskIfOpen : RiskLevel.Clean,
            Recommendation = isOpen ? advice : "Port closed / filtered."
        };
    }
}
