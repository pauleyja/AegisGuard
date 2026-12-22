namespace AegisGuard.Core.Models;

public enum RiskLevel
{
    Clean = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public enum ProtectionState
{
    Protected,
    AttentionNeeded,
    Critical
}

public enum FootholdCategory
{
    RegistryRun,
    ScheduledTask,
    WindowsService,
    WmiSubscription,
    StartupFolder,
    Winlogon
}

public enum CanaryStatus
{
    Disarmed,
    Armed,
    Compromised,
    Missing
}

public sealed class FootholdItem
{
    public string Id { get; set; } = string.Empty;
    public FootholdCategory Category { get; set; }
    public string Name { get; set; } = string.Empty;
    public string Location { get; set; } = string.Empty;
    public string CommandLine { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public string Publisher { get; set; } = "Unknown";
    public bool IsSigned { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public RiskLevel RiskLevel { get; set; } = RiskLevel.Clean;
    public int RiskScore { get; set; }
    public List<string> RiskReasons { get; set; } = new();
    public bool IsNewSinceBaseline { get; set; }
    public DateTime FirstSeenUtc { get; set; } = DateTime.UtcNow;
    public bool IsRemediated { get; set; }

    public string RiskReasonsSummary => RiskReasons.Count == 0
        ? "No suspicious indicators detected"
        : string.Join("; ", RiskReasons);

    public string CategoryDisplay => Category switch
    {
        FootholdCategory.RegistryRun => "Registry Run",
        FootholdCategory.ScheduledTask => "Scheduled Task",
        FootholdCategory.WindowsService => "Windows Service",
        FootholdCategory.WmiSubscription => "WMI Subscription",
        FootholdCategory.StartupFolder => "Startup Folder",
        FootholdCategory.Winlogon => "Winlogon",
        _ => Category.ToString()
    };
}

public sealed class CanaryFile
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string FilePath { get; set; } = string.Empty;
    public string DirectoryLabel { get; set; } = string.Empty;
    public string ExpectedSha256 { get; set; } = string.Empty;
    public string CurrentSha256 { get; set; } = string.Empty;
    public long SizeBytes { get; set; }
    public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
    public DateTime LastVerifiedUtc { get; set; } = DateTime.UtcNow;
    public CanaryStatus Status { get; set; } = CanaryStatus.Armed;
}

public sealed class CanaryAlert
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public string FilePath { get; set; } = string.Empty;
    public string ChangeType { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public List<string> SuspectedProcesses { get; set; } = new();
    public RiskLevel Severity { get; set; } = RiskLevel.Critical;
    public bool Acknowledged { get; set; }

    public string SuspectsSummary => SuspectedProcesses.Count == 0
        ? "No elevated non-system suspects captured"
        : string.Join(", ", SuspectedProcesses);
}

public sealed class DefenderStatus
{
    public bool IsAvailable { get; set; }
    public bool RealTimeProtectionEnabled { get; set; }
    public bool AntivirusEnabled { get; set; }
    public bool AntispywareEnabled { get; set; }
    public bool BehaviorMonitorEnabled { get; set; }
    public bool IoavProtectionEnabled { get; set; }
    public bool CloudProtectionEnabled { get; set; }
    public bool TamperProtectionEnabled { get; set; }
    public bool PuaProtectionEnabled { get; set; }
    public bool ControlledFolderAccessEnabled { get; set; }
    public bool NetworkProtectionEnabled { get; set; }
    public bool FirewallDomainEnabled { get; set; }
    public bool FirewallPrivateEnabled { get; set; }
    public bool FirewallPublicEnabled { get; set; }
    public string AntivirusSignatureVersion { get; set; } = "Unknown";
    public DateTime? AntivirusSignatureLastUpdated { get; set; }
    public int QuickScanAgeDays { get; set; } = -1;
    public int ActiveThreatCount { get; set; }
    public string DiagnosticMessage { get; set; } = string.Empty;

    public bool AllFirewallsEnabled =>
        FirewallDomainEnabled && FirewallPrivateEnabled && FirewallPublicEnabled;
}

public sealed class DefenderThreat
{
    public string ThreatId { get; set; } = string.Empty;
    public string ThreatName { get; set; } = string.Empty;
    public string Severity { get; set; } = "Medium";
    public string Category { get; set; } = string.Empty;
    public bool ActionSuccess { get; set; }
    public DateTime? DetectionTimeUtc { get; set; }
    public string Resources { get; set; } = string.Empty;
}

public enum HardeningSetting
{
    PuaProtection,
    ControlledFolderAccess,
    NetworkProtection,
    CloudProtection,
    WindowsFirewallAllProfiles
}

public sealed class DnsProviderProfile
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string PrimaryIPv4 { get; set; } = string.Empty;
    public string SecondaryIPv4 { get; set; } = string.Empty;
    public string DohTemplate { get; set; } = string.Empty;
    public bool BlocksMalware { get; set; }
    public bool BlocksAdult { get; set; }
    public bool IsAutomatic { get; set; }
}

public sealed class DnsShieldStatus
{
    public string ActiveAdapterName { get; set; } = "Unknown";
    public List<string> CurrentDnsServers { get; set; } = new();
    public string ActiveProfileId { get; set; } = "custom";
    public string ActiveProfileName { get; set; } = "ISP / Default DNS";
    public bool IsProtected { get; set; }
    public bool DefenderNetworkProtectionEnabled { get; set; }
    public string DiagnosticMessage { get; set; } = string.Empty;

    public string CurrentDnsDisplay => CurrentDnsServers.Count == 0
        ? "Automatic (DHCP)"
        : string.Join(", ", CurrentDnsServers);
}

public sealed class NetworkDevice
{
    public string IpAddress { get; set; } = string.Empty;
    public string MacAddress { get; set; } = string.Empty;
    public string Hostname { get; set; } = "Unknown Device";
    public string DeviceTypeHint { get; set; } = "LAN Device";
    public bool IsGateway { get; set; }
    public string Status { get; set; } = "Reachable";
}

public sealed class PortFinding
{
    public int Port { get; set; }
    public string ServiceName { get; set; } = string.Empty;
    public bool IsOpen { get; set; }
    public RiskLevel RiskLevel { get; set; } = RiskLevel.Clean;
    public string Recommendation { get; set; } = string.Empty;
}

public sealed class NetworkAuditResult
{
    public string AdapterName { get; set; } = "Unknown";
    public string LocalIp { get; set; } = "Unavailable";
    public string GatewayIp { get; set; } = "Unavailable";
    public List<NetworkDevice> Devices { get; set; } = new();
    public List<PortFinding> GatewayPorts { get; set; } = new();
    public DateTime ScannedAtUtc { get; set; } = DateTime.UtcNow;
    public string Summary { get; set; } = string.Empty;
}

public sealed class OutdatedApp
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string InstalledVersion { get; set; } = string.Empty;
    public string AvailableVersion { get; set; } = string.Empty;
    public string Source { get; set; } = "winget";
    public bool IsSelected { get; set; } = true;
}

public sealed class SmartScanProgress
{
    public int PercentComplete { get; set; }
    public string CurrentStage { get; set; } = string.Empty;
    public string StatusDetail { get; set; } = string.Empty;
}

public sealed class SmartScanStageResult
{
    public string StageName { get; set; } = string.Empty;
    public RiskLevel Severity { get; set; } = RiskLevel.Clean;
    public string Summary { get; set; } = string.Empty;
    public int IssuesFound { get; set; }
}

public sealed class SmartScanResult
{
    public DateTime StartedUtc { get; set; } = DateTime.UtcNow;
    public DateTime CompletedUtc { get; set; } = DateTime.UtcNow;
    public int SecurityScore { get; set; }
    public ProtectionState ProtectionState { get; set; } = ProtectionState.Protected;
    public List<SmartScanStageResult> Stages { get; set; } = new();
    public int TotalIssues => Stages.Sum(s => s.IssuesFound);
    public DefenderStatus? DefenderStatus { get; set; }
    public List<FootholdItem> Footholds { get; set; } = new();
    public DnsShieldStatus? DnsStatus { get; set; }
    public List<OutdatedApp> OutdatedApps { get; set; } = new();
}

public sealed class IncidentEvent
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public string Module { get; set; } = string.Empty;
    public RiskLevel Severity { get; set; } = RiskLevel.Low;
    public string Title { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
    public bool Resolved { get; set; }
}

public sealed class SecurityPosture
{
    public int Score { get; set; } = 100;
    public ProtectionState State { get; set; } = ProtectionState.Protected;
    public string Headline { get; set; } = "You're Protected";
    public string Subheadline { get; set; } = "All core endpoint shields are active.";
    public bool DefenderHealthy { get; set; }
    public bool FirewallHealthy { get; set; }
    public bool FootholdsHealthy { get; set; }
    public bool CanariesArmed { get; set; }
    public bool WebShieldActive { get; set; }
    public int SuspiciousFootholdCount { get; set; }
    public int ActiveCanaryAlerts { get; set; }
    public int OutdatedAppCount { get; set; }
    public List<string> Recommendations { get; set; } = new();
    public DateTime LastUpdatedUtc { get; set; } = DateTime.UtcNow;
}

public sealed class OperationResult
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public bool RequiresElevation { get; set; }

    public static OperationResult Ok(string message) => new() { Success = true, Message = message };
    public static OperationResult Fail(string message, bool requiresElevation = false) =>
        new() { Success = false, Message = message, RequiresElevation = requiresElevation };
}
