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

// --- AegisCore Autonomous Antivirus & Quarantine Models ---

public sealed class ThreatDetection
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public DateTime DetectedUtc { get; set; } = DateTime.UtcNow;
    public string FilePath { get; set; } = string.Empty;
    public string FileName => Path.GetFileName(FilePath);
    public string ThreatName { get; set; } = string.Empty;
    public string DetectionEngine { get; set; } = "AegisCore Heuristics";
    public RiskLevel Severity { get; set; } = RiskLevel.High;
    public string Sha256 { get; set; } = string.Empty;
    public double Entropy { get; set; }
    public string Details { get; set; } = string.Empty;
    public bool IsQuarantined { get; set; }
}

public sealed class QuarantineEntry
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public DateTime QuarantinedUtc { get; set; } = DateTime.UtcNow;
    public string OriginalPath { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public string VaultFilePath { get; set; } = string.Empty;
    public string ThreatName { get; set; } = string.Empty;
    public string Sha256 { get; set; } = string.Empty;
    public long OriginalSizeBytes { get; set; }
}

public sealed class FileScanProgress
{
    public int FilesScanned { get; set; }
    public int ThreatsFound { get; set; }
    public string CurrentFile { get; set; } = string.Empty;
}

public sealed class FileScanResult
{
    public DateTime StartedUtc { get; set; } = DateTime.UtcNow;
    public DateTime CompletedUtc { get; set; } = DateTime.UtcNow;
    public int FilesScanned { get; set; }
    public List<ThreatDetection> Threats { get; set; } = new();
    public string Summary { get; set; } = string.Empty;
}

// --- Behavioral Process Guard & Active Network Connections ---

public sealed class ProcessThreatInfo
{
    public int ProcessId { get; set; }
    public int ParentProcessId { get; set; }
    public string ParentProcessName { get; set; } = string.Empty;
    public string ProcessName { get; set; } = string.Empty;
    public string ExecutablePath { get; set; } = string.Empty;
    public string CommandLine { get; set; } = string.Empty;
    public string UserName { get; set; } = string.Empty;
    public double MemoryMb { get; set; }
    public string MitreTechnique { get; set; } = string.Empty;
    public RiskLevel RiskLevel { get; set; } = RiskLevel.Clean;
    public int RiskScore { get; set; }
    public List<string> RiskReasons { get; set; } = new();

    public string ProcessTreeDisplay => string.IsNullOrWhiteSpace(ParentProcessName)
        ? ProcessName
        : $"{ParentProcessName} -> {ProcessName}";

    public string RiskReasonsSummary => RiskReasons.Count == 0
        ? "Normal process behavior"
        : string.Join("; ", RiskReasons);
}

public sealed class EventLogAlert
{
    public DateTime TimestampUtc { get; set; } = DateTime.UtcNow;
    public string LogChannel { get; set; } = string.Empty;
    public int EventId { get; set; }
    public string MitreTechnique { get; set; } = string.Empty;
    public RiskLevel Severity { get; set; } = RiskLevel.Medium;
    public string Title { get; set; } = string.Empty;
    public string Details { get; set; } = string.Empty;
}

public sealed class ActiveConnectionInfo
{
    public string Protocol { get; set; } = "TCP";
    public string LocalAddress { get; set; } = string.Empty;
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = string.Empty;
    public int RemotePort { get; set; }
    public string State { get; set; } = string.Empty;
    public int ProcessId { get; set; }
    public string ProcessName { get; set; } = "Unknown";
    public RiskLevel RiskLevel { get; set; } = RiskLevel.Clean;
    public string RiskNote { get; set; } = "Standard traffic";
}

// --- Privacy Immunization & Adware Defense ---

public sealed class ImmunizationStatus
{
    public bool HostsImmunized { get; set; }
    public int BlockedDomainCount { get; set; }
    public bool TelemetryReduced { get; set; }
    public bool AdvertisingIdDisabled { get; set; }
    public string HostsFilePath { get; set; } = string.Empty;
    public string Summary { get; set; } = string.Empty;
}

// --- System Tune-Up, Junk Cleaner, Startup Manager & Disk Overview ---

public sealed class CleanupCategory
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public int FileCount { get; set; }
    public long SizeBytes { get; set; }
    public bool IsSelected { get; set; } = true;
    public List<string> TargetPaths { get; set; } = new();

    public string SizeDisplay => FormatBytes(SizeBytes);

    public static string FormatBytes(long bytes)
    {
        string[] units = ["B", "KB", "MB", "GB", "TB"];
        double val = bytes;
        var idx = 0;
        while (val >= 1024 && idx < units.Length - 1)
        {
            val /= 1024;
            idx++;
        }
        return $"{val:0.##} {units[idx]}";
    }
}

public sealed class CleanupResult
{
    public int FilesDeleted { get; set; }
    public long BytesFreed { get; set; }
    public int SkippedLockedFiles { get; set; }
    public string Summary { get; set; } = string.Empty;
}

public sealed class StartupAppItem
{
    public string Name { get; set; } = string.Empty;
    public string Command { get; set; } = string.Empty;
    public string Location { get; set; } = string.Empty;
    public string Impact { get; set; } = "Medium";
    public bool IsEnabled { get; set; } = true;
}

public sealed class DriveHealthInfo
{
    public string DriveName { get; set; } = string.Empty;
    public string Label { get; set; } = string.Empty;
    public long TotalBytes { get; set; }
    public long FreeBytes { get; set; }
    public double UsedPercent => TotalBytes > 0 ? Math.Round((double)(TotalBytes - FreeBytes) / TotalBytes * 100, 1) : 0;
    public string FreeDisplay => $"{CleanupCategory.FormatBytes(FreeBytes)} free of {CleanupCategory.FormatBytes(TotalBytes)}";
}

// --- Local Encrypted Password Vault ---

public sealed class VaultCredential
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];
    public string SiteName { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public string Notes { get; set; } = string.Empty;
    public DateTime UpdatedUtc { get; set; } = DateTime.UtcNow;
}

// --- Persistence Hunter & Ransomware Canaries ---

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

// --- OS Shield Sync (Optional Secondary Layer) ---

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

// --- Web Shield, Network Inspector, Software Updater, Smart Scan, Incidents ---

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
    public List<ThreatDetection> CoreThreats { get; set; } = new();
    public List<FootholdItem> Footholds { get; set; } = new();
    public List<ProcessThreatInfo> SuspiciousProcesses { get; set; } = new();
    public ImmunizationStatus? ImmunizationStatus { get; set; }
    public DnsShieldStatus? DnsStatus { get; set; }
    public List<OutdatedApp> OutdatedApps { get; set; } = new();
    public long ReclaimableJunkBytes { get; set; }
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
    public string Headline { get; set; } = "This Computer Is Protected";
    public string Subheadline { get; set; } = "AegisCore Autonomous Shield and behavioral defenses are active.";
    public bool CoreShieldActive { get; set; }
    public bool FirewallHealthy { get; set; }
    public bool FootholdsHealthy { get; set; }
    public bool CanariesArmed { get; set; }
    public bool WebShieldActive { get; set; }
    public bool PrivacyImmunized { get; set; }
    public int ActiveCoreThreats { get; set; }
    public int SuspiciousFootholdCount { get; set; }
    public int SuspiciousProcessCount { get; set; }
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
