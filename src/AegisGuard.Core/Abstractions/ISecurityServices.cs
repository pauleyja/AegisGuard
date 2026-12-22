using AegisGuard.Core.Models;

namespace AegisGuard.Core.Abstractions;

public sealed record ShellResult(int ExitCode, string StdOut, string StdErr, bool TimedOut = false)
{
    public bool Succeeded => ExitCode == 0 && !TimedOut;
}

public interface IShellRunner
{
    bool IsWindows { get; }
    bool IsElevated { get; }
    Task<ShellResult> RunPowerShellAsync(string script, TimeSpan? timeout = null, CancellationToken ct = default);
    Task<ShellResult> RunProcessAsync(string fileName, string arguments, TimeSpan? timeout = null, CancellationToken ct = default);
}

public interface IFootholdAnalyzer
{
    FootholdItem Analyze(FootholdItem item, IReadOnlySet<string>? baselineIds = null);
    string ExtractExecutablePath(string commandLine);
}

public interface IFootholdScanner
{
    Task<IReadOnlyList<FootholdItem>> ScanAllAsync(IReadOnlySet<string>? baselineIds = null, CancellationToken ct = default);
    Task<OperationResult> RemediateAsync(FootholdItem item, CancellationToken ct = default);
}

public interface IRansomwareCanaryService : IDisposable
{
    bool IsMonitoring { get; }
    bool IsNetworkIsolated { get; }
    event EventHandler<CanaryAlert>? AlertRaised;
    event EventHandler? StatusChanged;

    IReadOnlyList<CanaryFile> GetCanaries();
    IReadOnlyList<CanaryAlert> GetAlerts();
    Task<IReadOnlyList<CanaryFile>> DeployCanariesAsync(IEnumerable<string>? targetDirectories = null, CancellationToken ct = default);
    Task<IReadOnlyList<CanaryFile>> VerifyIntegrityAsync(CancellationToken ct = default);
    void StartMonitoring();
    void StopMonitoring();
    Task<CanaryAlert?> SimulateCanaryTripAsync(CancellationToken ct = default);
    Task<OperationResult> ToggleNetworkIsolationAsync(bool isolate, CancellationToken ct = default);
    void AcknowledgeAllAlerts();
}

public interface IDefenderService
{
    Task<DefenderStatus> GetStatusAsync(CancellationToken ct = default);
    Task<IReadOnlyList<DefenderThreat>> GetRecentThreatsAsync(CancellationToken ct = default);
    Task<OperationResult> RunQuickScanAsync(CancellationToken ct = default);
    Task<OperationResult> RunFullScanAsync(CancellationToken ct = default);
    Task<OperationResult> UpdateSignaturesAsync(CancellationToken ct = default);
    Task<OperationResult> ApplyHardeningSettingAsync(HardeningSetting setting, bool enable, CancellationToken ct = default);
    Task<OperationResult> ApplyBaselineHardeningAsync(CancellationToken ct = default);
}

public interface IDnsWebShieldService
{
    IReadOnlyList<DnsProviderProfile> GetProviders();
    Task<DnsShieldStatus> GetStatusAsync(CancellationToken ct = default);
    Task<OperationResult> ApplyProviderAsync(string providerId, CancellationToken ct = default);
}

public interface INetworkInspectorService
{
    Task<NetworkAuditResult> InspectNetworkAsync(CancellationToken ct = default);
}

public interface ISoftwareUpdaterService
{
    Task<IReadOnlyList<OutdatedApp>> CheckOutdatedAppsAsync(CancellationToken ct = default);
    Task<OperationResult> UpgradeAppAsync(string appId, CancellationToken ct = default);
    Task<OperationResult> UpgradeAllAsync(CancellationToken ct = default);
}

public interface ISmartScanService
{
    Task<SmartScanResult> RunSmartScanAsync(IProgress<SmartScanProgress>? progress = null, CancellationToken ct = default);
}

public interface IIncidentStore
{
    string DataDirectory { get; }
    Task RecordAsync(IncidentEvent incident, CancellationToken ct = default);
    Task<IReadOnlyList<IncidentEvent>> GetRecentAsync(int maxCount = 100, CancellationToken ct = default);
    Task SaveFootholdBaselineAsync(IEnumerable<string> footholdIds, CancellationToken ct = default);
    Task<HashSet<string>> LoadFootholdBaselineAsync(CancellationToken ct = default);
    Task<string> ExportHtmlReportAsync(SecurityPosture posture, IEnumerable<FootholdItem> footholds, IEnumerable<CanaryFile> canaries, IEnumerable<IncidentEvent> incidents, string? outputPath = null, CancellationToken ct = default);
    Task<string> ExportJsonReportAsync(SecurityPosture posture, IEnumerable<FootholdItem> footholds, IEnumerable<CanaryFile> canaries, IEnumerable<IncidentEvent> incidents, string? outputPath = null, CancellationToken ct = default);
}

public interface ISecurityPostureCalculator
{
    SecurityPosture Calculate(
        DefenderStatus? defender,
        IReadOnlyList<FootholdItem> footholds,
        IReadOnlyList<CanaryFile> canaries,
        IReadOnlyList<CanaryAlert> alerts,
        bool canaryMonitoringActive,
        DnsShieldStatus? dnsStatus,
        IReadOnlyList<OutdatedApp> outdatedApps);
}
