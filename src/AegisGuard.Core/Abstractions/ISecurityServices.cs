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

// --- AegisCore Standalone Antivirus & Quarantine Engine ---

public interface IAegisCoreEngine : IDisposable
{
    bool IsRealTimeShieldEnabled { get; }
    bool AutoQuarantineCritical { get; set; }
    int SignatureCount { get; }
    event EventHandler<ThreatDetection>? ThreatDetected;
    event EventHandler? ShieldStateChanged;

    void StartRealTimeShield(IEnumerable<string>? directories = null);
    void StopRealTimeShield();
    Task<ThreatDetection?> ScanFileAsync(string filePath, CancellationToken ct = default);
    Task<FileScanResult> ScanDirectoriesAsync(IEnumerable<string> directories, bool recursive = true, IProgress<FileScanProgress>? progress = null, CancellationToken ct = default);
    Task<FileScanResult> RunQuickScanAsync(IProgress<FileScanProgress>? progress = null, CancellationToken ct = default);
    Task<ThreatDetection> RunSafeEngineTestAsync(CancellationToken ct = default);
    IReadOnlyList<ThreatDetection> GetRecentDetections();
    IReadOnlyList<QuarantineEntry> GetQuarantinedItems();
    Task<OperationResult> QuarantineFileAsync(string filePath, string threatName, CancellationToken ct = default);
    Task<OperationResult> RestoreQuarantinedItemAsync(string quarantineId, CancellationToken ct = default);
    Task<OperationResult> DeleteQuarantinedItemAsync(string quarantineId, CancellationToken ct = default);
}

// --- Behavioral Process Guard & Rollback ---

public interface IBehavioralGuardService
{
    Task<IReadOnlyList<ProcessThreatInfo>> ScanRunningProcessesAsync(CancellationToken ct = default);
    Task<IReadOnlyList<ActiveConnectionInfo>> GetActiveConnectionsAsync(CancellationToken ct = default);
    Task<IReadOnlyList<EventLogAlert>> ScanWindowsEventLogsAsync(CancellationToken ct = default);
    Task<OperationResult> TerminateProcessAsync(int processId, string processName, CancellationToken ct = default);
    Task<OperationResult> CreateRestorePointAsync(string description, CancellationToken ct = default);
    ProcessThreatInfo AnalyzeProcess(ProcessThreatInfo process);
}

// --- Privacy & Hosts Immunization ---

public interface IPrivacyImmunizationService
{
    IReadOnlyList<string> GetManagedBlocklistDomains();
    Task<ImmunizationStatus> GetStatusAsync(CancellationToken ct = default);
    Task<OperationResult> ApplyHostsImmunizationAsync(CancellationToken ct = default);
    Task<OperationResult> RemoveHostsImmunizationAsync(CancellationToken ct = default);
    Task<OperationResult> ApplyPrivacyHardeningAsync(CancellationToken ct = default);
}

// --- System Tune-Up, Junk Cleaner, Startup Manager & File Shredder ---

public interface ISystemTuneUpService
{
    Task<IReadOnlyList<CleanupCategory>> AnalyzeJunkAsync(CancellationToken ct = default);
    Task<CleanupResult> CleanJunkAsync(IEnumerable<CleanupCategory> categories, CancellationToken ct = default);
    Task<IReadOnlyList<StartupAppItem>> GetStartupItemsAsync(CancellationToken ct = default);
    Task<OperationResult> SetStartupItemEnabledAsync(StartupAppItem item, bool enable, CancellationToken ct = default);
    IReadOnlyList<DriveHealthInfo> GetDriveHealth();
    Task<OperationResult> ShredFileAsync(string filePath, int passes = 3, CancellationToken ct = default);
}

// --- Local Encrypted Password Vault ---

public interface IPasswordVaultService
{
    bool IsVaultInitialized { get; }
    bool IsUnlocked { get; }
    Task<OperationResult> CreateOrUnlockAsync(string masterPassword, CancellationToken ct = default);
    void Lock();
    IReadOnlyList<VaultCredential> GetCredentials();
    Task<OperationResult> SaveCredentialAsync(VaultCredential credential, CancellationToken ct = default);
    Task<OperationResult> DeleteCredentialAsync(string id, CancellationToken ct = default);
    string GenerateStrongPassword(int length = 20, bool includeSymbols = true);
    (int Score, string Label) EvaluatePasswordStrength(string password);
}

// --- Persistence Hunter & Ransomware Canaries ---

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

// --- Secondary OS Shield Sync ---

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

// --- Web Shield, Network Inspector, Software Updater, Smart Scan, Store ---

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
        bool coreShieldActive,
        int activeCoreThreats,
        DefenderStatus? osShield,
        IReadOnlyList<FootholdItem> footholds,
        IReadOnlyList<ProcessThreatInfo> processes,
        IReadOnlyList<CanaryFile> canaries,
        IReadOnlyList<CanaryAlert> alerts,
        bool canaryMonitoringActive,
        ImmunizationStatus? immunization,
        DnsShieldStatus? dnsStatus,
        IReadOnlyList<OutdatedApp> outdatedApps);
}
