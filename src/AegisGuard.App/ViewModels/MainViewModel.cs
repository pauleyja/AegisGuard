using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using AegisGuard.App.Infrastructure;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.App.ViewModels;

public sealed class MainViewModel : ObservableObject
{
    private readonly IShellRunner _shell;
    private readonly IAegisCoreEngine _coreEngine;
    private readonly IBehavioralGuardService _behavioralGuard;
    private readonly IFootholdScanner _footholdScanner;
    private readonly IRansomwareCanaryService _canaries;
    private readonly IPrivacyImmunizationService _privacy;
    private readonly ISystemTuneUpService _tuneUp;
    private readonly IPasswordVaultService _vault;
    private readonly IDefenderService _osShield;
    private readonly IDnsWebShieldService _dnsShield;
    private readonly INetworkInspectorService _networkInspector;
    private readonly ISoftwareUpdaterService _updater;
    private readonly ISmartScanService _smartScan;
    private readonly IIncidentStore _store;
    private readonly ISecurityPostureCalculator _postureCalculator;
    private readonly Dispatcher _dispatcher;

    private int _selectedTabIndex;
    private bool _isBusy;
    private bool _isScanning;
    private int _scanProgressPercent;
    private string _scanStageText = "Ready to run 7-Stage Smart Scan";
    private string _scanDetailText = "Audits ReconCore Engine, Behavioral Process Guard, Persistence, Canaries, Privacy, Web DNS, Apps & Junk.";
    private string _statusMessage = "ReconDefender Autonomous Security Suite initialized.";

    private SecurityPosture _posture = new();
    private DefenderStatus _osShieldStatus = new();
    private ImmunizationStatus _immunizationStatus = new();
    private DnsShieldStatus _dnsStatus = new();
    private NetworkAuditResult _networkAudit = new();

    private bool _isCoreShieldEnabled;
    private bool _autoQuarantineCritical = true;
    private string _coreScanStatus = "Real-time file guard monitors Downloads, Desktop, Startup & Temp continuously.";
    private ThreatDetection? _selectedCoreThreat;
    private QuarantineEntry? _selectedQuarantineItem;

    private ProcessThreatInfo? _selectedProcess;
    private FootholdItem? _selectedFoothold;
    private OutdatedApp? _selectedOutdatedApp;
    private StartupAppItem? _selectedStartupItem;
    private VaultCredential? _selectedCredential;

    private string _footholdSearchText = string.Empty;
    private bool _showSuspiciousFootholdsOnly;
    private string _selectedFootholdCategory = "All";
    private bool _isCanaryMonitoring;
    private bool _isNetworkIsolated;

    // Shredder & Tune-Up fields
    private string _shredFilePath = string.Empty;
    private string _junkSummary = "Click 'Analyze Junk & Caches' to calculate safely reclaimable space.";

    // Password Vault & Generator fields
    private string _vaultMasterPassword = string.Empty;
    private bool _isVaultUnlocked;
    private string _newSiteName = string.Empty;
    private string _newUsername = string.Empty;
    private string _newPassword = string.Empty;
    private string _generatedPassword = string.Empty;
    private string _passwordStrengthLabel = "Click Generate";

    private List<FootholdItem> _allFootholds = new();
    private List<ProcessThreatInfo> _allProcesses = new();

    public event EventHandler<SecurityPosture>? PostureChanged;
    public event EventHandler<CanaryAlert>? CanaryAlertNotification;
    public event EventHandler<ThreatDetection>? CoreThreatNotification;

    public MainViewModel(
        IShellRunner shell,
        IAegisCoreEngine coreEngine,
        IBehavioralGuardService behavioralGuard,
        IFootholdScanner footholdScanner,
        IRansomwareCanaryService canaries,
        IPrivacyImmunizationService privacy,
        ISystemTuneUpService tuneUp,
        IPasswordVaultService vault,
        IDefenderService osShield,
        IDnsWebShieldService dnsShield,
        INetworkInspectorService networkInspector,
        ISoftwareUpdaterService updater,
        ISmartScanService smartScan,
        IIncidentStore store,
        ISecurityPostureCalculator postureCalculator,
        Dispatcher dispatcher)
    {
        _shell = shell;
        _coreEngine = coreEngine;
        _behavioralGuard = behavioralGuard;
        _footholdScanner = footholdScanner;
        _canaries = canaries;
        _privacy = privacy;
        _tuneUp = tuneUp;
        _vault = vault;
        _osShield = osShield;
        _dnsShield = dnsShield;
        _networkInspector = networkInspector;
        _updater = updater;
        _smartScan = smartScan;
        _store = store;
        _postureCalculator = postureCalculator;
        _dispatcher = dispatcher;

        DnsProviders = new ObservableCollection<DnsProviderProfile>(_dnsShield.GetProviders());
        FootholdCategories = new ObservableCollection<string>
        {
            "All", "Registry Run", "Scheduled Task", "Windows Service", "WMI Subscription", "Startup Folder", "Winlogon"
        };

        NavigateCommand = new RelayCommand(p =>
        {
            if (p is string s && int.TryParse(s, out var idx))
                SelectedTabIndex = idx;
        });

        ElevateCommand = new RelayCommand(RequestElevation);
        RunSmartScanCommand = new AsyncRelayCommand(RunSmartScanAsync);
        RefreshAllCommand = new AsyncRelayCommand(InitializeAsync);

        // ReconCore AV & Quarantine
        ToggleCoreShieldCommand = new RelayCommand(ToggleCoreShield);
        RunCoreQuickScanCommand = new AsyncRelayCommand(RunCoreQuickScanAsync);
        ScanCustomFolderCommand = new AsyncRelayCommand(ScanCustomFolderAsync);
        RunSafeEngineTestCommand = new AsyncRelayCommand(RunSafeEngineTestAsync);
        QuarantineSelectedThreatCommand = new AsyncRelayCommand(QuarantineSelectedThreatAsync);
        RestoreQuarantineCommand = new AsyncRelayCommand(RestoreSelectedQuarantineAsync);
        DeleteQuarantineCommand = new AsyncRelayCommand(DeleteSelectedQuarantineAsync);
        ApplyBaselineHardeningCommand = new AsyncRelayCommand(ApplyBaselineHardeningAsync);
        ToggleHardeningCommand = new AsyncRelayCommand(ToggleHardeningAsync);

        // Behavioral Process Guard & Rollback
        ScanProcessesCommand = new AsyncRelayCommand(ScanProcessesAndConnectionsAsync);
        TerminateProcessCommand = new AsyncRelayCommand(TerminateSelectedProcessAsync);
        CreateRestorePointCommand = new AsyncRelayCommand(CreateRestorePointAsync);

        // Persistence Hunter
        ScanFootholdsCommand = new AsyncRelayCommand(ScanFootholdsAsync);
        SaveFootholdBaselineCommand = new AsyncRelayCommand(SaveFootholdBaselineAsync);
        RemediateFootholdCommand = new AsyncRelayCommand(RemediateSelectedFootholdAsync);

        // Ransomware Canaries
        DeployCanariesCommand = new AsyncRelayCommand(DeployCanariesAsync);
        VerifyCanariesCommand = new AsyncRelayCommand(VerifyCanariesAsync);
        ToggleCanaryMonitoringCommand = new RelayCommand(ToggleCanaryMonitoring);
        SimulateCanaryTripCommand = new AsyncRelayCommand(SimulateCanaryTripAsync);
        ToggleNetworkIsolationCommand = new AsyncRelayCommand(ToggleNetworkIsolationAsync);
        AcknowledgeAlertsCommand = new RelayCommand(AcknowledgeAlerts);

        // Privacy & Hosts Immunization
        ApplyHostsImmunizationCommand = new AsyncRelayCommand(ApplyHostsImmunizationAsync);
        RemoveHostsImmunizationCommand = new AsyncRelayCommand(RemoveHostsImmunizationAsync);
        ApplyPrivacyHardeningCommand = new AsyncRelayCommand(ApplyPrivacyHardeningAsync);

        // System Tune-Up & Shredder
        AnalyzeJunkCommand = new AsyncRelayCommand(AnalyzeJunkAsync);
        CleanJunkCommand = new AsyncRelayCommand(CleanJunkAsync);
        RefreshStartupCommand = new AsyncRelayCommand(RefreshStartupItemsAsync);
        ToggleStartupItemCommand = new AsyncRelayCommand(ToggleSelectedStartupItemAsync);
        BrowseShredFileCommand = new RelayCommand(BrowseShredFile);
        ShredFileCommand = new AsyncRelayCommand(ShredSelectedFileAsync);

        // Web, Wi-Fi, Vault & Updates
        ApplyDnsProviderCommand = new AsyncRelayCommand(ApplyDnsProviderAsync);
        InspectNetworkCommand = new AsyncRelayCommand(InspectNetworkAsync);
        UnlockVaultCommand = new AsyncRelayCommand(UnlockVaultAsync);
        LockVaultCommand = new RelayCommand(LockVault);
        GeneratePasswordCommand = new RelayCommand(GeneratePassword);
        SaveCredentialCommand = new AsyncRelayCommand(SaveCredentialAsync);
        DeleteCredentialCommand = new AsyncRelayCommand(DeleteSelectedCredentialAsync);
        CopyCredentialPasswordCommand = new RelayCommand(CopySelectedCredentialPassword);
        CheckUpdatesCommand = new AsyncRelayCommand(CheckUpdatesAsync);
        UpgradeSelectedAppCommand = new AsyncRelayCommand(UpgradeSelectedAppAsync);
        UpgradeAllAppsCommand = new AsyncRelayCommand(UpgradeAllAppsAsync);
        ExportHtmlReportCommand = new AsyncRelayCommand(ExportHtmlReportAsync);
        ExportJsonReportCommand = new AsyncRelayCommand(ExportJsonReportAsync);

        _coreEngine.ThreatDetected += OnCoreThreatDetected;
        _coreEngine.ShieldStateChanged += (_, _) => RunOnUiThread(SyncCoreEngineState);
        _canaries.AlertRaised += OnCanaryAlertRaised;
        _canaries.StatusChanged += (_, _) => RunOnUiThread(() => { SyncCanariesFromService(); RecalculatePosture(); });
    }

    public bool IsElevated => _shell.IsElevated;
    public string ElevationBadgeText => IsElevated ? "ADMINISTRATOR" : "STANDARD USER";
    public string MachineName => Environment.MachineName;
    public int CoreSignatureCount => _coreEngine.SignatureCount;

    public int SelectedTabIndex { get => _selectedTabIndex; set => SetProperty(ref _selectedTabIndex, value); }
    public bool IsBusy { get => _isBusy; set => SetProperty(ref _isBusy, value); }
    public bool IsScanning { get => _isScanning; set => SetProperty(ref _isScanning, value); }
    public int ScanProgressPercent { get => _scanProgressPercent; set => SetProperty(ref _scanProgressPercent, value); }
    public string ScanStageText { get => _scanStageText; set => SetProperty(ref _scanStageText, value); }
    public string ScanDetailText { get => _scanDetailText; set => SetProperty(ref _scanDetailText, value); }
    public string StatusMessage { get => _statusMessage; set => SetProperty(ref _statusMessage, value); }

    public SecurityPosture Posture
    {
        get => _posture;
        set { if (SetProperty(ref _posture, value)) PostureChanged?.Invoke(this, value); }
    }

    public DefenderStatus OsShieldStatus { get => _osShieldStatus; set => SetProperty(ref _osShieldStatus, value); }
    public ImmunizationStatus ImmunizationStatus { get => _immunizationStatus; set => SetProperty(ref _immunizationStatus, value); }
    public DnsShieldStatus DnsStatus { get => _dnsStatus; set => SetProperty(ref _dnsStatus, value); }
    public NetworkAuditResult NetworkAudit { get => _networkAudit; set => SetProperty(ref _networkAudit, value); }

    public bool IsCoreShieldEnabled { get => _isCoreShieldEnabled; set => SetProperty(ref _isCoreShieldEnabled, value); }
    public bool AutoQuarantineCritical
    {
        get => _autoQuarantineCritical;
        set { if (SetProperty(ref _autoQuarantineCritical, value)) _coreEngine.AutoQuarantineCritical = value; }
    }
    public string CoreScanStatus { get => _coreScanStatus; set => SetProperty(ref _coreScanStatus, value); }
    public ThreatDetection? SelectedCoreThreat { get => _selectedCoreThreat; set => SetProperty(ref _selectedCoreThreat, value); }
    public QuarantineEntry? SelectedQuarantineItem { get => _selectedQuarantineItem; set => SetProperty(ref _selectedQuarantineItem, value); }

    public ProcessThreatInfo? SelectedProcess { get => _selectedProcess; set => SetProperty(ref _selectedProcess, value); }
    public FootholdItem? SelectedFoothold { get => _selectedFoothold; set => SetProperty(ref _selectedFoothold, value); }
    public OutdatedApp? SelectedOutdatedApp { get => _selectedOutdatedApp; set => SetProperty(ref _selectedOutdatedApp, value); }
    public StartupAppItem? SelectedStartupItem { get => _selectedStartupItem; set => SetProperty(ref _selectedStartupItem, value); }
    public VaultCredential? SelectedCredential { get => _selectedCredential; set => SetProperty(ref _selectedCredential, value); }

    public string FootholdSearchText
    {
        get => _footholdSearchText;
        set { if (SetProperty(ref _footholdSearchText, value)) ApplyFootholdFilter(); }
    }
    public bool ShowSuspiciousFootholdsOnly
    {
        get => _showSuspiciousFootholdsOnly;
        set { if (SetProperty(ref _showSuspiciousFootholdsOnly, value)) ApplyFootholdFilter(); }
    }
    public string SelectedFootholdCategory
    {
        get => _selectedFootholdCategory;
        set { if (SetProperty(ref _selectedFootholdCategory, value)) ApplyFootholdFilter(); }
    }
    public bool IsCanaryMonitoring { get => _isCanaryMonitoring; set => SetProperty(ref _isCanaryMonitoring, value); }
    public bool IsNetworkIsolated { get => _isNetworkIsolated; set => SetProperty(ref _isNetworkIsolated, value); }

    public string ShredFilePath { get => _shredFilePath; set => SetProperty(ref _shredFilePath, value); }
    public string JunkSummary { get => _junkSummary; set => SetProperty(ref _junkSummary, value); }

    public string VaultMasterPassword { get => _vaultMasterPassword; set => SetProperty(ref _vaultMasterPassword, value); }
    public bool IsVaultUnlocked { get => _isVaultUnlocked; set => SetProperty(ref _isVaultUnlocked, value); }
    public string NewSiteName { get => _newSiteName; set => SetProperty(ref _newSiteName, value); }
    public string NewUsername { get => _newUsername; set => SetProperty(ref _newUsername, value); }
    public string NewPassword { get => _newPassword; set => SetProperty(ref _newPassword, value); }
    public string GeneratedPassword { get => _generatedPassword; set => SetProperty(ref _generatedPassword, value); }
    public string PasswordStrengthLabel { get => _passwordStrengthLabel; set => SetProperty(ref _passwordStrengthLabel, value); }

    public ObservableCollection<SmartScanStageResult> SmartScanStages { get; } = new();
    public ObservableCollection<ThreatDetection> CoreDetections { get; } = new();
    public ObservableCollection<QuarantineEntry> QuarantineItems { get; } = new();
    public ObservableCollection<ProcessThreatInfo> RunningProcesses { get; } = new();
    public ObservableCollection<ActiveConnectionInfo> ActiveConnections { get; } = new();
    public ObservableCollection<EventLogAlert> EventLogAlerts { get; } = new();
    public ObservableCollection<FootholdItem> FilteredFootholds { get; } = new();
    public ObservableCollection<string> FootholdCategories { get; }
    public ObservableCollection<CanaryFile> Canaries { get; } = new();
    public ObservableCollection<CanaryAlert> CanaryAlerts { get; } = new();
    public ObservableCollection<CleanupCategory> JunkCategories { get; } = new();
    public ObservableCollection<StartupAppItem> StartupItems { get; } = new();
    public ObservableCollection<DriveHealthInfo> DriveHealthItems { get; } = new();
    public ObservableCollection<DnsProviderProfile> DnsProviders { get; }
    public ObservableCollection<NetworkDevice> NetworkDevices { get; } = new();
    public ObservableCollection<PortFinding> GatewayPorts { get; } = new();
    public ObservableCollection<VaultCredential> VaultCredentials { get; } = new();
    public ObservableCollection<OutdatedApp> OutdatedApps { get; } = new();
    public ObservableCollection<IncidentEvent> Incidents { get; } = new();

    // Commands
    public RelayCommand NavigateCommand { get; }
    public RelayCommand ElevateCommand { get; }
    public AsyncRelayCommand RunSmartScanCommand { get; }
    public AsyncRelayCommand RefreshAllCommand { get; }

    public RelayCommand ToggleCoreShieldCommand { get; }
    public AsyncRelayCommand RunCoreQuickScanCommand { get; }
    public AsyncRelayCommand ScanCustomFolderCommand { get; }
    public AsyncRelayCommand RunSafeEngineTestCommand { get; }
    public AsyncRelayCommand QuarantineSelectedThreatCommand { get; }
    public AsyncRelayCommand RestoreQuarantineCommand { get; }
    public AsyncRelayCommand DeleteQuarantineCommand { get; }
    public AsyncRelayCommand ApplyBaselineHardeningCommand { get; }
    public AsyncRelayCommand ToggleHardeningCommand { get; }

    public AsyncRelayCommand ScanProcessesCommand { get; }
    public AsyncRelayCommand TerminateProcessCommand { get; }
    public AsyncRelayCommand CreateRestorePointCommand { get; }

    public AsyncRelayCommand ScanFootholdsCommand { get; }
    public AsyncRelayCommand SaveFootholdBaselineCommand { get; }
    public AsyncRelayCommand RemediateFootholdCommand { get; }

    public AsyncRelayCommand DeployCanariesCommand { get; }
    public AsyncRelayCommand VerifyCanariesCommand { get; }
    public RelayCommand ToggleCanaryMonitoringCommand { get; }
    public AsyncRelayCommand SimulateCanaryTripCommand { get; }
    public AsyncRelayCommand ToggleNetworkIsolationCommand { get; }
    public RelayCommand AcknowledgeAlertsCommand { get; }

    public AsyncRelayCommand ApplyHostsImmunizationCommand { get; }
    public AsyncRelayCommand RemoveHostsImmunizationCommand { get; }
    public AsyncRelayCommand ApplyPrivacyHardeningCommand { get; }

    public AsyncRelayCommand AnalyzeJunkCommand { get; }
    public AsyncRelayCommand CleanJunkCommand { get; }
    public AsyncRelayCommand RefreshStartupCommand { get; }
    public AsyncRelayCommand ToggleStartupItemCommand { get; }
    public RelayCommand BrowseShredFileCommand { get; }
    public AsyncRelayCommand ShredFileCommand { get; }

    public AsyncRelayCommand ApplyDnsProviderCommand { get; }
    public AsyncRelayCommand InspectNetworkCommand { get; }
    public AsyncRelayCommand UnlockVaultCommand { get; }
    public RelayCommand LockVaultCommand { get; }
    public RelayCommand GeneratePasswordCommand { get; }
    public AsyncRelayCommand SaveCredentialCommand { get; }
    public AsyncRelayCommand DeleteCredentialCommand { get; }
    public RelayCommand CopyCredentialPasswordCommand { get; }
    public AsyncRelayCommand CheckUpdatesCommand { get; }
    public AsyncRelayCommand UpgradeSelectedAppCommand { get; }
    public AsyncRelayCommand UpgradeAllAppsCommand { get; }
    public AsyncRelayCommand ExportHtmlReportCommand { get; }
    public AsyncRelayCommand ExportJsonReportCommand { get; }

    public async Task InitializeAsync()
    {
        IsBusy = true;
        StatusMessage = "Arming ReconCore Real-Time Shield and loading endpoint telemetry...";
        try
        {
            if (!_coreEngine.IsRealTimeShieldEnabled)
                _coreEngine.StartRealTimeShield();

            if (_canaries.GetCanaries().Count > 0 && !_canaries.IsMonitoring)
                _canaries.StartMonitoring();

            SyncCoreEngineState();
            SyncCanariesFromService();
            ReplaceCollection(DriveHealthItems, _tuneUp.GetDriveHealth());
            GeneratePassword();

            var osTask = _osShield.GetStatusAsync();
            var immTask = _privacy.GetStatusAsync();
            var dnsTask = _dnsShield.GetStatusAsync();
            var incTask = _store.GetRecentAsync(100);
            var startTask = _tuneUp.GetStartupItemsAsync();

            await Task.WhenAll(osTask, immTask, dnsTask, incTask, startTask);

            OsShieldStatus = osTask.Result;
            ImmunizationStatus = immTask.Result;
            DnsStatus = dnsTask.Result;
            ReplaceCollection(Incidents, incTask.Result);
            ReplaceCollection(StartupItems, startTask.Result);

            RecalculatePosture();
            StatusMessage = $"ReconDefender active at {DateTime.Now:HH:mm:ss}. ReconCore Real-Time Shield is armed.";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Initialization notice: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RunSmartScanAsync()
    {
        if (IsScanning) return;

        SelectedTabIndex = 0;
        IsScanning = true;
        IsBusy = true;
        ScanProgressPercent = 0;
        SmartScanStages.Clear();

        try
        {
            var progress = new Progress<SmartScanProgress>(p =>
            {
                ScanProgressPercent = p.PercentComplete;
                ScanStageText = p.CurrentStage;
                ScanDetailText = p.StatusDetail;
            });

            var result = await _smartScan.RunSmartScanAsync(progress);

            if (result.DefenderStatus is not null) OsShieldStatus = result.DefenderStatus;
            if (result.ImmunizationStatus is not null) ImmunizationStatus = result.ImmunizationStatus;
            if (result.DnsStatus is not null) DnsStatus = result.DnsStatus;

            _allFootholds = result.Footholds;
            ApplyFootholdFilter();

            _allProcesses = result.SuspiciousProcesses;
            ReplaceCollection(RunningProcesses, result.SuspiciousProcesses);
            ReplaceCollection(OutdatedApps, result.OutdatedApps);
            ReplaceCollection(SmartScanStages, result.Stages);

            SyncCoreEngineState();
            SyncCanariesFromService();
            await RefreshIncidentsAsync();
            RecalculatePosture();

            StatusMessage = $"7-Stage Smart Scan complete — Score {result.SecurityScore}/100 ({result.TotalIssues} item(s) to review).";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Smart Scan error: {ex.Message}";
        }
        finally
        {
            IsScanning = false;
            IsBusy = false;
        }
    }

    // --- ReconCore Autonomous AV & Quarantine ---

    private void ToggleCoreShield()
    {
        if (_coreEngine.IsRealTimeShieldEnabled)
        {
            _coreEngine.StopRealTimeShield();
            StatusMessage = "ReconCore Real-Time File Shield paused.";
        }
        else
        {
            _coreEngine.StartRealTimeShield();
            StatusMessage = "ReconCore Real-Time File Shield ARMED.";
        }
        SyncCoreEngineState();
        RecalculatePosture();
    }

    private async Task RunCoreQuickScanAsync()
    {
        IsBusy = true;
        CoreScanStatus = "Scanning Downloads, Desktop, Startup & Temp with ReconCore signatures & heuristics...";
        try
        {
            var progress = new Progress<FileScanProgress>(p =>
                CoreScanStatus = $"Scanned {p.FilesScanned} files ({p.ThreatsFound} threats) — {Path.GetFileName(p.CurrentFile)}");
            var res = await _coreEngine.RunQuickScanAsync(progress);
            CoreScanStatus = res.Summary;
            StatusMessage = res.Summary;
            SyncCoreEngineState();
            await RefreshIncidentsAsync();
            RecalculatePosture();
        }
        finally { IsBusy = false; }
    }

    private async Task ScanCustomFolderAsync()
    {
        using var dlg = new System.Windows.Forms.FolderBrowserDialog
        {
            Description = "Select a folder to scan with ReconCore Autonomous Engine"
        };
        if (dlg.ShowDialog() != System.Windows.Forms.DialogResult.OK || string.IsNullOrWhiteSpace(dlg.SelectedPath))
            return;

        IsBusy = true;
        CoreScanStatus = $"Deep scanning {dlg.SelectedPath}...";
        try
        {
            var progress = new Progress<FileScanProgress>(p =>
                CoreScanStatus = $"Scanned {p.FilesScanned} files ({p.ThreatsFound} threats) — {Path.GetFileName(p.CurrentFile)}");
            var res = await _coreEngine.ScanDirectoriesAsync([dlg.SelectedPath], recursive: true, progress);
            CoreScanStatus = res.Summary;
            StatusMessage = res.Summary;
            SyncCoreEngineState();
            await RefreshIncidentsAsync();
            RecalculatePosture();
        }
        finally { IsBusy = false; }
    }

    private async Task RunSafeEngineTestAsync()
    {
        IsBusy = true;
        try
        {
            var detection = await _coreEngine.RunSafeEngineTestAsync();
            SyncCoreEngineState();
            await RefreshIncidentsAsync();
            RecalculatePosture();
            CoreScanStatus = $"Self-Test PASSED: Detected '{detection.ThreatName}' and encrypted it inside Quarantine Vault.";
            StatusMessage = CoreScanStatus;
        }
        finally { IsBusy = false; }
    }

    private async Task QuarantineSelectedThreatAsync()
    {
        if (SelectedCoreThreat is null)
        {
            StatusMessage = "Select a detected threat first.";
            return;
        }
        var res = await _coreEngine.QuarantineFileAsync(SelectedCoreThreat.FilePath, SelectedCoreThreat.ThreatName);
        StatusMessage = res.Message;
        SyncCoreEngineState();
        await RefreshIncidentsAsync();
        RecalculatePosture();
    }

    private async Task RestoreSelectedQuarantineAsync()
    {
        if (SelectedQuarantineItem is null)
        {
            StatusMessage = "Select a quarantined item first.";
            return;
        }
        var res = await _coreEngine.RestoreQuarantinedItemAsync(SelectedQuarantineItem.Id);
        StatusMessage = res.Message;
        SyncCoreEngineState();
    }

    private async Task DeleteSelectedQuarantineAsync()
    {
        if (SelectedQuarantineItem is null)
        {
            StatusMessage = "Select a quarantined item first.";
            return;
        }
        var res = await _coreEngine.DeleteQuarantinedItemAsync(SelectedQuarantineItem.Id);
        StatusMessage = res.Message;
        SyncCoreEngineState();
    }

    private async Task ApplyBaselineHardeningAsync()
    {
        IsBusy = true;
        StatusMessage = "Applying OS Firewall & Endpoint Hardening Baseline...";
        try
        {
            var res = await _osShield.ApplyBaselineHardeningAsync();
            StatusMessage = res.Message;
            if (res.RequiresElevation) PromptElevationIfNeeded(res.Message);
            OsShieldStatus = await _osShield.GetStatusAsync();
            await RefreshIncidentsAsync();
            RecalculatePosture();
        }
        finally { IsBusy = false; }
    }

    private async Task ToggleHardeningAsync(object? parameter)
    {
        if (parameter is not string settingName || !Enum.TryParse<HardeningSetting>(settingName, out var setting))
            return;

        var enable = setting switch
        {
            HardeningSetting.PuaProtection => !OsShieldStatus.PuaProtectionEnabled,
            HardeningSetting.ControlledFolderAccess => !OsShieldStatus.ControlledFolderAccessEnabled,
            HardeningSetting.NetworkProtection => !OsShieldStatus.NetworkProtectionEnabled,
            HardeningSetting.CloudProtection => !OsShieldStatus.CloudProtectionEnabled,
            HardeningSetting.WindowsFirewallAllProfiles => !OsShieldStatus.AllFirewallsEnabled,
            _ => true
        };

        IsBusy = true;
        try
        {
            var res = await _osShield.ApplyHardeningSettingAsync(setting, enable);
            StatusMessage = res.Message;
            if (res.RequiresElevation) PromptElevationIfNeeded(res.Message);
            OsShieldStatus = await _osShield.GetStatusAsync();
            RecalculatePosture();
        }
        finally { IsBusy = false; }
    }

    // --- Behavioral Process Guard & Rollback ---

    private async Task ScanProcessesAndConnectionsAsync()
    {
        IsBusy = true;
        StatusMessage = "Inspecting process trees, active TCP sockets & Windows Event Logs (7045 / 4104)...";
        try
        {
            var procsTask = _behavioralGuard.ScanRunningProcessesAsync();
            var connsTask = _behavioralGuard.GetActiveConnectionsAsync();
            var logsTask = _behavioralGuard.ScanWindowsEventLogsAsync();
            await Task.WhenAll(procsTask, connsTask, logsTask);

            _allProcesses = procsTask.Result.ToList();
            ReplaceCollection(RunningProcesses, _allProcesses);
            ReplaceCollection(ActiveConnections, connsTask.Result);
            ReplaceCollection(EventLogAlerts, logsTask.Result);
            await RefreshIncidentsAsync();
            RecalculatePosture();
            var flagged = _allProcesses.Count(p => p.RiskLevel >= RiskLevel.Medium);
            StatusMessage = $"Behavioral Guard inspected {_allProcesses.Count} processes ({flagged} flagged), {ActiveConnections.Count} sockets, and {EventLogAlerts.Count} event log alert(s).";
        }
        finally { IsBusy = false; }
    }

    private async Task TerminateSelectedProcessAsync()
    {
        if (SelectedProcess is null)
        {
            StatusMessage = "Select a running process first.";
            return;
        }

        var proc = SelectedProcess;
        var confirm = System.Windows.MessageBox.Show(
            $"Terminate process '{proc.ProcessName}' (PID {proc.ProcessId}) and its child tree?\n\nCommand: {proc.CommandLine}",
            "Confirm Process Containment",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm != MessageBoxResult.Yes) return;

        var res = await _behavioralGuard.TerminateProcessAsync(proc.ProcessId, proc.ProcessName);
        StatusMessage = res.Message;
        if (res.RequiresElevation) PromptElevationIfNeeded(res.Message);
        await ScanProcessesAndConnectionsAsync();
    }

    private async Task CreateRestorePointAsync()
    {
        IsBusy = true;
        StatusMessage = "Creating Windows System Rollback Checkpoint...";
        try
        {
            var res = await _behavioralGuard.CreateRestorePointAsync($"ReconDefender Checkpoint {DateTime.Now:yyyy-MM-dd HH:mm}");
            StatusMessage = res.Message;
            if (res.RequiresElevation) PromptElevationIfNeeded(res.Message);
            await RefreshIncidentsAsync();
        }
        finally { IsBusy = false; }
    }

    // --- Persistence Hunter ---

    private async Task ScanFootholdsAsync()
    {
        IsBusy = true;
        StatusMessage = "Hunting persistence mechanisms (Registry, Tasks, Services, WMI, Startup, Winlogon)...";
        try
        {
            var baseline = await _store.LoadFootholdBaselineAsync();
            _allFootholds = (await _footholdScanner.ScanAllAsync(baseline)).ToList();
            ApplyFootholdFilter();
            await RefreshIncidentsAsync();
            RecalculatePosture();
            StatusMessage = $"Persistence Hunter scanned {_allFootholds.Count} items ({_allFootholds.Count(f => f.RiskLevel >= RiskLevel.Medium)} flagged).";
        }
        finally { IsBusy = false; }
    }

    private async Task SaveFootholdBaselineAsync()
    {
        if (_allFootholds.Count == 0)
        {
            StatusMessage = "Run a Persistence Hunt first before snapshotting a trusted baseline.";
            return;
        }
        await _store.SaveFootholdBaselineAsync(_allFootholds.Select(f => f.Id));
        foreach (var item in _allFootholds) item.IsNewSinceBaseline = false;
        ApplyFootholdFilter();
        StatusMessage = $"Saved trusted baseline of {_allFootholds.Count} persistence entries.";
    }

    private async Task RemediateSelectedFootholdAsync()
    {
        if (SelectedFoothold is null)
        {
            StatusMessage = "Select a persistence entry first to neutralize it.";
            return;
        }

        var item = SelectedFoothold;
        var confirm = System.Windows.MessageBox.Show(
            $"Quarantine / disable '{item.Name}' ({item.CategoryDisplay})?\n\nCommand: {item.CommandLine}",
            "Confirm Persistence Remediation",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        IsBusy = true;
        try
        {
            var res = await _footholdScanner.RemediateAsync(item);
            StatusMessage = res.Message;
            if (res.RequiresElevation) PromptElevationIfNeeded(res.Message);
            ApplyFootholdFilter();
            await RefreshIncidentsAsync();
            RecalculatePosture();
        }
        finally { IsBusy = false; }
    }

    // --- Ransomware Canaries ---

    private async Task DeployCanariesAsync()
    {
        IsBusy = true;
        try
        {
            var deployed = await _canaries.DeployCanariesAsync();
            SyncCanariesFromService();
            await RefreshIncidentsAsync();
            RecalculatePosture();
            StatusMessage = $"Deployed & armed {deployed.Count} ransomware canary traps.";
        }
        finally { IsBusy = false; }
    }

    private async Task VerifyCanariesAsync()
    {
        IsBusy = true;
        try
        {
            var checkedCanaries = await _canaries.VerifyIntegrityAsync();
            SyncCanariesFromService();
            await RefreshIncidentsAsync();
            RecalculatePosture();
            StatusMessage = $"Verified SHA-256 integrity across {checkedCanaries.Count} canary traps.";
        }
        finally { IsBusy = false; }
    }

    private void ToggleCanaryMonitoring()
    {
        if (_canaries.IsMonitoring) _canaries.StopMonitoring();
        else _canaries.StartMonitoring();
        SyncCanariesFromService();
        RecalculatePosture();
        StatusMessage = _canaries.IsMonitoring ? "Canary real-time watcher ARMED." : "Canary watcher paused.";
    }

    private async Task SimulateCanaryTripAsync()
    {
        var alert = await _canaries.SimulateCanaryTripAsync();
        if (alert is not null)
        {
            SyncCanariesFromService();
            await RefreshIncidentsAsync();
            RecalculatePosture();
            StatusMessage = "Simulated ransomware canary alarm fired!";
        }
    }

    private async Task ToggleNetworkIsolationAsync()
    {
        var nextState = !_canaries.IsNetworkIsolated;
        var confirm = System.Windows.MessageBox.Show(
            nextState
                ? "ENGAGE EMERGENCY HOST ISOLATION?\n\nThis blocks all outbound traffic via Windows Firewall to contain active ransomware."
                : "Release Host Network Isolation and restore normal network access?",
            "Host Network Isolation",
            MessageBoxButton.YesNo,
            nextState ? MessageBoxImage.Stop : MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;

        IsBusy = true;
        try
        {
            var res = await _canaries.ToggleNetworkIsolationAsync(nextState);
            StatusMessage = res.Message;
            if (res.RequiresElevation) PromptElevationIfNeeded(res.Message);
            SyncCanariesFromService();
            await RefreshIncidentsAsync();
        }
        finally { IsBusy = false; }
    }

    private void AcknowledgeAlerts()
    {
        _canaries.AcknowledgeAllAlerts();
        SyncCanariesFromService();
        RecalculatePosture();
        StatusMessage = "All canary alerts acknowledged.";
    }

    // --- Privacy & Hosts Immunization ---

    private async Task ApplyHostsImmunizationAsync()
    {
        IsBusy = true;
        try
        {
            var res = await _privacy.ApplyHostsImmunizationAsync();
            StatusMessage = res.Message;
            if (res.RequiresElevation) PromptElevationIfNeeded(res.Message);
            ImmunizationStatus = await _privacy.GetStatusAsync();
            await RefreshIncidentsAsync();
            RecalculatePosture();
        }
        finally { IsBusy = false; }
    }

    private async Task RemoveHostsImmunizationAsync()
    {
        IsBusy = true;
        try
        {
            var res = await _privacy.RemoveHostsImmunizationAsync();
            StatusMessage = res.Message;
            if (res.RequiresElevation) PromptElevationIfNeeded(res.Message);
            ImmunizationStatus = await _privacy.GetStatusAsync();
            RecalculatePosture();
        }
        finally { IsBusy = false; }
    }

    private async Task ApplyPrivacyHardeningAsync()
    {
        IsBusy = true;
        try
        {
            var res = await _privacy.ApplyPrivacyHardeningAsync();
            StatusMessage = res.Message;
            ImmunizationStatus = await _privacy.GetStatusAsync();
            await RefreshIncidentsAsync();
        }
        finally { IsBusy = false; }
    }

    // --- System Tune-Up, Startup Manager & Secure Shredder ---

    private async Task AnalyzeJunkAsync()
    {
        IsBusy = true;
        JunkSummary = "Analyzing temporary folders, browser caches, and crash dumps...";
        try
        {
            var cats = await _tuneUp.AnalyzeJunkAsync();
            ReplaceCollection(JunkCategories, cats);
            ReplaceCollection(DriveHealthItems, _tuneUp.GetDriveHealth());
            var totalBytes = cats.Sum(c => c.SizeBytes);
            var totalFiles = cats.Sum(c => c.FileCount);
            JunkSummary = $"Found {CleanupCategory.FormatBytes(totalBytes)} across {totalFiles} temporary/cache file(s) ready to clean.";
            StatusMessage = JunkSummary;
        }
        finally { IsBusy = false; }
    }

    private async Task CleanJunkAsync()
    {
        if (JunkCategories.Count == 0)
            await AnalyzeJunkAsync();

        IsBusy = true;
        try
        {
            var res = await _tuneUp.CleanJunkAsync(JunkCategories);
            JunkSummary = res.Summary;
            StatusMessage = res.Summary;
            await AnalyzeJunkAsync();
            await RefreshIncidentsAsync();
        }
        finally { IsBusy = false; }
    }

    private async Task RefreshStartupItemsAsync()
    {
        var items = await _tuneUp.GetStartupItemsAsync();
        ReplaceCollection(StartupItems, items);
        StatusMessage = $"Loaded {items.Count} startup program(s).";
    }

    private async Task ToggleSelectedStartupItemAsync()
    {
        if (SelectedStartupItem is null)
        {
            StatusMessage = "Select a startup app first.";
            return;
        }

        var nextEnable = !SelectedStartupItem.IsEnabled;
        var res = await _tuneUp.SetStartupItemEnabledAsync(SelectedStartupItem, nextEnable);
        StatusMessage = res.Message;
        if (res.RequiresElevation) PromptElevationIfNeeded(res.Message);
        await RefreshStartupItemsAsync();
    }

    private void BrowseShredFile()
    {
        using var dlg = new System.Windows.Forms.OpenFileDialog
        {
            Title = "Select a sensitive file to permanently shred (3-pass cryptographic overwrite)"
        };
        if (dlg.ShowDialog() == System.Windows.Forms.DialogResult.OK)
        {
            ShredFilePath = dlg.FileName;
        }
    }

    private async Task ShredSelectedFileAsync()
    {
        if (string.IsNullOrWhiteSpace(ShredFilePath))
        {
            StatusMessage = "Choose a file to shred first.";
            return;
        }

        var confirm = System.Windows.MessageBox.Show(
            $"PERMANENTLY SHRED FILE?\n\n{ShredFilePath}\n\nThis overwrites the file 3 times and permanently erases it beyond recovery.",
            "Confirm 3-Pass Secure Shred",
            MessageBoxButton.YesNo,
            MessageBoxImage.Stop);
        if (confirm != MessageBoxResult.Yes) return;

        IsBusy = true;
        try
        {
            var res = await _tuneUp.ShredFileAsync(ShredFilePath, passes: 3);
            StatusMessage = res.Message;
            if (res.Success) ShredFilePath = string.Empty;
            await RefreshIncidentsAsync();
        }
        finally { IsBusy = false; }
    }

    // --- Web, Wi-Fi, Vault & Updates ---

    private async Task ApplyDnsProviderAsync(object? parameter)
    {
        if (parameter is not string providerId) return;
        IsBusy = true;
        try
        {
            var res = await _dnsShield.ApplyProviderAsync(providerId);
            StatusMessage = res.Message;
            if (res.RequiresElevation) PromptElevationIfNeeded(res.Message);
            DnsStatus = await _dnsShield.GetStatusAsync();
            await RefreshIncidentsAsync();
            RecalculatePosture();
        }
        finally { IsBusy = false; }
    }

    private async Task InspectNetworkAsync()
    {
        IsBusy = true;
        StatusMessage = "Inspecting LAN devices and auditing gateway ports...";
        try
        {
            NetworkAudit = await _networkInspector.InspectNetworkAsync();
            ReplaceCollection(NetworkDevices, NetworkAudit.Devices);
            ReplaceCollection(GatewayPorts, NetworkAudit.GatewayPorts);
            StatusMessage = NetworkAudit.Summary;
        }
        finally { IsBusy = false; }
    }

    private async Task UnlockVaultAsync()
    {
        var res = await _vault.CreateOrUnlockAsync(VaultMasterPassword);
        StatusMessage = res.Message;
        IsVaultUnlocked = _vault.IsUnlocked;
        if (IsVaultUnlocked)
        {
            VaultMasterPassword = string.Empty;
            ReplaceCollection(VaultCredentials, _vault.GetCredentials());
        }
    }

    private void LockVault()
    {
        _vault.Lock();
        IsVaultUnlocked = false;
        VaultCredentials.Clear();
        StatusMessage = "Encrypted Password Vault locked.";
    }

    private void GeneratePassword()
    {
        GeneratedPassword = _vault.GenerateStrongPassword(20, includeSymbols: true);
        var (score, label) = _vault.EvaluatePasswordStrength(GeneratedPassword);
        PasswordStrengthLabel = $"{label} ({score}/100)";
        NewPassword = GeneratedPassword;
    }

    private async Task SaveCredentialAsync()
    {
        var res = await _vault.SaveCredentialAsync(new VaultCredential
        {
            SiteName = NewSiteName.Trim(),
            Username = NewUsername.Trim(),
            Password = NewPassword
        });
        StatusMessage = res.Message;
        if (res.Success)
        {
            NewSiteName = string.Empty;
            NewUsername = string.Empty;
            GeneratePassword();
            ReplaceCollection(VaultCredentials, _vault.GetCredentials());
        }
    }

    private async Task DeleteSelectedCredentialAsync()
    {
        if (SelectedCredential is null) return;
        var res = await _vault.DeleteCredentialAsync(SelectedCredential.Id);
        StatusMessage = res.Message;
        ReplaceCollection(VaultCredentials, _vault.GetCredentials());
    }

    private void CopySelectedCredentialPassword()
    {
        if (SelectedCredential is null) return;
        System.Windows.Clipboard.SetText(SelectedCredential.Password);
        StatusMessage = $"Copied password for '{SelectedCredential.SiteName}' to clipboard.";
    }

    private async Task CheckUpdatesAsync()
    {
        IsBusy = true;
        try
        {
            var apps = await _updater.CheckOutdatedAppsAsync();
            ReplaceCollection(OutdatedApps, apps);
            RecalculatePosture();
            StatusMessage = apps.Count == 0
                ? "All tracked applications are up to date."
                : $"Found {apps.Count} outdated application(s).";
        }
        finally { IsBusy = false; }
    }

    private async Task UpgradeSelectedAppAsync()
    {
        if (SelectedOutdatedApp is null) return;
        IsBusy = true;
        try
        {
            var res = await _updater.UpgradeAppAsync(SelectedOutdatedApp.Id);
            StatusMessage = res.Message;
            await CheckUpdatesAsync();
            await RefreshIncidentsAsync();
        }
        finally { IsBusy = false; }
    }

    private async Task UpgradeAllAppsAsync()
    {
        IsBusy = true;
        try
        {
            var res = await _updater.UpgradeAllAsync();
            StatusMessage = res.Message;
            await CheckUpdatesAsync();
            await RefreshIncidentsAsync();
        }
        finally { IsBusy = false; }
    }

    private async Task RefreshIncidentsAsync() => ReplaceCollection(Incidents, await _store.GetRecentAsync(120));

    private async Task ExportHtmlReportAsync()
    {
        var path = await _store.ExportHtmlReportAsync(Posture, _allFootholds, Canaries, Incidents);
        StatusMessage = $"HTML Security Report exported to: {path}";
        TryOpenFile(path);
    }

    private async Task ExportJsonReportAsync()
    {
        var path = await _store.ExportJsonReportAsync(Posture, _allFootholds, Canaries, Incidents);
        StatusMessage = $"JSON Incident Bundle exported to: {path}";
        TryOpenFile(path);
    }

    private void OnCoreThreatDetected(object? sender, ThreatDetection threat)
    {
        RunOnUiThread(() =>
        {
            SyncCoreEngineState();
            RecalculatePosture();
            StatusMessage = $"ReconCore detected '{threat.ThreatName}' in {threat.FileName}!";
            CoreThreatNotification?.Invoke(this, threat);
        });
    }

    private void OnCanaryAlertRaised(object? sender, CanaryAlert alert)
    {
        RunOnUiThread(() =>
        {
            SyncCanariesFromService();
            RecalculatePosture();
            StatusMessage = $"CRITICAL CANARY TRIP: {alert.Description}";
            CanaryAlertNotification?.Invoke(this, alert);
        });
    }

    private void RunOnUiThread(Action action)
    {
        try
        {
            if (_dispatcher.HasShutdownStarted || _dispatcher.HasShutdownFinished)
                return;

            if (_dispatcher.CheckAccess())
                action();
            else
                _dispatcher.BeginInvoke(action);
        }
        catch (Exception ex)
        {
            CrashLogger.Log("MainViewModel.RunOnUiThread", ex);
        }
    }

    private void SyncCoreEngineState()
    {
        IsCoreShieldEnabled = _coreEngine.IsRealTimeShieldEnabled;
        ReplaceCollection(CoreDetections, _coreEngine.GetRecentDetections());
        ReplaceCollection(QuarantineItems, _coreEngine.GetQuarantinedItems());
    }

    private void SyncCanariesFromService()
    {
        IsCanaryMonitoring = _canaries.IsMonitoring;
        IsNetworkIsolated = _canaries.IsNetworkIsolated;
        ReplaceCollection(Canaries, _canaries.GetCanaries());
        ReplaceCollection(CanaryAlerts, _canaries.GetAlerts());
    }

    private void ApplyFootholdFilter()
    {
        IEnumerable<FootholdItem> query = _allFootholds;
        if (ShowSuspiciousFootholdsOnly)
            query = query.Where(f => f.RiskLevel >= RiskLevel.Medium && !f.IsRemediated);
        if (!string.IsNullOrWhiteSpace(SelectedFootholdCategory) && SelectedFootholdCategory != "All")
            query = query.Where(f => f.CategoryDisplay.Equals(SelectedFootholdCategory, StringComparison.OrdinalIgnoreCase));
        if (!string.IsNullOrWhiteSpace(FootholdSearchText))
        {
            var term = FootholdSearchText.Trim();
            query = query.Where(f =>
                f.Name.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                f.CommandLine.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                f.Publisher.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                f.RiskReasonsSummary.Contains(term, StringComparison.OrdinalIgnoreCase));
        }
        ReplaceCollection(FilteredFootholds, query);
    }

    private void RecalculatePosture()
    {
        var activeCoreThreats = CoreDetections.Count(d => !d.IsQuarantined);
        Posture = _postureCalculator.Calculate(
            IsCoreShieldEnabled,
            activeCoreThreats,
            OsShieldStatus,
            _allFootholds,
            _allProcesses,
            Canaries,
            CanaryAlerts,
            IsCanaryMonitoring,
            ImmunizationStatus,
            DnsStatus,
            OutdatedApps);
    }

    private void RequestElevation()
    {
        if (IsElevated)
        {
            StatusMessage = "ReconDefender is already running with Administrator privileges.";
            return;
        }
        if (ElevationHelper.TryRestartElevated())
            System.Windows.Application.Current.Shutdown();
        else
            StatusMessage = "UAC elevation was canceled.";
    }

    private void PromptElevationIfNeeded(string reason)
    {
        if (IsElevated) return;
        var res = System.Windows.MessageBox.Show(
            $"{reason}\n\nThis action requires Administrator privileges. Restart ReconDefender as Administrator now?",
            "Administrator Elevation Required",
            MessageBoxButton.YesNo,
            MessageBoxImage.Information);
        if (res == MessageBoxResult.Yes)
            RequestElevation();
    }

    private static void TryOpenFile(string path)
    {
        try { Process.Start(new ProcessStartInfo { FileName = path, UseShellExecute = true }); } catch { }
    }

    private static void ReplaceCollection<T>(ObservableCollection<T> target, IEnumerable<T> source)
    {
        target.Clear();
        foreach (var item in source) target.Add(item);
    }
}
