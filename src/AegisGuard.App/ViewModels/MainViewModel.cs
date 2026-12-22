using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;
using AegisGuard.App.Infrastructure;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.App.ViewModels;

public sealed class MainViewModel : ObservableObject
{
    private readonly IShellRunner _shell;
    private readonly IDefenderService _defender;
    private readonly IFootholdScanner _footholdScanner;
    private readonly IRansomwareCanaryService _canaries;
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
    private string _scanStageText = "Ready to run Smart Scan";
    private string _scanDetailText = "Audits Managed Defender, Persistent Footholds, Ransomware Canaries, DNS Shield, and App Updates.";
    private string _statusMessage = "AegisGuard Endpoint Defense initialized.";
    private SecurityPosture _posture = new();
    private DefenderStatus _defenderStatus = new();
    private DnsShieldStatus _dnsStatus = new();
    private NetworkAuditResult _networkAudit = new();
    private FootholdItem? _selectedFoothold;
    private OutdatedApp? _selectedOutdatedApp;
    private string _footholdSearchText = string.Empty;
    private bool _showSuspiciousFootholdsOnly;
    private string _selectedFootholdCategory = "All";
    private bool _isCanaryMonitoring;
    private bool _isNetworkIsolated;

    private List<FootholdItem> _allFootholds = new();

    public event EventHandler<SecurityPosture>? PostureChanged;
    public event EventHandler<CanaryAlert>? CanaryAlertNotification;

    public MainViewModel(
        IShellRunner shell,
        IDefenderService defender,
        IFootholdScanner footholdScanner,
        IRansomwareCanaryService canaries,
        IDnsWebShieldService dnsShield,
        INetworkInspectorService networkInspector,
        ISoftwareUpdaterService updater,
        ISmartScanService smartScan,
        IIncidentStore store,
        ISecurityPostureCalculator postureCalculator,
        Dispatcher dispatcher)
    {
        _shell = shell;
        _defender = defender;
        _footholdScanner = footholdScanner;
        _canaries = canaries;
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

        ScanFootholdsCommand = new AsyncRelayCommand(ScanFootholdsAsync);
        SaveFootholdBaselineCommand = new AsyncRelayCommand(SaveFootholdBaselineAsync);
        RemediateFootholdCommand = new AsyncRelayCommand(RemediateSelectedFootholdAsync);

        DeployCanariesCommand = new AsyncRelayCommand(DeployCanariesAsync);
        VerifyCanariesCommand = new AsyncRelayCommand(VerifyCanariesAsync);
        ToggleCanaryMonitoringCommand = new RelayCommand(ToggleCanaryMonitoring);
        SimulateCanaryTripCommand = new AsyncRelayCommand(SimulateCanaryTripAsync);
        ToggleNetworkIsolationCommand = new AsyncRelayCommand(ToggleNetworkIsolationAsync);
        AcknowledgeAlertsCommand = new RelayCommand(AcknowledgeAlerts);

        RefreshDefenderCommand = new AsyncRelayCommand(RefreshDefenderAsync);
        RunQuickScanCommand = new AsyncRelayCommand(RunDefenderQuickScanAsync);
        RunFullScanCommand = new AsyncRelayCommand(RunDefenderFullScanAsync);
        UpdateSignaturesCommand = new AsyncRelayCommand(UpdateSignaturesAsync);
        ApplyBaselineHardeningCommand = new AsyncRelayCommand(ApplyBaselineHardeningAsync);
        ToggleHardeningCommand = new AsyncRelayCommand(ToggleHardeningAsync);

        ApplyDnsProviderCommand = new AsyncRelayCommand(ApplyDnsProviderAsync);
        InspectNetworkCommand = new AsyncRelayCommand(InspectNetworkAsync);

        CheckUpdatesCommand = new AsyncRelayCommand(CheckUpdatesAsync);
        UpgradeSelectedAppCommand = new AsyncRelayCommand(UpgradeSelectedAppAsync);
        UpgradeAllAppsCommand = new AsyncRelayCommand(UpgradeAllAppsAsync);

        RefreshIncidentsCommand = new AsyncRelayCommand(RefreshIncidentsAsync);
        ExportHtmlReportCommand = new AsyncRelayCommand(ExportHtmlReportAsync);
        ExportJsonReportCommand = new AsyncRelayCommand(ExportJsonReportAsync);

        _canaries.AlertRaised += OnCanaryAlertRaised;
        _canaries.StatusChanged += OnCanaryStatusChanged;
    }

    public bool IsElevated => _shell.IsElevated;
    public string ElevationBadgeText => IsElevated ? "ADMINISTRATOR" : "STANDARD USER";
    public string MachineName => Environment.MachineName;

    public int SelectedTabIndex
    {
        get => _selectedTabIndex;
        set => SetProperty(ref _selectedTabIndex, value);
    }

    public bool IsBusy
    {
        get => _isBusy;
        set => SetProperty(ref _isBusy, value);
    }

    public bool IsScanning
    {
        get => _isScanning;
        set => SetProperty(ref _isScanning, value);
    }

    public int ScanProgressPercent
    {
        get => _scanProgressPercent;
        set => SetProperty(ref _scanProgressPercent, value);
    }

    public string ScanStageText
    {
        get => _scanStageText;
        set => SetProperty(ref _scanStageText, value);
    }

    public string ScanDetailText
    {
        get => _scanDetailText;
        set => SetProperty(ref _scanDetailText, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        set => SetProperty(ref _statusMessage, value);
    }

    public SecurityPosture Posture
    {
        get => _posture;
        set
        {
            if (SetProperty(ref _posture, value))
                PostureChanged?.Invoke(this, value);
        }
    }

    public DefenderStatus DefenderStatus
    {
        get => _defenderStatus;
        set => SetProperty(ref _defenderStatus, value);
    }

    public DnsShieldStatus DnsStatus
    {
        get => _dnsStatus;
        set => SetProperty(ref _dnsStatus, value);
    }

    public NetworkAuditResult NetworkAudit
    {
        get => _networkAudit;
        set => SetProperty(ref _networkAudit, value);
    }

    public FootholdItem? SelectedFoothold
    {
        get => _selectedFoothold;
        set => SetProperty(ref _selectedFoothold, value);
    }

    public OutdatedApp? SelectedOutdatedApp
    {
        get => _selectedOutdatedApp;
        set => SetProperty(ref _selectedOutdatedApp, value);
    }

    public string FootholdSearchText
    {
        get => _footholdSearchText;
        set
        {
            if (SetProperty(ref _footholdSearchText, value))
                ApplyFootholdFilter();
        }
    }

    public bool ShowSuspiciousFootholdsOnly
    {
        get => _showSuspiciousFootholdsOnly;
        set
        {
            if (SetProperty(ref _showSuspiciousFootholdsOnly, value))
                ApplyFootholdFilter();
        }
    }

    public string SelectedFootholdCategory
    {
        get => _selectedFootholdCategory;
        set
        {
            if (SetProperty(ref _selectedFootholdCategory, value))
                ApplyFootholdFilter();
        }
    }

    public bool IsCanaryMonitoring
    {
        get => _isCanaryMonitoring;
        set => SetProperty(ref _isCanaryMonitoring, value);
    }

    public bool IsNetworkIsolated
    {
        get => _isNetworkIsolated;
        set => SetProperty(ref _isNetworkIsolated, value);
    }

    public ObservableCollection<SmartScanStageResult> SmartScanStages { get; } = new();
    public ObservableCollection<FootholdItem> FilteredFootholds { get; } = new();
    public ObservableCollection<string> FootholdCategories { get; }
    public ObservableCollection<CanaryFile> Canaries { get; } = new();
    public ObservableCollection<CanaryAlert> CanaryAlerts { get; } = new();
    public ObservableCollection<DefenderThreat> DefenderThreats { get; } = new();
    public ObservableCollection<DnsProviderProfile> DnsProviders { get; }
    public ObservableCollection<NetworkDevice> NetworkDevices { get; } = new();
    public ObservableCollection<PortFinding> GatewayPorts { get; } = new();
    public ObservableCollection<OutdatedApp> OutdatedApps { get; } = new();
    public ObservableCollection<IncidentEvent> Incidents { get; } = new();

    public RelayCommand NavigateCommand { get; }
    public RelayCommand ElevateCommand { get; }
    public AsyncRelayCommand RunSmartScanCommand { get; }
    public AsyncRelayCommand RefreshAllCommand { get; }

    public AsyncRelayCommand ScanFootholdsCommand { get; }
    public AsyncRelayCommand SaveFootholdBaselineCommand { get; }
    public AsyncRelayCommand RemediateFootholdCommand { get; }

    public AsyncRelayCommand DeployCanariesCommand { get; }
    public AsyncRelayCommand VerifyCanariesCommand { get; }
    public RelayCommand ToggleCanaryMonitoringCommand { get; }
    public AsyncRelayCommand SimulateCanaryTripCommand { get; }
    public AsyncRelayCommand ToggleNetworkIsolationCommand { get; }
    public RelayCommand AcknowledgeAlertsCommand { get; }

    public AsyncRelayCommand RefreshDefenderCommand { get; }
    public AsyncRelayCommand RunQuickScanCommand { get; }
    public AsyncRelayCommand RunFullScanCommand { get; }
    public AsyncRelayCommand UpdateSignaturesCommand { get; }
    public AsyncRelayCommand ApplyBaselineHardeningCommand { get; }
    public AsyncRelayCommand ToggleHardeningCommand { get; }

    public AsyncRelayCommand ApplyDnsProviderCommand { get; }
    public AsyncRelayCommand InspectNetworkCommand { get; }

    public AsyncRelayCommand CheckUpdatesCommand { get; }
    public AsyncRelayCommand UpgradeSelectedAppCommand { get; }
    public AsyncRelayCommand UpgradeAllAppsCommand { get; }

    public AsyncRelayCommand RefreshIncidentsCommand { get; }
    public AsyncRelayCommand ExportHtmlReportCommand { get; }
    public AsyncRelayCommand ExportJsonReportCommand { get; }

    public async Task InitializeAsync()
    {
        IsBusy = true;
        StatusMessage = "Loading live endpoint security telemetry...";
        try
        {
            if (_canaries.GetCanaries().Count > 0 && !_canaries.IsMonitoring)
            {
                _canaries.StartMonitoring();
            }

            SyncCanariesFromService();

            var defenderTask = _defender.GetStatusAsync();
            var threatsTask = _defender.GetRecentThreatsAsync();
            var dnsTask = _dnsShield.GetStatusAsync();
            var incidentsTask = _store.GetRecentAsync(100);

            await Task.WhenAll(defenderTask, threatsTask, dnsTask, incidentsTask);

            DefenderStatus = defenderTask.Result;
            ReplaceCollection(DefenderThreats, threatsTask.Result);
            DnsStatus = dnsTask.Result;
            ReplaceCollection(Incidents, incidentsTask.Result);

            RecalculatePosture();
            StatusMessage = $"Telemetry refreshed at {DateTime.Now:HH:mm:ss}. Click 'Run Smart Scan' for a full audit.";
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
        if (IsScanning)
            return;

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

            if (result.DefenderStatus is not null)
                DefenderStatus = result.DefenderStatus;

            _allFootholds = result.Footholds;
            ApplyFootholdFilter();

            if (result.DnsStatus is not null)
                DnsStatus = result.DnsStatus;

            ReplaceCollection(OutdatedApps, result.OutdatedApps);
            ReplaceCollection(SmartScanStages, result.Stages);
            SyncCanariesFromService();
            await RefreshIncidentsAsync();
            RecalculatePosture();

            StatusMessage = $"Smart Scan finished — Score {result.SecurityScore}/100 ({result.TotalIssues} item(s) to review).";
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

    private async Task ScanFootholdsAsync()
    {
        IsBusy = true;
        StatusMessage = "Hunting persistent footholds (Registry, Tasks, Services, WMI, Startup, Winlogon)...";
        try
        {
            var baseline = await _store.LoadFootholdBaselineAsync();
            var items = await _footholdScanner.ScanAllAsync(baseline);
            _allFootholds = items.ToList();
            ApplyFootholdFilter();
            await RefreshIncidentsAsync();
            RecalculatePosture();
            var flagged = _allFootholds.Count(f => f.RiskLevel >= RiskLevel.Medium);
            StatusMessage = $"Foothold hunt complete: {_allFootholds.Count} scanned, {flagged} flagged.";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task SaveFootholdBaselineAsync()
    {
        if (_allFootholds.Count == 0)
        {
            StatusMessage = "Run a Foothold Scan first before snapshotting a trusted baseline.";
            return;
        }

        await _store.SaveFootholdBaselineAsync(_allFootholds.Select(f => f.Id));
        foreach (var item in _allFootholds)
            item.IsNewSinceBaseline = false;

        ApplyFootholdFilter();
        StatusMessage = $"Saved trusted baseline of {_allFootholds.Count} foothold(s). Future additions will be flagged as NEW.";
    }

    private async Task RemediateSelectedFootholdAsync()
    {
        if (SelectedFoothold is null)
        {
            StatusMessage = "Select a foothold item first to quarantine or disable it.";
            return;
        }

        var item = SelectedFoothold;
        var confirm = System.Windows.MessageBox.Show(
            $"Neutralize foothold '{item.Name}' ({item.CategoryDisplay})?\n\nCommand: {item.CommandLine}\n\nA JSON backup will be saved to Quarantine before modification.",
            "Confirm Foothold Remediation",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm != MessageBoxResult.Yes)
            return;

        IsBusy = true;
        try
        {
            var res = await _footholdScanner.RemediateAsync(item);
            StatusMessage = res.Message;
            if (res.RequiresElevation)
                PromptElevationIfNeeded(res.Message);

            ApplyFootholdFilter();
            await RefreshIncidentsAsync();
            RecalculatePosture();
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task DeployCanariesAsync()
    {
        IsBusy = true;
        StatusMessage = "Deploying hidden Ransomware Canary traps into user directories...";
        try
        {
            var deployed = await _canaries.DeployCanariesAsync();
            SyncCanariesFromService();
            await RefreshIncidentsAsync();
            RecalculatePosture();
            StatusMessage = $"Deployed & armed {deployed.Count} ransomware canary trap(s) with real-time FileSystemWatcher.";
        }
        finally
        {
            IsBusy = false;
        }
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
            StatusMessage = $"Verified SHA-256 integrity across {checkedCanaries.Count} canary trap(s).";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void ToggleCanaryMonitoring()
    {
        if (_canaries.IsMonitoring)
        {
            _canaries.StopMonitoring();
            StatusMessage = "Ransomware Canary real-time watcher paused.";
        }
        else
        {
            _canaries.StartMonitoring();
            StatusMessage = _canaries.IsMonitoring
                ? "Ransomware Canary real-time watcher ARMED."
                : "Deploy canary traps first to arm real-time monitoring.";
        }

        SyncCanariesFromService();
        RecalculatePosture();
    }

    private async Task SimulateCanaryTripAsync()
    {
        var alert = await _canaries.SimulateCanaryTripAsync();
        if (alert is not null)
        {
            SyncCanariesFromService();
            await RefreshIncidentsAsync();
            RecalculatePosture();
            StatusMessage = "Simulated ransomware canary alarm fired! Verify tray notification & alert log.";
        }
    }

    private async Task ToggleNetworkIsolationAsync()
    {
        var nextState = !_canaries.IsNetworkIsolated;
        var confirm = System.Windows.MessageBox.Show(
            nextState
                ? "ENGAGE EMERGENCY HOST ISOLATION?\n\nThis sets Windows Firewall outbound default action to BLOCK to stop ransomware lateral movement or data exfiltration. You can release it anytime from this screen."
                : "Release Host Network Isolation and restore normal outbound connectivity?",
            "Host Network Isolation",
            MessageBoxButton.YesNo,
            nextState ? MessageBoxImage.Stop : MessageBoxImage.Question);

        if (confirm != MessageBoxResult.Yes)
            return;

        IsBusy = true;
        try
        {
            var res = await _canaries.ToggleNetworkIsolationAsync(nextState);
            StatusMessage = res.Message;
            if (res.RequiresElevation)
                PromptElevationIfNeeded(res.Message);

            SyncCanariesFromService();
            await RefreshIncidentsAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void AcknowledgeAlerts()
    {
        _canaries.AcknowledgeAllAlerts();
        SyncCanariesFromService();
        RecalculatePosture();
        StatusMessage = "All canary alerts acknowledged.";
    }

    private async Task RefreshDefenderAsync()
    {
        IsBusy = true;
        try
        {
            DefenderStatus = await _defender.GetStatusAsync();
            var threats = await _defender.GetRecentThreatsAsync();
            ReplaceCollection(DefenderThreats, threats);
            RecalculatePosture();
            StatusMessage = DefenderStatus.DiagnosticMessage;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task RunDefenderQuickScanAsync()
    {
        IsBusy = true;
        StatusMessage = "Running Microsoft Defender Quick Scan...";
        try
        {
            var res = await _defender.RunQuickScanAsync();
            StatusMessage = res.Message;
            await RefreshDefenderAsync();
            await RefreshIncidentsAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task RunDefenderFullScanAsync()
    {
        IsBusy = true;
        StatusMessage = "Running Microsoft Defender Full Scan (this may take several minutes)...";
        try
        {
            var res = await _defender.RunFullScanAsync();
            StatusMessage = res.Message;
            await RefreshDefenderAsync();
            await RefreshIncidentsAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task UpdateSignaturesAsync()
    {
        IsBusy = true;
        StatusMessage = "Updating Microsoft Defender threat definitions...";
        try
        {
            var res = await _defender.UpdateSignaturesAsync();
            StatusMessage = res.Message;
            await RefreshDefenderAsync();
            await RefreshIncidentsAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task ApplyBaselineHardeningAsync()
    {
        IsBusy = true;
        StatusMessage = "Applying Huntress-grade Defender & Firewall baseline hardening...";
        try
        {
            var res = await _defender.ApplyBaselineHardeningAsync();
            StatusMessage = res.Message;
            if (res.RequiresElevation)
                PromptElevationIfNeeded(res.Message);

            await RefreshDefenderAsync();
            await RefreshIncidentsAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task ToggleHardeningAsync(object? parameter)
    {
        if (parameter is not string settingName || !Enum.TryParse<HardeningSetting>(settingName, out var setting))
            return;

        var targetEnable = setting switch
        {
            HardeningSetting.PuaProtection => !DefenderStatus.PuaProtectionEnabled,
            HardeningSetting.ControlledFolderAccess => !DefenderStatus.ControlledFolderAccessEnabled,
            HardeningSetting.NetworkProtection => !DefenderStatus.NetworkProtectionEnabled,
            HardeningSetting.CloudProtection => !DefenderStatus.CloudProtectionEnabled,
            HardeningSetting.WindowsFirewallAllProfiles => !DefenderStatus.AllFirewallsEnabled,
            _ => true
        };

        IsBusy = true;
        try
        {
            var res = await _defender.ApplyHardeningSettingAsync(setting, targetEnable);
            StatusMessage = res.Message;
            if (res.RequiresElevation)
                PromptElevationIfNeeded(res.Message);

            await RefreshDefenderAsync();
            await RefreshIncidentsAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task ApplyDnsProviderAsync(object? parameter)
    {
        if (parameter is not string providerId)
            return;

        IsBusy = true;
        StatusMessage = $"Applying Web & DNS Shield profile ({providerId})...";
        try
        {
            var res = await _dnsShield.ApplyProviderAsync(providerId);
            StatusMessage = res.Message;
            if (res.RequiresElevation)
                PromptElevationIfNeeded(res.Message);

            DnsStatus = await _dnsShield.GetStatusAsync();
            await RefreshIncidentsAsync();
            RecalculatePosture();
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task InspectNetworkAsync()
    {
        IsBusy = true;
        StatusMessage = "Scanning local Wi-Fi/LAN devices and auditing gateway router ports...";
        try
        {
            NetworkAudit = await _networkInspector.InspectNetworkAsync();
            ReplaceCollection(NetworkDevices, NetworkAudit.Devices);
            ReplaceCollection(GatewayPorts, NetworkAudit.GatewayPorts);
            StatusMessage = NetworkAudit.Summary;
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task CheckUpdatesAsync()
    {
        IsBusy = true;
        StatusMessage = "Querying winget for outdated applications...";
        try
        {
            var apps = await _updater.CheckOutdatedAppsAsync();
            ReplaceCollection(OutdatedApps, apps);
            RecalculatePosture();
            StatusMessage = apps.Count == 0
                ? "All winget-tracked applications are up to date."
                : $"Found {apps.Count} outdated application(s) ready to patch.";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task UpgradeSelectedAppAsync()
    {
        if (SelectedOutdatedApp is null)
        {
            StatusMessage = "Select an outdated app from the list first.";
            return;
        }

        IsBusy = true;
        StatusMessage = $"Updating {SelectedOutdatedApp.Name} silently via winget...";
        try
        {
            var res = await _updater.UpgradeAppAsync(SelectedOutdatedApp.Id);
            StatusMessage = res.Message;
            await CheckUpdatesAsync();
            await RefreshIncidentsAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task UpgradeAllAppsAsync()
    {
        IsBusy = true;
        StatusMessage = "Patching all outdated applications silently via winget...";
        try
        {
            var res = await _updater.UpgradeAllAsync();
            StatusMessage = res.Message;
            await CheckUpdatesAsync();
            await RefreshIncidentsAsync();
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task RefreshIncidentsAsync()
    {
        var items = await _store.GetRecentAsync(120);
        ReplaceCollection(Incidents, items);
    }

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

    private void OnCanaryAlertRaised(object? sender, CanaryAlert alert)
    {
        _dispatcher.Invoke(() =>
        {
            SyncCanariesFromService();
            RecalculatePosture();
            StatusMessage = $"CRITICAL RANSOMWARE CANARY TRIP: {alert.Description}";
            CanaryAlertNotification?.Invoke(this, alert);
        });
    }

    private void OnCanaryStatusChanged(object? sender, EventArgs e)
    {
        _dispatcher.Invoke(() =>
        {
            SyncCanariesFromService();
            RecalculatePosture();
        });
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
        Posture = _postureCalculator.Calculate(
            DefenderStatus,
            _allFootholds,
            Canaries,
            CanaryAlerts,
            IsCanaryMonitoring,
            DnsStatus,
            OutdatedApps);
    }

    private void RequestElevation()
    {
        if (IsElevated)
        {
            StatusMessage = "AegisGuard is already running with Administrator privileges.";
            return;
        }

        if (ElevationHelper.TryRestartElevated())
        {
            System.Windows.Application.Current.Shutdown();
        }
        else
        {
            StatusMessage = "UAC elevation was canceled.";
        }
    }

    private void PromptElevationIfNeeded(string reason)
    {
        if (IsElevated)
            return;

        var res = System.Windows.MessageBox.Show(
            $"{reason}\n\nThis security action requires Administrator privileges. Restart AegisGuard as Administrator now?",
            "Administrator Elevation Required",
            MessageBoxButton.YesNo,
            MessageBoxImage.Information);

        if (res == MessageBoxResult.Yes)
            RequestElevation();
    }

    private static void TryOpenFile(string path)
    {
        try
        {
            Process.Start(new ProcessStartInfo { FileName = path, UseShellExecute = true });
        }
        catch
        {
        }
    }

    private static void ReplaceCollection<T>(ObservableCollection<T> target, IEnumerable<T> source)
    {
        target.Clear();
        foreach (var item in source)
            target.Add(item);
    }
}
