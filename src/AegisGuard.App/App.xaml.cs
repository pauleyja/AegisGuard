using System.Windows;
using AegisGuard.App.Services;
using AegisGuard.App.ViewModels;
using AegisGuard.Core.Services;

namespace AegisGuard.App;

public partial class App : System.Windows.Application
{
    private AegisCoreEngine? _coreEngine;
    private RansomwareCanaryService? _canaryService;
    private TrayManager? _trayManager;
    private MainWindow? _mainWindow;
    private bool _isExplicitExit;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        var shell = new PowerShellRunner();
        var store = new JsonIncidentStore();
        _coreEngine = new AegisCoreEngine(store);
        var behavioralGuard = new BehavioralGuardService(shell, store);
        var analyzer = new FootholdRiskAnalyzer();
        var footholdScanner = new WindowsFootholdScanner(shell, analyzer, store);
        _canaryService = new RansomwareCanaryService(shell, store);
        var privacyService = new PrivacyImmunizationService(shell, store);
        var tuneUpService = new SystemTuneUpService(shell, store);
        var vaultService = new PasswordVaultService(store);
        var osShieldService = new WindowsDefenderService(shell, store);
        var dnsService = new WindowsDnsShieldService(shell, store);
        var networkInspector = new WindowsNetworkInspectorService(shell);
        var updaterService = new WingetUpdaterService(shell, store);
        var postureCalculator = new SecurityPostureCalculator();

        var smartScanService = new SmartScanService(
            _coreEngine,
            behavioralGuard,
            footholdScanner,
            _canaryService,
            privacyService,
            dnsService,
            updaterService,
            tuneUpService,
            osShieldService,
            store,
            postureCalculator);

        var viewModel = new MainViewModel(
            shell,
            _coreEngine,
            behavioralGuard,
            footholdScanner,
            _canaryService,
            privacyService,
            tuneUpService,
            vaultService,
            osShieldService,
            dnsService,
            networkInspector,
            updaterService,
            smartScanService,
            store,
            postureCalculator,
            Dispatcher);

        _trayManager = new TrayManager();
        _mainWindow = new MainWindow(viewModel, () => _isExplicitExit, () =>
        {
            _trayManager.ShowNotification(
                "ReconDefender Is Still Protecting This PC",
                "Minimized to the system tray. Real-time File Shield and Ransomware Canaries remain active.");
        });

        viewModel.PostureChanged += (_, posture) =>
            _trayManager.UpdateProtectionState(posture.State, posture.Score);

        viewModel.CanaryAlertNotification += (_, alert) =>
            _trayManager.ShowNotification(
                "CRITICAL: Ransomware Canary Tripped!",
                alert.Description,
                System.Windows.Forms.ToolTipIcon.Error);

        viewModel.CoreThreatNotification += (_, threat) =>
            _trayManager.ShowNotification(
                $"ReconCore Blocked Threat: {threat.ThreatName}",
                $"{threat.FileName} — {(threat.IsQuarantined ? "Automatically quarantined." : "Action required.")}",
                System.Windows.Forms.ToolTipIcon.Warning);

        _trayManager.OpenRequested += (_, _) => ShowMainWindow();
        _trayManager.SmartScanRequested += (_, _) =>
        {
            ShowMainWindow();
            viewModel.RunSmartScanCommand.Execute(null);
        };
        _trayManager.CoreScanRequested += (_, _) =>
        {
            ShowMainWindow();
            viewModel.SelectedTabIndex = 1;
            viewModel.RunCoreQuickScanCommand.Execute(null);
        };
        _trayManager.ExitRequested += (_, _) => ExitApplication();

        _mainWindow.Show();
        _ = viewModel.InitializeAsync();
    }

    private void ShowMainWindow()
    {
        if (_mainWindow is null)
            return;

        if (!_mainWindow.IsVisible)
            _mainWindow.Show();

        if (_mainWindow.WindowState == WindowState.Minimized)
            _mainWindow.WindowState = WindowState.Normal;

        _mainWindow.Activate();
    }

    private void ExitApplication()
    {
        _isExplicitExit = true;
        _trayManager?.Dispose();
        _coreEngine?.Dispose();
        _canaryService?.Dispose();
        _mainWindow?.Close();
        Shutdown();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _trayManager?.Dispose();
        _coreEngine?.Dispose();
        _canaryService?.Dispose();
        base.OnExit(e);
    }
}
