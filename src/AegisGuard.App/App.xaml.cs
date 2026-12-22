using System.Windows;
using System.Windows.Threading;
using AegisGuard.App.Infrastructure;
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
        // Global crash shields: log diagnostics to %LocalAppData%\ReconDefender\crash.log instead of crashing silently
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;
        TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;

        base.OnStartup(e);

        try
        {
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

            try
            {
                _trayManager = new TrayManager();
            }
            catch (Exception trayEx)
            {
                CrashLogger.Log("TrayManager.Init", trayEx);
            }

            _mainWindow = new MainWindow(viewModel, () => _isExplicitExit, () =>
            {
                try
                {
                    _trayManager?.ShowNotification(
                        "ReconDefender Is Still Protecting This PC",
                        "Minimized to the system tray. Real-time File Shield and Ransomware Canaries remain active.");
                }
                catch { }
            });

            viewModel.PostureChanged += (_, posture) =>
            {
                try { _trayManager?.UpdateProtectionState(posture.State, posture.Score); } catch { }
            };

            viewModel.CanaryAlertNotification += (_, alert) =>
            {
                try
                {
                    _trayManager?.ShowNotification(
                        "CRITICAL: Ransomware Canary Tripped!",
                        alert.Description,
                        System.Windows.Forms.ToolTipIcon.Error);
                }
                catch { }
            };

            viewModel.CoreThreatNotification += (_, threat) =>
            {
                try
                {
                    _trayManager?.ShowNotification(
                        $"ReconCore Blocked Threat: {threat.ThreatName}",
                        $"{threat.FileName} — {(threat.IsQuarantined ? "Automatically quarantined." : "Action required.")}",
                        System.Windows.Forms.ToolTipIcon.Warning);
                }
                catch { }
            };

            if (_trayManager is not null)
            {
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
            }

            _mainWindow.Show();
            _ = viewModel.InitializeAsync();
        }
        catch (Exception ex)
        {
            CrashLogger.Log("App.OnStartup", ex);
            System.Windows.MessageBox.Show(
                $"ReconDefender encountered a startup error:\n\n{ex.Message}\n\nDetails saved to:\n{CrashLogger.LogFilePath}",
                "ReconDefender Startup Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            Shutdown(1);
        }
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        CrashLogger.Log("UI.DispatcherUnhandledException", e.Exception);
        e.Handled = true;
    }

    private static void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        CrashLogger.Log("AppDomain.UnhandledException", e.ExceptionObject as Exception);
    }

    private static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        CrashLogger.Log("TaskScheduler.UnobservedTaskException", e.Exception);
        e.SetObserved();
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
