using System.ComponentModel;
using System.Windows;
using AegisGuard.App.ViewModels;

namespace AegisGuard.App;

public partial class MainWindow : Window
{
    private readonly Func<bool> _isExplicitExit;
    private readonly Action _onMinimizeToTray;
    private bool _hasNotifiedTrayMinimize;

    public MainWindow(MainViewModel viewModel, Func<bool> isExplicitExit, Action onMinimizeToTray)
    {
        InitializeComponent();
        DataContext = viewModel;
        _isExplicitExit = isExplicitExit;
        _onMinimizeToTray = onMinimizeToTray;
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_isExplicitExit())
        {
            e.Cancel = true;
            Hide();
            if (!_hasNotifiedTrayMinimize)
            {
                _hasNotifiedTrayMinimize = true;
                _onMinimizeToTray();
            }
            return;
        }

        base.OnClosing(e);
    }
}
