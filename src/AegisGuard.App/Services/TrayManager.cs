using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;
using AegisGuard.Core.Models;

namespace AegisGuard.App.Services;

/// <summary>
/// Native Windows System Tray security agent with dynamic color-coded shield icon,
/// toast/balloon notifications for Ransomware Canary trips, and quick-action menu.
/// </summary>
public sealed class TrayManager : IDisposable
{
    private readonly NotifyIcon _notifyIcon;
    private Icon? _currentIcon;

    public event EventHandler? OpenRequested;
    public event EventHandler? SmartScanRequested;
    public event EventHandler? FootholdsRequested;
    public event EventHandler? ExitRequested;

    public TrayManager()
    {
        _currentIcon = CreateShieldIcon(ProtectionState.Protected);
        _notifyIcon = new NotifyIcon
        {
            Icon = _currentIcon,
            Text = "AegisGuard — Endpoint Security Active",
            Visible = true
        };

        var menu = new ContextMenuStrip();
        menu.Items.Add("Open AegisGuard Dashboard", null, (_, _) => OpenRequested?.Invoke(this, EventArgs.Empty));
        menu.Items.Add("Run Smart Scan", null, (_, _) => SmartScanRequested?.Invoke(this, EventArgs.Empty));
        menu.Items.Add("Hunt Persistent Footholds", null, (_, _) => FootholdsRequested?.Invoke(this, EventArgs.Empty));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit AegisGuard", null, (_, _) => ExitRequested?.Invoke(this, EventArgs.Empty));

        _notifyIcon.ContextMenuStrip = menu;
        _notifyIcon.DoubleClick += (_, _) => OpenRequested?.Invoke(this, EventArgs.Empty);
    }

    public void UpdateProtectionState(ProtectionState state, int score)
    {
        var oldIcon = _currentIcon;
        _currentIcon = CreateShieldIcon(state);
        _notifyIcon.Icon = _currentIcon;
        oldIcon?.Dispose();

        var stateLabel = state switch
        {
            ProtectionState.Protected => "Protected",
            ProtectionState.AttentionNeeded => "Attention Needed",
            _ => "CRITICAL ALERT"
        };
        _notifyIcon.Text = $"AegisGuard ({score}/100) — {stateLabel}";
    }

    public void ShowNotification(string title, string message, ToolTipIcon icon = ToolTipIcon.Info)
    {
        _notifyIcon.BalloonTipTitle = title;
        _notifyIcon.BalloonTipText = message;
        _notifyIcon.BalloonTipIcon = icon;
        _notifyIcon.ShowBalloonTip(6000);
    }

    private static Icon CreateShieldIcon(ProtectionState state)
    {
        var fillColor = state switch
        {
            ProtectionState.Protected => Color.FromArgb(16, 185, 129),
            ProtectionState.AttentionNeeded => Color.FromArgb(245, 158, 11),
            _ => Color.FromArgb(239, 68, 68)
        };

        using var bmp = new Bitmap(32, 32);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Color.Transparent);

        var shieldPoints = new[]
        {
            new PointF(16, 2),
            new PointF(28, 7),
            new PointF(26, 19),
            new PointF(16, 30),
            new PointF(6, 19),
            new PointF(4, 7)
        };

        using var brush = new SolidBrush(fillColor);
        using var borderPen = new Pen(Color.FromArgb(248, 250, 252), 2f);
        g.FillPolygon(brush, shieldPoints);
        g.DrawPolygon(borderPen, shieldPoints);

        // Draw white checkmark or exclamation inside shield
        using var symbolPen = new Pen(Color.White, 2.5f) { StartCap = LineCap.Round, EndCap = LineCap.Round };
        if (state == ProtectionState.Protected)
        {
            g.DrawLines(symbolPen, new[] { new PointF(10.5f, 16f), new PointF(14.5f, 20f), new PointF(22f, 11.5f) });
        }
        else
        {
            g.DrawLine(symbolPen, 16f, 10f, 16f, 18f);
            using var dotBrush = new SolidBrush(Color.White);
            g.FillEllipse(dotBrush, 14.5f, 21f, 3f, 3f);
        }

        var hIcon = bmp.GetHicon();
        using var tempIcon = Icon.FromHandle(hIcon);
        var cloned = (Icon)tempIcon.Clone();
        DestroyIcon(hIcon);
        return cloned;
    }

    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public void Dispose()
    {
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _currentIcon?.Dispose();
    }
}
