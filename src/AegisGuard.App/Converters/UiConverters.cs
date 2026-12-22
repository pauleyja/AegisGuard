using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using AegisGuard.Core.Models;
using Color = System.Windows.Media.Color;

namespace AegisGuard.App.Converters;

public sealed class RiskLevelToBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush CleanBrush = Freeze(Color.FromRgb(16, 185, 129));     // Emerald
    private static readonly SolidColorBrush LowBrush = Freeze(Color.FromRgb(56, 189, 248));       // Sky
    private static readonly SolidColorBrush MediumBrush = Freeze(Color.FromRgb(245, 158, 11));    // Amber
    private static readonly SolidColorBrush HighBrush = Freeze(Color.FromRgb(249, 115, 22));      // Orange
    private static readonly SolidColorBrush CriticalBrush = Freeze(Color.FromRgb(239, 68, 68));   // Red

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value switch
        {
            RiskLevel.Clean => CleanBrush,
            RiskLevel.Low => LowBrush,
            RiskLevel.Medium => MediumBrush,
            RiskLevel.High => HighBrush,
            RiskLevel.Critical => CriticalBrush,
            _ => CleanBrush
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static SolidColorBrush Freeze(Color c)
    {
        var b = new SolidColorBrush(c);
        b.Freeze();
        return b;
    }
}

public sealed class ProtectionStateToBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush ProtectedBrush = Freeze(Color.FromRgb(16, 185, 129));
    private static readonly SolidColorBrush AttentionBrush = Freeze(Color.FromRgb(245, 158, 11));
    private static readonly SolidColorBrush CriticalBrush = Freeze(Color.FromRgb(239, 68, 68));

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value switch
        {
            ProtectionState.Protected => ProtectedBrush,
            ProtectionState.AttentionNeeded => AttentionBrush,
            ProtectionState.Critical => CriticalBrush,
            _ => ProtectedBrush
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static SolidColorBrush Freeze(Color c)
    {
        var b = new SolidColorBrush(c);
        b.Freeze();
        return b;
    }
}

public sealed class CanaryStatusToBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush ArmedBrush = Freeze(Color.FromRgb(16, 185, 129));
    private static readonly SolidColorBrush DisarmedBrush = Freeze(Color.FromRgb(148, 163, 184));
    private static readonly SolidColorBrush CompromisedBrush = Freeze(Color.FromRgb(239, 68, 68));

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        return value switch
        {
            CanaryStatus.Armed => ArmedBrush,
            CanaryStatus.Compromised or CanaryStatus.Missing => CompromisedBrush,
            _ => DisarmedBrush
        };
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static SolidColorBrush Freeze(Color c)
    {
        var b = new SolidColorBrush(c);
        b.Freeze();
        return b;
    }
}

public sealed class BoolToStatusBrushConverter : IValueConverter
{
    private static readonly SolidColorBrush ActiveBrush = Freeze(Color.FromRgb(16, 185, 129));
    private static readonly SolidColorBrush InactiveBrush = Freeze(Color.FromRgb(245, 158, 11));

    public object Convert(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is true ? ActiveBrush : InactiveBrush;

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();

    private static SolidColorBrush Freeze(Color c)
    {
        var b = new SolidColorBrush(c);
        b.Freeze();
        return b;
    }
}

public sealed class BoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var flag = value is true;
        if (parameter is string s && s.Equals("Invert", StringComparison.OrdinalIgnoreCase))
            flag = !flag;
        return flag ? Visibility.Visible : Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        value is Visibility.Visible;
}

public sealed class TabIndexToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        if (value is int current && parameter is string targetStr && int.TryParse(targetStr, out var target))
            return current == target ? Visibility.Visible : Visibility.Collapsed;
        return Visibility.Collapsed;
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
