using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// Huntress-inspired persistent foothold risk scoring engine.
/// Evaluates persistence items (Registry Run, Scheduled Tasks, Services, WMI, Startup, Winlogon)
/// for LOLBins, obfuscation, suspicious staging paths, double extensions, unsigned binaries, and baseline drift.
/// </summary>
public sealed partial class FootholdRiskAnalyzer : IFootholdAnalyzer
{
    private static readonly string[] HighRiskLolBins =
    [
        "mshta.exe", "mshta ", "wscript.exe", "cscript.exe", "regsvr32.exe",
        "rundll32.exe", "certutil.exe", "bitsadmin.exe", "installutil.exe",
        "msbuild.exe", "cmstp.exe", "forfiles.exe", "pcalua.exe"
    ];

    private static readonly string[] SuspiciousUserDirectories =
    [
        @"\temp\", @"\tmp\", @"\appdata\local\temp\", @"\users\public\",
        @"\programdata\", @"\downloads\", @"\$recycle.bin\", @"\perflogs\",
        @"\windows\tasks\", @"\windows\temp\"
    ];

    private static readonly string[] TrustedSystemDirectories =
    [
        @"c:\windows\system32\", @"c:\windows\syswow64\", @"c:\program files\", @"c:\program files (x86)\"
    ];

    private static readonly string[] ScriptExtensions =
    [
        ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".ps1", ".bat", ".cmd", ".scr"
    ];

    [GeneratedRegex(@"(?i)(?:^|\s)(?:-enc|-encodedcommand|-e\s+[A-Za-z0-9+/=]{20,}|frombase64string|invoke-expression|\biex\b|downloadstring|downloadfile|net\.webclient|bypass\s+-w(?:indowstyle)?\s+hidden|-w(?:indowstyle)?\s+hidden)", RegexOptions.Compiled)]
    private static partial Regex PowerShellObfuscationRegex();

    [GeneratedRegex(@"(?i)\.(?:pdf|doc|docx|xls|xlsx|jpg|jpeg|png|txt|zip)\.(?:exe|scr|bat|cmd|vbs|js|ps1|hta|com|pif)\b", RegexOptions.Compiled)]
    private static partial Regex DoubleExtensionRegex();

    [GeneratedRegex(@"(?i)https?://\S+", RegexOptions.Compiled)]
    private static partial Regex RemoteUrlRegex();

    public FootholdItem Analyze(FootholdItem item, IReadOnlySet<string>? baselineIds = null)
    {
        if (string.IsNullOrWhiteSpace(item.Id))
        {
            item.Id = ComputeStableId(item.Category, item.Location, item.Name, item.CommandLine);
        }

        if (string.IsNullOrWhiteSpace(item.FilePath) && !string.IsNullOrWhiteSpace(item.CommandLine))
        {
            item.FilePath = ExtractExecutablePath(item.CommandLine);
        }

        var reasons = new List<string>();
        var score = 0;

        var cmd = item.CommandLine ?? string.Empty;
        var cmdLower = cmd.ToLowerInvariant();
        var pathLower = (item.FilePath ?? string.Empty).ToLowerInvariant();
        var combinedLower = $"{cmdLower} {pathLower}";

        // 1. WMI permanent event subscriptions are a classic Huntress foothold indicator on consumer machines.
        if (item.Category == FootholdCategory.WmiSubscription)
        {
            score += 65;
            reasons.Add("WMI permanent event subscription detected (high-risk persistence mechanism)");
        }

        // 2. Winlogon hijacking check (standard values are explorer.exe and userinit.exe).
        if (item.Category == FootholdCategory.Winlogon)
        {
            var isStandardShell = item.Name.Equals("Shell", StringComparison.OrdinalIgnoreCase) &&
                                  cmdLower.Trim() == "explorer.exe";
            var isStandardUserinit = item.Name.Equals("Userinit", StringComparison.OrdinalIgnoreCase) &&
                                     (cmdLower.Trim().TrimEnd(',') is @"c:\windows\system32\userinit.exe" or "userinit.exe");

            if (!isStandardShell && !isStandardUserinit)
            {
                score += 75;
                reasons.Add($"Non-standard Winlogon '{item.Name}' value (potential logon hijack)");
            }
        }

        // 3. Encoded / hidden / download-cradle PowerShell execution.
        if (PowerShellObfuscationRegex().IsMatch(cmd))
        {
            score += 60;
            reasons.Add("Obfuscated, hidden, or remote-download PowerShell command pattern");
        }

        // 4. Double extension masquerading (e.g., invoice.pdf.exe).
        if (DoubleExtensionRegex().IsMatch(combinedLower))
        {
            score += 75;
            reasons.Add("Double-extension filename masquerading detected");
        }

        // 5. Remote URL embedded in persistence command line.
        if (RemoteUrlRegex().IsMatch(cmd))
        {
            score += 40;
            reasons.Add("Remote HTTP/HTTPS URL embedded directly in persistence command");
        }

        // 6. High-risk Living-off-the-Land binaries (LOLBins).
        var matchedLolBin = HighRiskLolBins.FirstOrDefault(b => combinedLower.Contains(b));
        if (matchedLolBin is not null)
        {
            score += 35;
            reasons.Add($"Uses Living-off-the-Land binary ({matchedLolBin.Trim()})");
        }

        // 7. Execution from suspicious user-writable staging directories.
        var matchedDir = SuspiciousUserDirectories.FirstOrDefault(d => combinedLower.Contains(d));
        if (matchedDir is not null)
        {
            score += 35;
            reasons.Add($"Executes from user-writable staging directory ({matchedDir.Trim('\\')})");
        }

        // 8. Script-based persistence (.vbs, .ps1, .hta, .bat, .js).
        var matchedScriptExt = ScriptExtensions.FirstOrDefault(ext =>
            pathLower.EndsWith(ext, StringComparison.OrdinalIgnoreCase) ||
            cmdLower.Contains(ext + "\"") ||
            cmdLower.Contains(ext + " ") ||
            cmdLower.EndsWith(ext, StringComparison.OrdinalIgnoreCase));
        if (matchedScriptExt is not null)
        {
            score += 20;
            reasons.Add($"Script-based persistence payload ({matchedScriptExt})");
        }

        // 9. Signature & trusted path checks.
        var inTrustedSystemDir = TrustedSystemDirectories.Any(d => pathLower.StartsWith(d, StringComparison.OrdinalIgnoreCase));
        if (!item.IsSigned && !string.IsNullOrWhiteSpace(item.FilePath))
        {
            if (inTrustedSystemDir)
            {
                score += 15;
                reasons.Add("Binary is not Authenticode-signed");
            }
            else
            {
                score += 30;
                reasons.Add("Unsigned binary outside standard system/Program Files paths");
            }
        }
        else if (item.IsSigned && inTrustedSystemDir && score == 0)
        {
            // Known signed binary in trusted system directory with no suspicious flags.
            score = 0;
        }

        // 10. Baseline drift detection (Huntress-style new foothold alert).
        if (baselineIds is { Count: > 0 } && !baselineIds.Contains(item.Id))
        {
            item.IsNewSinceBaseline = true;
            score += 25;
            reasons.Add("NEW persistence foothold added since last trusted baseline");
        }
        else
        {
            item.IsNewSinceBaseline = false;
        }

        item.RiskScore = Math.Clamp(score, 0, 100);
        item.RiskReasons = reasons;
        item.RiskLevel = item.RiskScore switch
        {
            >= 75 => RiskLevel.Critical,
            >= 50 => RiskLevel.High,
            >= 30 => RiskLevel.Medium,
            >= 15 => RiskLevel.Low,
            _ => RiskLevel.Clean
        };

        return item;
    }

    public string ExtractExecutablePath(string commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine))
            return string.Empty;

        var trimmed = commandLine.Trim();

        // Handle quoted path: "C:\Program Files\App\app.exe" --arg
        if (trimmed.StartsWith('"'))
        {
            var closingQuote = trimmed.IndexOf('"', 1);
            if (closingQuote > 1)
                return Environment.ExpandEnvironmentVariables(trimmed[1..closingQuote]);
        }

        // Handle unquoted path with common executable/script extensions even if spaces exist.
        var extMatch = Regex.Match(
            trimmed,
            @"^(?<path>.+?\.(?:exe|dll|bat|cmd|ps1|vbs|vbe|js|hta|scr|com|msi|msc))(?:\s|$|,)",
            RegexOptions.IgnoreCase);
        if (extMatch.Success)
        {
            return Environment.ExpandEnvironmentVariables(extMatch.Groups["path"].Value.Trim());
        }

        // Fall back to first whitespace-delimited token.
        var firstSpace = trimmed.IndexOf(' ');
        var token = firstSpace > 0 ? trimmed[..firstSpace] : trimmed;
        return Environment.ExpandEnvironmentVariables(token.Trim('"'));
    }

    public static string ComputeStableId(FootholdCategory category, string location, string name, string commandLine)
    {
        var raw = $"{category}|{location.Trim().ToLowerInvariant()}|{name.Trim().ToLowerInvariant()}|{commandLine.Trim().ToLowerInvariant()}";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(raw));
        return Convert.ToHexString(hash)[..16].ToLowerInvariant();
    }
}
