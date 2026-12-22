using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// Avast-style unified Smart Scan orchestrator combining Managed Defender checks,
/// Huntress-style Persistent Foothold hunting, Ransomware Canary verification,
/// DNS Web Shield checks, and Winget outdated software detection.
/// </summary>
public sealed class SmartScanService : ISmartScanService
{
    private readonly IDefenderService _defender;
    private readonly IFootholdScanner _footholdScanner;
    private readonly IRansomwareCanaryService _canaries;
    private readonly IDnsWebShieldService _dnsShield;
    private readonly ISoftwareUpdaterService _updater;
    private readonly IIncidentStore _store;
    private readonly ISecurityPostureCalculator _postureCalculator;

    public SmartScanService(
        IDefenderService defender,
        IFootholdScanner footholdScanner,
        IRansomwareCanaryService canaries,
        IDnsWebShieldService dnsShield,
        ISoftwareUpdaterService updater,
        IIncidentStore store,
        ISecurityPostureCalculator postureCalculator)
    {
        _defender = defender;
        _footholdScanner = footholdScanner;
        _canaries = canaries;
        _dnsShield = dnsShield;
        _updater = updater;
        _store = store;
        _postureCalculator = postureCalculator;
    }

    public async Task<SmartScanResult> RunSmartScanAsync(
        IProgress<SmartScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        var result = new SmartScanResult { StartedUtc = DateTime.UtcNow };

        // Stage 1: Managed Microsoft Defender & Firewall Check
        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 10,
            CurrentStage = "Managed Defender & Firewall",
            StatusDetail = "Checking real-time antivirus, threat definitions, and Windows Firewall..."
        });

        var defenderStatus = await _defender.GetStatusAsync(ct).ConfigureAwait(false);
        result.DefenderStatus = defenderStatus;

        var defenderIssues = 0;
        if (defenderStatus.IsAvailable)
        {
            if (!defenderStatus.RealTimeProtectionEnabled) defenderIssues++;
            if (!defenderStatus.AllFirewallsEnabled) defenderIssues++;
            if (!defenderStatus.PuaProtectionEnabled) defenderIssues++;
            if (!defenderStatus.ControlledFolderAccessEnabled) defenderIssues++;
            defenderIssues += defenderStatus.ActiveThreatCount;
        }

        result.Stages.Add(new SmartScanStageResult
        {
            StageName = "Managed Defender & Firewall",
            IssuesFound = defenderIssues,
            Severity = !defenderStatus.IsAvailable ? RiskLevel.Low
                : (!defenderStatus.RealTimeProtectionEnabled || defenderStatus.ActiveThreatCount > 0) ? RiskLevel.Critical
                : defenderIssues > 0 ? RiskLevel.Medium : RiskLevel.Clean,
            Summary = !defenderStatus.IsAvailable
                ? defenderStatus.DiagnosticMessage
                : defenderIssues == 0
                    ? $"Real-time protection & all firewalls active (Defs: {defenderStatus.AntivirusSignatureVersion})."
                    : $"{defenderIssues} hardening or threat item(s) detected in Defender/Firewall."
        });

        // Stage 2: Persistent Footholds Hunt (Huntress EDR)
        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 35,
            CurrentStage = "Persistent Footholds Hunt",
            StatusDetail = "Auditing Registry Run keys, Scheduled Tasks, Services, WMI, and Startup folders..."
        });

        var baseline = await _store.LoadFootholdBaselineAsync(ct).ConfigureAwait(false);
        var footholds = (await _footholdScanner.ScanAllAsync(baseline, ct).ConfigureAwait(false)).ToList();
        result.Footholds = footholds;

        var suspiciousFootholds = footholds.Where(f => f.RiskLevel >= RiskLevel.Medium && !f.IsRemediated).ToList();
        result.Stages.Add(new SmartScanStageResult
        {
            StageName = "Persistent Footholds (Huntress EDR)",
            IssuesFound = suspiciousFootholds.Count,
            Severity = suspiciousFootholds.Count == 0 ? RiskLevel.Clean : suspiciousFootholds.Max(f => f.RiskLevel),
            Summary = suspiciousFootholds.Count == 0
                ? $"Audited {footholds.Count} persistence item(s); no suspicious footholds found."
                : $"Flagged {suspiciousFootholds.Count} suspicious foothold(s) out of {footholds.Count} scanned."
        });

        // Stage 3: Ransomware Canary Integrity Verification
        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 60,
            CurrentStage = "Ransomware Canary Traps",
            StatusDetail = "Verifying SHA-256 integrity of deployed decoy canary files..."
        });

        var canaries = (await _canaries.VerifyIntegrityAsync(ct).ConfigureAwait(false)).ToList();
        var compromisedCount = canaries.Count(c => c.Status is CanaryStatus.Compromised or CanaryStatus.Missing);
        result.Stages.Add(new SmartScanStageResult
        {
            StageName = "Ransomware Canary Traps",
            IssuesFound = compromisedCount > 0 ? compromisedCount : (canaries.Count == 0 ? 1 : 0),
            Severity = compromisedCount > 0 ? RiskLevel.Critical : (canaries.Count == 0 ? RiskLevel.Medium : RiskLevel.Clean),
            Summary = compromisedCount > 0
                ? $"ALERT: {compromisedCount} canary file(s) modified or missing!"
                : canaries.Count == 0
                    ? "No canary traps deployed yet. Deploy canaries to enable early ransomware detection."
                    : $"All {canaries.Count} canary traps verified intact and armed."
        });

        // Stage 4: DNS Web & Phishing Shield
        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 80,
            CurrentStage = "Web & Phishing DNS Shield",
            StatusDetail = "Inspecting active DNS resolvers and Defender Network Protection..."
        });

        var dnsStatus = await _dnsShield.GetStatusAsync(ct).ConfigureAwait(false);
        result.DnsStatus = dnsStatus;
        result.Stages.Add(new SmartScanStageResult
        {
            StageName = "Web & Phishing Shield",
            IssuesFound = dnsStatus.IsProtected ? 0 : 1,
            Severity = dnsStatus.IsProtected ? RiskLevel.Clean : RiskLevel.Low,
            Summary = dnsStatus.IsProtected
                ? $"Protected via {dnsStatus.ActiveProfileName} ({dnsStatus.CurrentDnsDisplay})."
                : $"Using {dnsStatus.ActiveProfileName}. Switch to Cloudflare 1.1.1.2 or Quad9 for DNS threat blocking."
        });

        // Stage 5: Outdated Software Vulnerability Scan
        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 92,
            CurrentStage = "Software Patch Audit",
            StatusDetail = "Checking installed apps for security updates via winget..."
        });

        var outdated = (await _updater.CheckOutdatedAppsAsync(ct).ConfigureAwait(false)).ToList();
        result.OutdatedApps = outdated;
        result.Stages.Add(new SmartScanStageResult
        {
            StageName = "Software Updater (Winget)",
            IssuesFound = outdated.Count,
            Severity = outdated.Count >= 5 ? RiskLevel.Medium : (outdated.Count > 0 ? RiskLevel.Low : RiskLevel.Clean),
            Summary = outdated.Count == 0
                ? "All winget-tracked applications are up to date."
                : $"{outdated.Count} application(s) have pending updates available."
        });

        var posture = _postureCalculator.Calculate(
            defenderStatus,
            footholds,
            canaries,
            _canaries.GetAlerts(),
            _canaries.IsMonitoring,
            dnsStatus,
            outdated);

        result.SecurityScore = posture.Score;
        result.ProtectionState = posture.State;
        result.CompletedUtc = DateTime.UtcNow;

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Smart Scan",
            Severity = posture.State == ProtectionState.Critical ? RiskLevel.Critical
                : posture.State == ProtectionState.AttentionNeeded ? RiskLevel.Medium : RiskLevel.Clean,
            Title = $"Smart Scan finished — Score {posture.Score}/100",
            Details = $"Found {result.TotalIssues} total item(s) across 5 protection modules.",
            Resolved = result.TotalIssues == 0
        }, ct).ConfigureAwait(false);

        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 100,
            CurrentStage = "Smart Scan Complete",
            StatusDetail = $"Security Score: {posture.Score}/100 ({posture.Headline})"
        });

        return result;
    }
}
