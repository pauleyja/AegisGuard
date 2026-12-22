using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// Unified 7-stage AegisGuard Smart Scan orchestrator combining AegisCore Autonomous File Scanning,
/// Behavioral Process Inspection, Persistence Hunting, Ransomware Canary Verification,
/// Privacy Immunization, Web DNS Shield, and System Tune-Up &amp; Patch Audits.
/// </summary>
public sealed class SmartScanService : ISmartScanService
{
    private readonly IAegisCoreEngine _coreEngine;
    private readonly IBehavioralGuardService _behavioralGuard;
    private readonly IFootholdScanner _footholdScanner;
    private readonly IRansomwareCanaryService _canaries;
    private readonly IPrivacyImmunizationService _privacy;
    private readonly IDnsWebShieldService _dnsShield;
    private readonly ISoftwareUpdaterService _updater;
    private readonly ISystemTuneUpService _tuneUp;
    private readonly IDefenderService _osShield;
    private readonly IIncidentStore _store;
    private readonly ISecurityPostureCalculator _postureCalculator;

    public SmartScanService(
        IAegisCoreEngine coreEngine,
        IBehavioralGuardService behavioralGuard,
        IFootholdScanner footholdScanner,
        IRansomwareCanaryService canaries,
        IPrivacyImmunizationService privacy,
        IDnsWebShieldService dnsShield,
        ISoftwareUpdaterService updater,
        ISystemTuneUpService tuneUp,
        IDefenderService osShield,
        IIncidentStore store,
        ISecurityPostureCalculator postureCalculator)
    {
        _coreEngine = coreEngine;
        _behavioralGuard = behavioralGuard;
        _footholdScanner = footholdScanner;
        _canaries = canaries;
        _privacy = privacy;
        _dnsShield = dnsShield;
        _updater = updater;
        _tuneUp = tuneUp;
        _osShield = osShield;
        _store = store;
        _postureCalculator = postureCalculator;
    }

    public async Task<SmartScanResult> RunSmartScanAsync(
        IProgress<SmartScanProgress>? progress = null,
        CancellationToken ct = default)
    {
        var result = new SmartScanResult { StartedUtc = DateTime.UtcNow };

        // Stage 1: AegisCore Autonomous Malware & Heuristic File Scan
        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 12,
            CurrentStage = "AegisCore Autonomous Scan",
            StatusDetail = "Scanning Downloads, Desktop, Startup & Temp with signatures, heuristics, PE & entropy engines..."
        });

        var coreScan = await _coreEngine.RunQuickScanAsync(ct: ct).ConfigureAwait(false);
        result.CoreThreats = coreScan.Threats;
        var activeCoreThreats = coreScan.Threats.Count(t => !t.IsQuarantined);
        result.Stages.Add(new SmartScanStageResult
        {
            StageName = "AegisCore Autonomous Engine",
            IssuesFound = activeCoreThreats,
            Severity = activeCoreThreats > 0 ? coreScan.Threats.Max(t => t.Severity)
                : (!_coreEngine.IsRealTimeShieldEnabled ? RiskLevel.Medium : RiskLevel.Clean),
            Summary = coreScan.Summary
        });

        // Stage 2: Behavioral Process Guard
        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 28,
            CurrentStage = "Behavioral Process Guard",
            StatusDetail = "Analyzing live process command lines for ransomware sabotage, masquerading & script abuse..."
        });

        var processes = (await _behavioralGuard.ScanRunningProcessesAsync(ct).ConfigureAwait(false)).ToList();
        var suspiciousProcs = processes.Where(p => p.RiskLevel >= RiskLevel.Medium).ToList();
        result.SuspiciousProcesses = suspiciousProcs;
        result.Stages.Add(new SmartScanStageResult
        {
            StageName = "Behavioral Process Guard",
            IssuesFound = suspiciousProcs.Count,
            Severity = suspiciousProcs.Count == 0 ? RiskLevel.Clean : suspiciousProcs.Max(p => p.RiskLevel),
            Summary = suspiciousProcs.Count == 0
                ? $"Inspected {processes.Count} live process(es); no malicious behavior detected."
                : $"Flagged {suspiciousProcs.Count} suspicious running process(es)."
        });

        // Stage 3: Persistent Footholds Hunt
        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 46,
            CurrentStage = "Persistence Hunter",
            StatusDetail = "Auditing Registry Run keys, Scheduled Tasks, Services, WMI, Startup folders & Winlogon..."
        });

        var baseline = await _store.LoadFootholdBaselineAsync(ct).ConfigureAwait(false);
        var footholds = (await _footholdScanner.ScanAllAsync(baseline, ct).ConfigureAwait(false)).ToList();
        result.Footholds = footholds;

        var suspiciousFootholds = footholds.Where(f => f.RiskLevel >= RiskLevel.Medium && !f.IsRemediated).ToList();
        result.Stages.Add(new SmartScanStageResult
        {
            StageName = "Persistence Hunter",
            IssuesFound = suspiciousFootholds.Count,
            Severity = suspiciousFootholds.Count == 0 ? RiskLevel.Clean : suspiciousFootholds.Max(f => f.RiskLevel),
            Summary = suspiciousFootholds.Count == 0
                ? $"Audited {footholds.Count} persistence entry(ies); no suspicious footholds found."
                : $"Flagged {suspiciousFootholds.Count} suspicious foothold(s) out of {footholds.Count} scanned."
        });

        // Stage 4: Ransomware Canary Integrity Verification
        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 62,
            CurrentStage = "Ransomware Canary Traps",
            StatusDetail = "Verifying SHA-256 cryptographic integrity of decoy canary files..."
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
                    ? "No canary traps deployed yet. Deploy canaries to arm ransomware early-warning."
                    : $"All {canaries.Count} canary traps verified intact and armed."
        });

        // Stage 5: Privacy & Hosts Immunization + Web DNS Shield
        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 76,
            CurrentStage = "Privacy Immunization & Web Shield",
            StatusDetail = "Checking OS hosts immunization, privacy settings & encrypted DNS resolvers..."
        });

        var immStatus = await _privacy.GetStatusAsync(ct).ConfigureAwait(false);
        var dnsStatus = await _dnsShield.GetStatusAsync(ct).ConfigureAwait(false);
        var osShield = await _osShield.GetStatusAsync(ct).ConfigureAwait(false);
        result.ImmunizationStatus = immStatus;
        result.DnsStatus = dnsStatus;
        result.DefenderStatus = osShield;

        var webPrivacyIssues = (immStatus.HostsImmunized ? 0 : 1) + (dnsStatus.IsProtected ? 0 : 1);
        result.Stages.Add(new SmartScanStageResult
        {
            StageName = "Privacy & Web Shield",
            IssuesFound = webPrivacyIssues,
            Severity = webPrivacyIssues == 0 ? RiskLevel.Clean : RiskLevel.Low,
            Summary = webPrivacyIssues == 0
                ? $"Hosts immunized ({immStatus.BlockedDomainCount} domains) & Web DNS active ({dnsStatus.ActiveProfileName})."
                : $"{(immStatus.HostsImmunized ? "Hosts immunized" : "Hosts not immunized")} • DNS: {dnsStatus.ActiveProfileName}"
        });

        // Stage 6: Software Patch Audit
        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 88,
            CurrentStage = "Software Patch Updater",
            StatusDetail = "Checking installed applications for pending security updates..."
        });

        var outdated = (await _updater.CheckOutdatedAppsAsync(ct).ConfigureAwait(false)).ToList();
        result.OutdatedApps = outdated;
        result.Stages.Add(new SmartScanStageResult
        {
            StageName = "Software Patch Updater",
            IssuesFound = outdated.Count,
            Severity = outdated.Count >= 5 ? RiskLevel.Medium : (outdated.Count > 0 ? RiskLevel.Low : RiskLevel.Clean),
            Summary = outdated.Count == 0
                ? "All tracked applications are up to date."
                : $"{outdated.Count} application(s) have pending security/feature updates."
        });

        // Stage 7: System Tune-Up & Junk Analysis
        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 95,
            CurrentStage = "System Tune-Up Analysis",
            StatusDetail = "Measuring reclaimable temporary files and browser caches..."
        });

        var junkCats = await _tuneUp.AnalyzeJunkAsync(ct).ConfigureAwait(false);
        var junkBytes = junkCats.Sum(c => c.SizeBytes);
        result.ReclaimableJunkBytes = junkBytes;
        result.Stages.Add(new SmartScanStageResult
        {
            StageName = "System Tune-Up & Junk",
            IssuesFound = junkBytes > 250L * 1024 * 1024 ? 1 : 0,
            Severity = junkBytes > 500L * 1024 * 1024 ? RiskLevel.Low : RiskLevel.Clean,
            Summary = $"{CleanupCategory.FormatBytes(junkBytes)} of temporary & cache files can be safely cleaned."
        });

        var posture = _postureCalculator.Calculate(
            _coreEngine.IsRealTimeShieldEnabled,
            activeCoreThreats,
            osShield,
            footholds,
            processes,
            canaries,
            _canaries.GetAlerts(),
            _canaries.IsMonitoring,
            immStatus,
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
            Title = $"Full Smart Scan finished — Score {posture.Score}/100",
            Details = $"Evaluated 7 protection & optimization pillars ({result.TotalIssues} item(s) to review).",
            Resolved = result.TotalIssues == 0
        }, ct).ConfigureAwait(false);

        progress?.Report(new SmartScanProgress
        {
            PercentComplete = 100,
            CurrentStage = "Smart Scan Complete",
            StatusDetail = $"Security Score: {posture.Score}/100 — {posture.Headline}"
        });

        return result;
    }
}
