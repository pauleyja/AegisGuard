using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

public sealed class SecurityPostureCalculator : ISecurityPostureCalculator
{
    public SecurityPosture Calculate(
        bool coreShieldActive,
        int activeCoreThreats,
        DefenderStatus? osShield,
        IReadOnlyList<FootholdItem> footholds,
        IReadOnlyList<ProcessThreatInfo> processes,
        IReadOnlyList<CanaryFile> canaries,
        IReadOnlyList<CanaryAlert> alerts,
        bool canaryMonitoringActive,
        ImmunizationStatus? immunization,
        DnsShieldStatus? dnsStatus,
        IReadOnlyList<OutdatedApp> outdatedApps)
    {
        var score = 100;
        var recommendations = new List<string>();

        var unackCanaryAlerts = alerts.Count(a => !a.Acknowledged);
        var compromisedCanaries = canaries.Count(c => c.Status is CanaryStatus.Compromised or CanaryStatus.Missing);
        var criticalFootholds = footholds.Count(f => !f.IsRemediated && f.RiskLevel == RiskLevel.Critical);
        var highFootholds = footholds.Count(f => !f.IsRemediated && f.RiskLevel == RiskLevel.High);
        var mediumFootholds = footholds.Count(f => !f.IsRemediated && f.RiskLevel == RiskLevel.Medium);
        var suspiciousFootholds = criticalFootholds + highFootholds + mediumFootholds;

        var criticalProcesses = processes.Count(p => p.RiskLevel == RiskLevel.Critical);
        var highProcesses = processes.Count(p => p.RiskLevel == RiskLevel.High);
        var suspiciousProcesses = processes.Count(p => p.RiskLevel >= RiskLevel.Medium);

        var firewallHealthy = osShield is null || !osShield.IsAvailable || osShield.AllFirewallsEnabled;
        var canariesArmed = canaryMonitoringActive && canaries.Count > 0 && compromisedCanaries == 0;
        var webShieldActive = dnsStatus is { IsProtected: true };
        var privacyImmunized = immunization is { HostsImmunized: true };

        if (unackCanaryAlerts > 0 || compromisedCanaries > 0)
        {
            score -= 55;
            recommendations.Add("CRITICAL: Ransomware canary was tripped! Inspect active alerts and engage Host Isolation immediately.");
        }

        if (activeCoreThreats > 0)
        {
            score -= Math.Min(40, activeCoreThreats * 25);
            recommendations.Add($"Quarantine {activeCoreThreats} active file threat(s) detected by AegisCore Engine.");
        }

        if (!coreShieldActive)
        {
            score -= 20;
            recommendations.Add("Turn on AegisCore Real-Time File Shield to monitor downloads and temp folders continuously.");
        }

        if (criticalProcesses > 0 || highProcesses > 0)
        {
            score -= Math.Min(30, criticalProcesses * 20 + highProcesses * 10);
            recommendations.Add($"Inspect and contain {criticalProcesses + highProcesses} suspicious running process(es) in Behavioral Guard.");
        }

        if (criticalFootholds > 0)
        {
            score -= Math.Min(30, criticalFootholds * 18);
            recommendations.Add($"Investigate and quarantine {criticalFootholds} critical persistence foothold(s).");
        }
        if (highFootholds > 0)
        {
            score -= Math.Min(18, highFootholds * 9);
            recommendations.Add($"Review {highFootholds} high-risk persistence foothold(s) in Persistence Hunter.");
        }
        if (mediumFootholds > 0)
        {
            score -= Math.Min(8, mediumFootholds * 3);
        }

        if (!canariesArmed && compromisedCanaries == 0)
        {
            score -= 8;
            recommendations.Add("Deploy and arm Ransomware Canary traps in user directories.");
        }

        if (osShield is { IsAvailable: true } && !osShield.AllFirewallsEnabled)
        {
            score -= 10;
            recommendations.Add("Enable all Windows Firewall profiles (Domain, Private, Public).");
        }

        if (immunization is not null && !immunization.HostsImmunized)
        {
            score -= 6;
            recommendations.Add("Apply Hosts Immunization in Privacy Shield to block adware, trackers & cryptominers.");
        }

        if (dnsStatus is not null && !dnsStatus.IsProtected)
        {
            score -= 6;
            recommendations.Add("Activate Malware-Blocking DNS (1.1.1.2 or 9.9.9.9) in Web & Wi-Fi Shield.");
        }

        if (outdatedApps.Count > 0)
        {
            score -= Math.Min(10, outdatedApps.Count * 2);
            recommendations.Add($"Patch {outdatedApps.Count} outdated application(s) in Software Updater.");
        }

        score = Math.Clamp(score, 0, 100);

        var state = (unackCanaryAlerts > 0 || compromisedCanaries > 0 || activeCoreThreats > 0 || criticalFootholds > 0 || criticalProcesses > 0 || score < 55)
            ? ProtectionState.Critical
            : (score < 85 || highFootholds > 0 || !coreShieldActive)
                ? ProtectionState.AttentionNeeded
                : ProtectionState.Protected;

        var (headline, subheadline) = state switch
        {
            ProtectionState.Critical => (
                "Immediate Action Required",
                recommendations.FirstOrDefault() ?? "Critical threat detected by AegisGuard engines."),
            ProtectionState.AttentionNeeded => (
                "Protection Needs Attention",
                recommendations.FirstOrDefault() ?? "Review recommended hardening actions below to reach 100% protection."),
            _ => (
                "This Computer Is Protected",
                "AegisCore Real-Time Shield, Behavioral Guard, Persistence Hunter, and Ransomware Canaries are standing guard.")
        };

        return new SecurityPosture
        {
            Score = score,
            State = state,
            Headline = headline,
            Subheadline = subheadline,
            CoreShieldActive = coreShieldActive,
            FirewallHealthy = firewallHealthy,
            FootholdsHealthy = criticalFootholds == 0 && highFootholds == 0,
            CanariesArmed = canariesArmed,
            WebShieldActive = webShieldActive,
            PrivacyImmunized = privacyImmunized,
            ActiveCoreThreats = activeCoreThreats,
            SuspiciousFootholdCount = suspiciousFootholds,
            SuspiciousProcessCount = suspiciousProcesses,
            ActiveCanaryAlerts = unackCanaryAlerts,
            OutdatedAppCount = outdatedApps.Count,
            Recommendations = recommendations,
            LastUpdatedUtc = DateTime.UtcNow
        };
    }
}
