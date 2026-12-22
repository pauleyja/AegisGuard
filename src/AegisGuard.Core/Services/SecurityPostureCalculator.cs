using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

public sealed class SecurityPostureCalculator : ISecurityPostureCalculator
{
    public SecurityPosture Calculate(
        DefenderStatus? defender,
        IReadOnlyList<FootholdItem> footholds,
        IReadOnlyList<CanaryFile> canaries,
        IReadOnlyList<CanaryAlert> alerts,
        bool canaryMonitoringActive,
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

        var defenderHealthy = defender is { IsAvailable: true, RealTimeProtectionEnabled: true, AntivirusEnabled: true };
        var firewallHealthy = defender is { AllFirewallsEnabled: true };
        var canariesArmed = canaryMonitoringActive && canaries.Count > 0 && compromisedCanaries == 0;
        var webShieldActive = dnsStatus is { IsProtected: true };

        // Critical penalties
        if (unackCanaryAlerts > 0 || compromisedCanaries > 0)
        {
            score -= 55;
            recommendations.Add("CRITICAL: Ransomware canary was tripped! Inspect active alerts and consider Host Network Isolation immediately.");
        }

        if (defender is not null && defender.IsAvailable && !defender.RealTimeProtectionEnabled)
        {
            score -= 35;
            recommendations.Add("Turn on Microsoft Defender Real-Time Protection immediately.");
        }
        else if (defender is { IsAvailable: true })
        {
            if (!defender.AllFirewallsEnabled)
            {
                score -= 12;
                recommendations.Add("Enable all Windows Firewall profiles (Domain, Private, Public).");
            }
            if (!defender.PuaProtectionEnabled)
            {
                score -= 6;
                recommendations.Add("Enable Potentially Unwanted App (PUA) blocking in Managed Defender.");
            }
            if (!defender.ControlledFolderAccessEnabled)
            {
                score -= 6;
                recommendations.Add("Enable Controlled Folder Access to harden against ransomware.");
            }
            if (defender.ActiveThreatCount > 0)
            {
                score -= 25;
                recommendations.Add($"Remediate {defender.ActiveThreatCount} active Microsoft Defender threat(s).");
            }
        }

        if (criticalFootholds > 0)
        {
            score -= Math.Min(35, criticalFootholds * 20);
            recommendations.Add($"Investigate and quarantine {criticalFootholds} critical persistent foothold(s).");
        }
        if (highFootholds > 0)
        {
            score -= Math.Min(20, highFootholds * 10);
            recommendations.Add($"Review {highFootholds} high-risk persistent foothold(s).");
        }
        if (mediumFootholds > 0)
        {
            score -= Math.Min(10, mediumFootholds * 4);
        }

        if (!canariesArmed && compromisedCanaries == 0)
        {
            score -= 10;
            recommendations.Add("Deploy and arm Ransomware Canary traps in user folders.");
        }

        if (dnsStatus is not null && !dnsStatus.IsProtected)
        {
            score -= 8;
            recommendations.Add("Activate Cloudflare Malware Shield (1.1.1.2) or Quad9 (9.9.9.9) for DNS phishing protection.");
        }

        if (outdatedApps.Count > 0)
        {
            score -= Math.Min(10, outdatedApps.Count * 2);
            recommendations.Add($"Patch {outdatedApps.Count} outdated application(s) in Software Updater.");
        }

        score = Math.Clamp(score, 0, 100);

        var state = (unackCanaryAlerts > 0 || compromisedCanaries > 0 || criticalFootholds > 0 || score < 55)
            ? ProtectionState.Critical
            : (score < 85 || highFootholds > 0 || !defenderHealthy)
                ? ProtectionState.AttentionNeeded
                : ProtectionState.Protected;

        var (headline, subheadline) = state switch
        {
            ProtectionState.Critical => (
                "Immediate Action Required",
                recommendations.FirstOrDefault() ?? "Critical security alert detected on this endpoint."),
            ProtectionState.AttentionNeeded => (
                "Protection Needs Attention",
                recommendations.FirstOrDefault() ?? "Harden recommended shields to reach full endpoint protection."),
            _ => (
                "This Computer Is Protected",
                "Managed Defender, Persistent Foothold monitoring, and Ransomware Canaries are standing guard.")
        };

        return new SecurityPosture
        {
            Score = score,
            State = state,
            Headline = headline,
            Subheadline = subheadline,
            DefenderHealthy = defenderHealthy,
            FirewallHealthy = firewallHealthy,
            FootholdsHealthy = criticalFootholds == 0 && highFootholds == 0,
            CanariesArmed = canariesArmed,
            WebShieldActive = webShieldActive,
            SuspiciousFootholdCount = suspiciousFootholds,
            ActiveCanaryAlerts = unackCanaryAlerts,
            OutdatedAppCount = outdatedApps.Count,
            Recommendations = recommendations,
            LastUpdatedUtc = DateTime.UtcNow
        };
    }
}
