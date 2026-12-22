using System.Net;
using System.Text;
using System.Text.Json;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

public sealed class JsonIncidentStore : IIncidentStore
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public string DataDirectory { get; }

    private string IncidentsPath => Path.Combine(DataDirectory, "incidents.json");
    private string BaselinePath => Path.Combine(DataDirectory, "foothold_baseline.json");

    public JsonIncidentStore(string? customDirectory = null)
    {
        DataDirectory = string.IsNullOrWhiteSpace(customDirectory)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AegisGuard")
            : customDirectory;
        Directory.CreateDirectory(DataDirectory);
    }

    public async Task RecordAsync(IncidentEvent incident, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var items = await ReadIncidentsUnsafeAsync(ct).ConfigureAwait(false);
            items.Insert(0, incident);
            if (items.Count > 300)
                items.RemoveRange(300, items.Count - 300);

            var json = JsonSerializer.Serialize(items, JsonOptions);
            await File.WriteAllTextAsync(IncidentsPath, json, ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<IReadOnlyList<IncidentEvent>> GetRecentAsync(int maxCount = 100, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var items = await ReadIncidentsUnsafeAsync(ct).ConfigureAwait(false);
            return items.Take(maxCount).ToList();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveFootholdBaselineAsync(IEnumerable<string> footholdIds, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var unique = footholdIds.Where(id => !string.IsNullOrWhiteSpace(id)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var json = JsonSerializer.Serialize(unique, JsonOptions);
            await File.WriteAllTextAsync(BaselinePath, json, ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<HashSet<string>> LoadFootholdBaselineAsync(CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!File.Exists(BaselinePath))
                return new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var json = await File.ReadAllTextAsync(BaselinePath, ct).ConfigureAwait(false);
            var ids = JsonSerializer.Deserialize<List<string>>(json) ?? new List<string>();
            return new HashSet<string>(ids, StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<string> ExportJsonReportAsync(
        SecurityPosture posture,
        IEnumerable<FootholdItem> footholds,
        IEnumerable<CanaryFile> canaries,
        IEnumerable<IncidentEvent> incidents,
        string? outputPath = null,
        CancellationToken ct = default)
    {
        var path = outputPath ?? Path.Combine(DataDirectory, $"AegisGuard_Report_{DateTime.UtcNow:yyyyMMdd_HHmmss}.json");
        var report = new
        {
            GeneratedUtc = DateTime.UtcNow,
            MachineName = Environment.MachineName,
            Posture = posture,
            Footholds = footholds.ToList(),
            Canaries = canaries.ToList(),
            Incidents = incidents.ToList()
        };

        var json = JsonSerializer.Serialize(report, JsonOptions);
        await File.WriteAllTextAsync(path, json, ct).ConfigureAwait(false);
        return path;
    }

    public async Task<string> ExportHtmlReportAsync(
        SecurityPosture posture,
        IEnumerable<FootholdItem> footholds,
        IEnumerable<CanaryFile> canaries,
        IEnumerable<IncidentEvent> incidents,
        string? outputPath = null,
        CancellationToken ct = default)
    {
        var path = outputPath ?? Path.Combine(DataDirectory, $"ReconDefender_Report_{DateTime.UtcNow:yyyyMMdd_HHmmss}.html");
        var footholdList = footholds.ToList();
        var canaryList = canaries.ToList();
        var incidentList = incidents.ToList();

        var badgeColor = posture.State switch
        {
            ProtectionState.Protected => "#10b981",
            ProtectionState.AttentionNeeded => "#f59e0b",
            _ => "#ef4444"
        };

        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>");
        sb.AppendLine("<title>ReconDefender Endpoint Security Report</title>");
        sb.AppendLine("<style>body{font-family:'Segoe UI',system-ui,sans-serif;background:#0b1120;color:#e2e8f0;margin:0;padding:32px;}");
        sb.AppendLine(".card{background:#111827;border:1px solid #1e293b;border-radius:12px;padding:20px;margin-bottom:20px;}");
        sb.AppendLine("h1,h2{margin-top:0;color:#f8fafc;} table{width:100%;border-collapse:collapse;font-size:13px;}");
        sb.AppendLine("th,td{text-align:left;padding:10px;border-bottom:1px solid #1e293b;} th{color:#94a3b8;text-transform:uppercase;font-size:11px;}");
        sb.AppendLine(".pill{display:inline-block;padding:3px 10px;border-radius:999px;font-weight:600;font-size:12px;}</style></head><body>");
        sb.AppendLine($"<h1>ReconDefender Endpoint Security &amp; EDR Report</h1>");
        sb.AppendLine($"<p style='color:#94a3b8'>Host: <strong>{Esc(Environment.MachineName)}</strong> &middot; Generated: {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC</p>");

        sb.AppendLine($"<div class='card'><span class='pill' style='background:{badgeColor};color:#0b1120'>Score: {posture.Score}/100 &mdash; {Esc(posture.Headline)}</span>");
        sb.AppendLine($"<p>{Esc(posture.Subheadline)}</p></div>");

        sb.AppendLine("<div class='card'><h2>Persistence Hunter (Footholds Audit)</h2><table><tr><th>Risk</th><th>Name</th><th>Category</th><th>Signed</th><th>Reasons</th><th>Command</th></tr>");
        foreach (var f in footholdList.Take(50))
        {
            sb.AppendLine($"<tr><td>{f.RiskLevel} ({f.RiskScore})</td><td>{Esc(f.Name)}</td><td>{Esc(f.CategoryDisplay)}</td><td>{(f.IsSigned ? "Yes" : "No")}</td><td>{Esc(f.RiskReasonsSummary)}</td><td><code>{Esc(f.CommandLine)}</code></td></tr>");
        }
        sb.AppendLine("</table></div>");

        sb.AppendLine("<div class='card'><h2>Ransomware Canaries</h2><table><tr><th>Status</th><th>Directory</th><th>Path</th><th>SHA-256 (Prefix)</th></tr>");
        foreach (var c in canaryList)
        {
            var hashPrefix = c.ExpectedSha256.Length >= 16 ? c.ExpectedSha256[..16] : c.ExpectedSha256;
            sb.AppendLine($"<tr><td>{c.Status}</td><td>{Esc(c.DirectoryLabel)}</td><td><code>{Esc(c.FilePath)}</code></td><td><code>{Esc(hashPrefix)}...</code></td></tr>");
        }
        sb.AppendLine("</table></div>");

        sb.AppendLine("<div class='card'><h2>Recent Security Activity</h2><table><tr><th>Timestamp (UTC)</th><th>Module</th><th>Severity</th><th>Title</th><th>Details</th></tr>");
        foreach (var e in incidentList.Take(50))
        {
            sb.AppendLine($"<tr><td>{e.TimestampUtc:yyyy-MM-dd HH:mm:ss}</td><td>{Esc(e.Module)}</td><td>{e.Severity}</td><td>{Esc(e.Title)}</td><td>{Esc(e.Details)}</td></tr>");
        }
        sb.AppendLine("</table></div></body></html>");

        await File.WriteAllTextAsync(path, sb.ToString(), ct).ConfigureAwait(false);
        return path;
    }

    private async Task<List<IncidentEvent>> ReadIncidentsUnsafeAsync(CancellationToken ct)
    {
        if (!File.Exists(IncidentsPath))
            return new List<IncidentEvent>();

        try
        {
            var json = await File.ReadAllTextAsync(IncidentsPath, ct).ConfigureAwait(false);
            return JsonSerializer.Deserialize<List<IncidentEvent>>(json) ?? new List<IncidentEvent>();
        }
        catch
        {
            return new List<IncidentEvent>();
        }
    }

    private static string Esc(string? input) => WebUtility.HtmlEncode(input ?? string.Empty);
}
