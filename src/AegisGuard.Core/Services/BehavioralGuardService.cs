using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// Autonomous Behavioral Process Guard, Parent-Child Process Tree Analyzer,
/// Windows Event Log Threat Hunter (Event ID 7045, PowerShell 4104, Sysmon),
/// Active Connection Auditor, and System Rollback Checkpoint service.
/// </summary>
public sealed partial class BehavioralGuardService : IBehavioralGuardService
{
    private readonly IShellRunner _shell;
    private readonly IIncidentStore _store;

    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    private static readonly HashSet<string> CoreSystemProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "wininit.exe",
        "winlogon.exe", "services.exe", "taskhostw.exe", "conhost.exe"
    };

    private static readonly HashSet<string> SuspiciousOfficeAndBrowserParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe",
        "msaccess.exe", "mspub.exe", "acrord32.exe", "acrobat.exe",
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe"
    };

    private static readonly HashSet<string> ScriptAndShellChildren = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"
    };

    private static readonly HashSet<int> SuspiciousRemotePorts = [4444, 5555, 1337, 6667, 6697, 31337, 9001, 445, 3389, 23];

    [GeneratedRegex(@"(?i)(vssadmin.*delete\s+shadows|wmic.*shadowcopy\s+delete|wbadmin.*delete\s+catalog|bcdedit.*recoveryenabled\s+no)", RegexOptions.Compiled)]
    private static partial Regex RansomwareSabotageRegex();

    [GeneratedRegex(@"(?i)(powershell.*(?:-enc|-encodedcommand|-w(?:indowstyle)?\s+hidden|frombase64string|downloadstring|\biex\b)|mshta\s+https?://|certutil.*-urlcache|regsvr32.*/i:https?://|bitsadmin.*/transfer)", RegexOptions.Compiled)]
    private static partial Regex LolBinAbuseRegex();

    [GeneratedRegex(@"(?i)(amsiutils|amsiinitfailed|frombase64string|downloadstring|virtualalloc|vssadmin\s+delete\s+shadows|invoke-mimikatz|sekurlsa|comsvcs\.dll.*minidump)", RegexOptions.Compiled)]
    private static partial Regex SuspiciousScriptBlockRegex();

    public BehavioralGuardService(IShellRunner shell, IIncidentStore store)
    {
        _shell = shell;
        _store = store;
    }

    public async Task<IReadOnlyList<ProcessThreatInfo>> ScanRunningProcessesAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
        {
            return Process.GetProcesses()
                .Take(40)
                .Select(p =>
                {
                    try
                    {
                        var info = new ProcessThreatInfo
                        {
                            ProcessId = p.Id,
                            ProcessName = p.ProcessName,
                            MemoryMb = Math.Round(p.WorkingSet64 / (1024.0 * 1024.0), 1)
                        };
                        return AnalyzeProcess(info);
                    }
                    finally
                    {
                        p.Dispose();
                    }
                })
                .OrderByDescending(p => p.RiskScore)
                .ThenByDescending(p => p.MemoryMb)
                .ToList();
        }

        const string script = """
            $ErrorActionPreference = 'SilentlyContinue'
            $procs = Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, WorkingSetSize
            $out = foreach ($p in $procs) {
                [PSCustomObject]@{
                    ProcessId = [int]$p.ProcessId
                    ParentProcessId = [int]$p.ParentProcessId
                    ProcessName = [string]$p.Name
                    ExecutablePath = [string]$p.ExecutablePath
                    CommandLine = [string]$p.CommandLine
                    MemoryMb = [math]::Round(($p.WorkingSetSize / 1MB), 1)
                }
            }
            @($out) | ConvertTo-Json -Compress
            """;

        var result = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(25), ct).ConfigureAwait(false);
        if (!result.Succeeded || string.IsNullOrWhiteSpace(result.StdOut))
            return Array.Empty<ProcessThreatInfo>();

        var rawList = ParseProcessesJson(result.StdOut);
        var pidMap = rawList.GroupBy(p => p.ProcessId).ToDictionary(g => g.Key, g => g.First().ProcessName);

        foreach (var proc in rawList)
        {
            if (proc.ParentProcessId > 0 && pidMap.TryGetValue(proc.ParentProcessId, out var parentName))
                proc.ParentProcessName = parentName;
        }

        var list = rawList
            .Select(AnalyzeProcess)
            .OrderByDescending(p => p.RiskScore)
            .ThenByDescending(p => p.MemoryMb)
            .ToList();

        var flagged = list.Count(p => p.RiskLevel >= RiskLevel.Medium);
        if (flagged > 0)
        {
            await _store.RecordAsync(new IncidentEvent
            {
                Module = "Behavioral Guard",
                Severity = list.Max(p => p.RiskLevel),
                Title = $"Behavioral Guard flagged {flagged} suspicious running process(es)",
                Details = string.Join("; ", list.Where(p => p.RiskLevel >= RiskLevel.Medium).Take(5).Select(p => $"{p.ProcessTreeDisplay} [{p.MitreTechnique}]"))
            }, ct).ConfigureAwait(false);
        }

        return list;
    }

    public ProcessThreatInfo AnalyzeProcess(ProcessThreatInfo process)
    {
        var reasons = new List<string>();
        var mitreTags = new List<string>();
        var score = 0;

        var name = process.ProcessName ?? string.Empty;
        var parentName = process.ParentProcessName ?? string.Empty;
        var path = process.ExecutablePath ?? string.Empty;
        var pathLower = path.ToLowerInvariant();
        var cmd = process.CommandLine ?? string.Empty;

        // 1. Ransomware shadow copy / recovery sabotage (MITRE T1490)
        if (RansomwareSabotageRegex().IsMatch(cmd))
        {
            score += 90;
            mitreTags.Add("T1490");
            reasons.Add("Ransomware behavior: attempting to wipe Volume Shadow Copies or recovery settings");
        }

        // 2. Suspicious Parent-Child Spawn: Office/Browser spawning shell/script interpreter (MITRE T1566.001)
        if (!string.IsNullOrWhiteSpace(parentName) &&
            SuspiciousOfficeAndBrowserParents.Contains(parentName) &&
            ScriptAndShellChildren.Contains(name))
        {
            score += 80;
            mitreTags.Add("T1566.001");
            reasons.Add($"High-risk parent-child execution: '{parentName}' spawned '{name}'");
        }

        // 3. Obfuscated PowerShell or LOLBin remote execution (MITRE T1059.001)
        if (LolBinAbuseRegex().IsMatch(cmd))
        {
            score += 65;
            mitreTags.Add("T1059.001");
            reasons.Add("Suspicious script obfuscation or living-off-the-land utility execution");
        }

        // 4. System process name masquerading outside System32/SysWOW64 (MITRE T1036.005)
        if (CoreSystemProcessNames.Contains(name) &&
            !string.IsNullOrWhiteSpace(pathLower) &&
            !pathLower.StartsWith(@"c:\windows\system32\", StringComparison.OrdinalIgnoreCase) &&
            !pathLower.StartsWith(@"c:\windows\syswow64\", StringComparison.OrdinalIgnoreCase))
        {
            score += 85;
            mitreTags.Add("T1036.005");
            reasons.Add($"System process name '{name}' executing outside Windows System32 (masquerade)");
        }

        // 5. Execution from user staging directories (MITRE T1204)
        if (pathLower.Contains(@"\appdata\local\temp\") ||
            pathLower.Contains(@"\users\public\") ||
            pathLower.Contains(@"\$recycle.bin\") ||
            pathLower.Contains(@"\windows\temp\"))
        {
            score += 40;
            mitreTags.Add("T1204");
            reasons.Add("Running directly from a temporary or public staging directory");
        }

        process.RiskScore = Math.Clamp(score, 0, 100);
        process.RiskReasons = reasons;
        process.MitreTechnique = mitreTags.Count == 0 ? "-" : string.Join(", ", mitreTags.Distinct());
        process.RiskLevel = process.RiskScore switch
        {
            >= 75 => RiskLevel.Critical,
            >= 50 => RiskLevel.High,
            >= 30 => RiskLevel.Medium,
            >= 15 => RiskLevel.Low,
            _ => RiskLevel.Clean
        };

        return process;
    }

    public async Task<IReadOnlyList<EventLogAlert>> ScanWindowsEventLogsAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return Array.Empty<EventLogAlert>();

        const string script = """
            $ErrorActionPreference = 'SilentlyContinue'
            $alerts = New-Object System.Collections.Generic.List[object]
            $since = (Get-Date).AddDays(-3)

            # 1. System Event ID 7045: Newly Installed Windows Services (MITRE T1543.003)
            $svcEvents = Get-WinEvent -FilterHashtable @{ LogName='System'; Id=7045; StartTime=$since } -MaxEvents 25
            foreach ($e in $svcEvents) {
                $msg = [string]$e.Message
                if ($msg -match '(?i)(\\temp\\|\\users\\public\\|powershell|cmd\.exe|mshta|appdata)') {
                    $alerts.Add([PSCustomObject]@{
                        TimestampUtc = $e.TimeCreated.ToUniversalTime().ToString('o')
                        LogChannel = 'System'
                        EventId = 7045
                        MitreTechnique = 'T1543.003'
                        Severity = 'High'
                        Title = 'Suspicious New Service Installed'
                        Details = ($msg -replace '\s+', ' ').Substring(0, [Math]::Min(240, ($msg -replace '\s+', ' ').Length))
                    })
                }
            }

            # 2. PowerShell Operational Event ID 4104: Fileless Script Block Logging (MITRE T1059.001)
            $psEvents = Get-WinEvent -FilterHashtable @{ LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; StartTime=$since } -MaxEvents 40
            foreach ($e in $psEvents) {
                $msg = [string]$e.Message
                if ($msg -match '(?i)(amsiutils|amsiinitfailed|frombase64string|downloadstring|virtualalloc|vssadmin\s+delete\s+shadows|invoke-mimikatz|sekurlsa|comsvcs\.dll.*minidump)') {
                    $clean = ($msg -replace '\s+', ' ')
                    $alerts.Add([PSCustomObject]@{
                        TimestampUtc = $e.TimeCreated.ToUniversalTime().ToString('o')
                        LogChannel = 'PowerShell/Operational'
                        EventId = 4104
                        MitreTechnique = 'T1059.001'
                        Severity = 'Critical'
                        Title = 'Fileless / Suspicious PowerShell Script Block'
                        Details = $clean.Substring(0, [Math]::Min(240, $clean.Length))
                    })
                }
            }

            @($alerts) | ConvertTo-Json -Compress
            """;

        var res = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(25), ct).ConfigureAwait(false);
        if (!res.Succeeded || string.IsNullOrWhiteSpace(res.StdOut))
            return Array.Empty<EventLogAlert>();

        return ParseEventLogAlertsJson(res.StdOut);
    }

    public static bool IsSuspiciousScriptBlock(string scriptText) =>
        !string.IsNullOrWhiteSpace(scriptText) && SuspiciousScriptBlockRegex().IsMatch(scriptText);

    public async Task<IReadOnlyList<ActiveConnectionInfo>> GetActiveConnectionsAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return Array.Empty<ActiveConnectionInfo>();

        const string script = """
            $ErrorActionPreference = 'SilentlyContinue'
            $procMap = @{}
            Get-Process | ForEach-Object { $procMap[$_.Id] = $_.ProcessName }
            $conns = Get-NetTCPConnection | Where-Object { $_.State -in @('Established','Listen') -and $_.RemoteAddress -notin @('127.0.0.1','::1') } | Select-Object -First 80
            $out = foreach ($c in $conns) {
                [PSCustomObject]@{
                    Protocol = 'TCP'
                    LocalAddress = [string]$c.LocalAddress
                    LocalPort = [int]$c.LocalPort
                    RemoteAddress = [string]$c.RemoteAddress
                    RemotePort = [int]$c.RemotePort
                    State = [string]$c.State
                    ProcessId = [int]$c.OwningProcess
                    ProcessName = if ($procMap.ContainsKey($c.OwningProcess)) { [string]$procMap[$c.OwningProcess] } else { 'System' }
                }
            }
            @($out) | ConvertTo-Json -Compress
            """;

        var result = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(20), ct).ConfigureAwait(false);
        if (!result.Succeeded || string.IsNullOrWhiteSpace(result.StdOut))
            return Array.Empty<ActiveConnectionInfo>();

        var connections = ParseConnectionsJson(result.StdOut);
        foreach (var c in connections)
        {
            if (SuspiciousRemotePorts.Contains(c.RemotePort) || SuspiciousRemotePorts.Contains(c.LocalPort))
            {
                c.RiskLevel = RiskLevel.High;
                c.RiskNote = $"High-risk port ({(SuspiciousRemotePorts.Contains(c.RemotePort) ? c.RemotePort : c.LocalPort)}) active [T1571]";
            }
            else if (c.ProcessName.Equals("powershell", StringComparison.OrdinalIgnoreCase) ||
                     c.ProcessName.Equals("mshta", StringComparison.OrdinalIgnoreCase) ||
                     c.ProcessName.Equals("wscript", StringComparison.OrdinalIgnoreCase))
            {
                c.RiskLevel = RiskLevel.High;
                c.RiskNote = $"Script interpreter '{c.ProcessName}' maintaining active network socket [T1071]";
            }
        }

        return connections.OrderByDescending(c => c.RiskLevel).ThenBy(c => c.ProcessName).ToList();
    }

    public async Task<OperationResult> TerminateProcessAsync(int processId, string processName, CancellationToken ct = default)
    {
        if (processId <= 4 || processId == Environment.ProcessId)
            return OperationResult.Fail("Cannot terminate protected kernel process or ReconDefender itself.");

        try
        {
            using var proc = Process.GetProcessById(processId);
            proc.Kill(entireProcessTree: true);

            await _store.RecordAsync(new IncidentEvent
            {
                Module = "Behavioral Guard",
                Severity = RiskLevel.High,
                Title = $"Terminated process '{processName}' (PID {processId})",
                Details = "Process containment action executed by user.",
                Resolved = true
            }, ct).ConfigureAwait(false);

            return OperationResult.Ok($"Terminated '{processName}' (PID {processId}) and its child process tree.");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail(
                $"Unable to terminate PID {processId}: {ex.Message}",
                requiresElevation: !_shell.IsElevated);
        }
    }

    public async Task<OperationResult> CreateRestorePointAsync(string description, CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return OperationResult.Fail("System Rollback Checkpoints require Windows 10/11.");

        var safeDesc = (string.IsNullOrWhiteSpace(description) ? "ReconDefender Security Rollback Checkpoint" : description).Replace("'", "''");
        var script = $"""
            $ErrorActionPreference = 'Stop'
            Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
            Checkpoint-Computer -Description '{safeDesc}' -RestorePointType MODIFY_SETTINGS
            """;

        var result = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(60), ct).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            return OperationResult.Fail(
                $"Could not create rollback checkpoint: {result.StdErr.Trim()}",
                requiresElevation: !_shell.IsElevated);
        }

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "System Rollback",
            Severity = RiskLevel.Clean,
            Title = "Created Windows System Rollback Checkpoint",
            Details = safeDesc,
            Resolved = true
        }, ct).ConfigureAwait(false);

        return OperationResult.Ok($"System Rollback Checkpoint created: '{safeDesc}'.");
    }

    public static List<ProcessThreatInfo> ParseProcessesJson(string json)
    {
        var trimmed = json.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            return new List<ProcessThreatInfo>();

        try
        {
            if (trimmed.StartsWith('['))
                return JsonSerializer.Deserialize<List<ProcessThreatInfo>>(trimmed, JsonOptions) ?? new List<ProcessThreatInfo>();
            if (trimmed.StartsWith('{'))
            {
                var single = JsonSerializer.Deserialize<ProcessThreatInfo>(trimmed, JsonOptions);
                return single is not null ? [single] : new List<ProcessThreatInfo>();
            }
        }
        catch { }

        return new List<ProcessThreatInfo>();
    }

    public static List<ActiveConnectionInfo> ParseConnectionsJson(string json)
    {
        var trimmed = json.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            return new List<ActiveConnectionInfo>();

        try
        {
            if (trimmed.StartsWith('['))
                return JsonSerializer.Deserialize<List<ActiveConnectionInfo>>(trimmed, JsonOptions) ?? new List<ActiveConnectionInfo>();
            if (trimmed.StartsWith('{'))
            {
                var single = JsonSerializer.Deserialize<ActiveConnectionInfo>(trimmed, JsonOptions);
                return single is not null ? [single] : new List<ActiveConnectionInfo>();
            }
        }
        catch { }

        return new List<ActiveConnectionInfo>();
    }

    public static List<EventLogAlert> ParseEventLogAlertsJson(string json)
    {
        var trimmed = json.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            return new List<EventLogAlert>();

        try
        {
            var opts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
            opts.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
            if (trimmed.StartsWith('['))
                return JsonSerializer.Deserialize<List<EventLogAlert>>(trimmed, opts) ?? new List<EventLogAlert>();
            if (trimmed.StartsWith('{'))
            {
                var single = JsonSerializer.Deserialize<EventLogAlert>(trimmed, opts);
                return single is not null ? [single] : new List<EventLogAlert>();
            }
        }
        catch { }

        return new List<EventLogAlert>();
    }
}
