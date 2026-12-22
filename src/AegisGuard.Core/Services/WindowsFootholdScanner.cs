using System.Text.Json;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// Enumerates and safely remediates Windows persistence footholds:
/// Registry Run/RunOnce, Scheduled Tasks, Auto-Start Services, WMI Event Subscriptions,
/// Startup Folders, and Winlogon Shell/Userinit.
/// </summary>
public sealed class WindowsFootholdScanner : IFootholdScanner
{
    private readonly IShellRunner _shell;
    private readonly IFootholdAnalyzer _analyzer;
    private readonly IIncidentStore _store;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public WindowsFootholdScanner(IShellRunner shell, IFootholdAnalyzer analyzer, IIncidentStore store)
    {
        _shell = shell;
        _analyzer = analyzer;
        _store = store;
    }

    public async Task<IReadOnlyList<FootholdItem>> ScanAllAsync(
        IReadOnlySet<string>? baselineIds = null,
        CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
        {
            return Array.Empty<FootholdItem>();
        }

        const string script = """
            $ErrorActionPreference = 'SilentlyContinue'
            $results = New-Object System.Collections.Generic.List[object]

            function Get-FileMeta([string]$cmdLine) {
                $path = ''
                if ($cmdLine) {
                    $t = $cmdLine.Trim()
                    if ($t.StartsWith('"')) {
                        $idx = $t.IndexOf('"', 1)
                        if ($idx -gt 1) { $path = $t.Substring(1, $idx - 1) }
                    } else {
                        if ($t -match '^(.+?\.(?:exe|dll|bat|cmd|ps1|vbs|js|hta|scr|com))(?:\s|$|,)') {
                            $path = $Matches[1]
                        } else {
                            $path = ($t -split '\s+')[0]
                        }
                    }
                    $path = [Environment]::ExpandEnvironmentVariables($path)
                }

                $signed = $false
                $pub = 'Unknown'
                $hash = ''
                if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) {
                    $sig = Get-AuthenticodeSignature -LiteralPath $path
                    if ($sig -and $sig.Status -eq 'Valid') {
                        $signed = $true
                        if ($sig.SignerCertificate -and $sig.SignerCertificate.Subject) {
                            $pub = ($sig.SignerCertificate.Subject -split ',')[0] -replace '^CN=', ''
                        }
                    }
                    $h = Get-FileHash -LiteralPath $path -Algorithm SHA256
                    if ($h) { $hash = $h.Hash.ToLowerInvariant() }
                }
                return [PSCustomObject]@{ FilePath = $path; IsSigned = $signed; Publisher = $pub; Sha256 = $hash }
            }

            # 1. Registry Run & RunOnce Keys
            $runKeys = @(
                'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
                'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
                'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
            )
            foreach ($rk in $runKeys) {
                if (Test-Path $rk) {
                    $item = Get-ItemProperty -Path $rk
                    foreach ($prop in $item.PSObject.Properties) {
                        if ($prop.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                        $val = [string]$prop.Value
                        $meta = Get-FileMeta $val
                        $results.Add([PSCustomObject]@{
                            Category = 'RegistryRun'
                            Name = $prop.Name
                            Location = $rk
                            CommandLine = $val
                            FilePath = $meta.FilePath
                            IsSigned = $meta.IsSigned
                            Publisher = $meta.Publisher
                            Sha256 = $meta.Sha256
                        })
                    }
                }
            }

            # 2. Scheduled Tasks (exclude standard Microsoft system tasks unless suspicious)
            $tasks = Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\Windows\*' }
            foreach ($t in $tasks | Select-Object -First 80) {
                $action = ($t.Actions | Select-Object -First 1)
                if (-not $action -or -not $action.Execute) { continue }
                $cmd = if ($action.Arguments) { "$($action.Execute) $($action.Arguments)" } else { "$($action.Execute)" }
                $meta = Get-FileMeta $cmd
                $results.Add([PSCustomObject]@{
                    Category = 'ScheduledTask'
                    Name = $t.TaskName
                    Location = $t.TaskPath
                    CommandLine = $cmd
                    FilePath = $meta.FilePath
                    IsSigned = $meta.IsSigned
                    Publisher = $meta.Publisher
                    Sha256 = $meta.Sha256
                })
            }

            # 3. Auto-start non-core Windows Services
            $svcs = Get-CimInstance Win32_Service | Where-Object {
                $_.StartMode -eq 'Auto' -and $_.PathName -and $_.PathName -notlike '*\svchost.exe*'
            }
            foreach ($s in $svcs | Select-Object -First 80) {
                $meta = Get-FileMeta $s.PathName
                $results.Add([PSCustomObject]@{
                    Category = 'WindowsService'
                    Name = $s.Name
                    Location = "Service ($($s.DisplayName))"
                    CommandLine = $s.PathName
                    FilePath = $meta.FilePath
                    IsSigned = $meta.IsSigned
                    Publisher = $meta.Publisher
                    Sha256 = $meta.Sha256
                })
            }

            # 4. WMI Event Subscriptions (CommandLineEventConsumer / ActiveScriptEventConsumer)
            $wmiConsumers = @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer)
            foreach ($wc in $wmiConsumers) {
                $cmd = [string]$wc.CommandLineTemplate
                $meta = Get-FileMeta $cmd
                $results.Add([PSCustomObject]@{
                    Category = 'WmiSubscription'
                    Name = [string]$wc.Name
                    Location = 'root\subscription:CommandLineEventConsumer'
                    CommandLine = $cmd
                    FilePath = $meta.FilePath
                    IsSigned = $meta.IsSigned
                    Publisher = $meta.Publisher
                    Sha256 = $meta.Sha256
                })
            }

            # 5. Startup Folders
            $startupDirs = @(
                [Environment]::GetFolderPath('Startup'),
                [Environment]::GetFolderPath('CommonStartup')
            ) | Where-Object { $_ -and (Test-Path $_) }
            foreach ($dir in $startupDirs) {
                Get-ChildItem -LiteralPath $dir -File | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
                    $meta = Get-FileMeta $_.FullName
                    $results.Add([PSCustomObject]@{
                        Category = 'StartupFolder'
                        Name = $_.Name
                        Location = $dir
                        CommandLine = $_.FullName
                        FilePath = $_.FullName
                        IsSigned = $meta.IsSigned
                        Publisher = $meta.Publisher
                        Sha256 = $meta.Sha256
                    })
                }
            }

            # 6. Winlogon Shell & Userinit
            $wlPath = 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
            if (Test-Path $wlPath) {
                $wl = Get-ItemProperty -Path $wlPath
                foreach ($keyName in @('Shell', 'Userinit')) {
                    if ($wl.$keyName) {
                        $val = [string]$wl.$keyName
                        $meta = Get-FileMeta $val
                        $results.Add([PSCustomObject]@{
                            Category = 'Winlogon'
                            Name = $keyName
                            Location = $wlPath
                            CommandLine = $val
                            FilePath = $meta.FilePath
                            IsSigned = $meta.IsSigned
                            Publisher = $meta.Publisher
                            Sha256 = $meta.Sha256
                        })
                    }
                }
            }

            $results | ConvertTo-Json -Depth 4 -Compress
            """;

        var result = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(60), ct).ConfigureAwait(false);
        if (!result.Succeeded || string.IsNullOrWhiteSpace(result.StdOut))
        {
            return Array.Empty<FootholdItem>();
        }

        var items = ParseRawFootholds(result.StdOut);
        var analyzed = items
            .Select(item => _analyzer.Analyze(item, baselineIds))
            .OrderByDescending(i => i.RiskScore)
            .ThenBy(i => i.Category)
            .ThenBy(i => i.Name)
            .ToList();

        var suspiciousCount = analyzed.Count(i => i.RiskLevel >= RiskLevel.Medium);
        if (suspiciousCount > 0)
        {
            await _store.RecordAsync(new IncidentEvent
            {
                Module = "Persistent Footholds",
                Severity = analyzed.Max(i => i.RiskLevel),
                Title = $"Foothold scan flagged {suspiciousCount} suspicious persistence item(s)",
                Details = string.Join("; ", analyzed.Where(i => i.RiskLevel >= RiskLevel.Medium).Take(5).Select(i => $"{i.Name} ({i.RiskLevel})"))
            }, ct).ConfigureAwait(false);
        }

        return analyzed;
    }

    public async Task<OperationResult> RemediateAsync(FootholdItem item, CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
        {
            return OperationResult.Fail("Remediation is only available on Windows.");
        }

        if (item.Category == FootholdCategory.Winlogon)
        {
            return OperationResult.Fail("Winlogon keys require manual verification to avoid locking out Windows logon.");
        }

        // Back up metadata to quarantine folder before modifying anything.
        var quarantineDir = Path.Combine(_store.DataDirectory, "Quarantine");
        Directory.CreateDirectory(quarantineDir);
        var backupFile = Path.Combine(quarantineDir, $"foothold_{item.Id}_{DateTime.UtcNow:yyyyMMddHHmmss}.json");
        await File.WriteAllTextAsync(backupFile, JsonSerializer.Serialize(item, new JsonSerializerOptions { WriteIndented = true }), ct).ConfigureAwait(false);

        string psScript = item.Category switch
        {
            FootholdCategory.RegistryRun =>
                $"Remove-ItemProperty -Path '{EscapePs(item.Location)}' -Name '{EscapePs(item.Name)}' -ErrorAction Stop",
            FootholdCategory.ScheduledTask =>
                $"Disable-ScheduledTask -TaskName '{EscapePs(item.Name)}' -TaskPath '{EscapePs(item.Location)}' -ErrorAction Stop",
            FootholdCategory.WindowsService =>
                $"Stop-Service -Name '{EscapePs(item.Name)}' -Force -ErrorAction SilentlyContinue; Set-Service -Name '{EscapePs(item.Name)}' -StartupType Disabled -ErrorAction Stop",
            FootholdCategory.WmiSubscription =>
                $"Get-CimInstance -Namespace root\\subscription -ClassName CommandLineEventConsumer | Where-Object {{ $_.Name -eq '{EscapePs(item.Name)}' }} | Remove-CimInstance -ErrorAction Stop",
            FootholdCategory.StartupFolder =>
                $"Move-Item -LiteralPath '{EscapePs(item.FilePath)}' -Destination '{EscapePs(Path.Combine(quarantineDir, Path.GetFileName(item.FilePath) + ".quarantined"))}' -Force -ErrorAction Stop",
            _ => string.Empty
        };

        if (string.IsNullOrWhiteSpace(psScript))
        {
            return OperationResult.Fail($"Unsupported remediation category: {item.Category}");
        }

        var shellResult = await _shell.RunPowerShellAsync(psScript, TimeSpan.FromSeconds(20), ct).ConfigureAwait(false);
        if (!shellResult.Succeeded)
        {
            var needsAdmin = shellResult.StdErr.Contains("Access", StringComparison.OrdinalIgnoreCase) ||
                             shellResult.StdErr.Contains("denied", StringComparison.OrdinalIgnoreCase) ||
                             !_shell.IsElevated;
            return OperationResult.Fail(
                $"Failed to remediate '{item.Name}': {shellResult.StdErr.Trim()}",
                requiresElevation: needsAdmin);
        }

        item.IsRemediated = true;
        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Persistent Footholds",
            Severity = RiskLevel.Low,
            Title = $"Remediated foothold '{item.Name}' ({item.CategoryDisplay})",
            Details = $"Backup saved to {backupFile}. Command: {item.CommandLine}",
            Resolved = true
        }, ct).ConfigureAwait(false);

        return OperationResult.Ok($"Successfully neutralized '{item.Name}'. Backup saved to Quarantine.");
    }

    public static List<FootholdItem> ParseRawFootholds(string json)
    {
        var list = new List<FootholdItem>();
        var trimmed = json.Trim();
        if (string.IsNullOrEmpty(trimmed))
            return list;

        try
        {
            if (trimmed.StartsWith('['))
            {
                var dtos = JsonSerializer.Deserialize<List<RawFootholdDto>>(trimmed, JsonOptions);
                if (dtos is not null)
                    list.AddRange(dtos.Select(ToModel));
            }
            else if (trimmed.StartsWith('{'))
            {
                var dto = JsonSerializer.Deserialize<RawFootholdDto>(trimmed, JsonOptions);
                if (dto is not null)
                    list.Add(ToModel(dto));
            }
        }
        catch
        {
            // Ignore malformed JSON segments gracefully.
        }

        return list;
    }

    private static FootholdItem ToModel(RawFootholdDto dto)
    {
        _ = Enum.TryParse<FootholdCategory>(dto.Category, ignoreCase: true, out var cat);
        return new FootholdItem
        {
            Category = cat,
            Name = dto.Name ?? "Unnamed",
            Location = dto.Location ?? string.Empty,
            CommandLine = dto.CommandLine ?? string.Empty,
            FilePath = dto.FilePath ?? string.Empty,
            IsSigned = dto.IsSigned,
            Publisher = string.IsNullOrWhiteSpace(dto.Publisher) ? "Unknown" : dto.Publisher,
            Sha256 = dto.Sha256 ?? string.Empty
        };
    }

    private static string EscapePs(string input) => input.Replace("'", "''");

    private sealed class RawFootholdDto
    {
        public string? Category { get; set; }
        public string? Name { get; set; }
        public string? Location { get; set; }
        public string? CommandLine { get; set; }
        public string? FilePath { get; set; }
        public bool IsSigned { get; set; }
        public string? Publisher { get; set; }
        public string? Sha256 { get; set; }
    }
}
