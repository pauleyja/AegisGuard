using System.Security.Cryptography;
using System.Text.Json;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// System Tune-Up, Junk &amp; Browser Cache Cleaner, Startup Speed Manager,
/// Disk Health Monitor, and 3-Pass Secure File Shredder.
/// </summary>
public sealed class SystemTuneUpService : ISystemTuneUpService
{
    private readonly IShellRunner _shell;
    private readonly IIncidentStore _store;

    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    public SystemTuneUpService(IShellRunner shell, IIncidentStore store)
    {
        _shell = shell;
        _store = store;
    }

    public Task<IReadOnlyList<CleanupCategory>> AnalyzeJunkAsync(CancellationToken ct = default)
    {
        return Task.Run<IReadOnlyList<CleanupCategory>>(() =>
        {
            var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

            var specs = new List<(string Id, string Name, string Desc, List<string> Paths)>
            {
                ("user-temp", "User Temporary Files", "Temporary installer leftovers and scratch files in %TEMP%.",
                    [Path.GetTempPath()]),
                ("edge-cache", "Microsoft Edge Cache", "Cached web assets and temporary browser media.",
                    [Path.Combine(localAppData, "Microsoft", "Edge", "User Data", "Default", "Cache", "Cache_Data")]),
                ("chrome-cache", "Google Chrome Cache", "Temporary Chromium browser cache files.",
                    [Path.Combine(localAppData, "Google", "Chrome", "User Data", "Default", "Cache", "Cache_Data")]),
                ("crash-dumps", "Application Crash Dumps", "Old diagnostic minidumps and Windows Error Reporting archives.",
                    [Path.Combine(localAppData, "CrashDumps"), Path.Combine(localAppData, "Microsoft", "Windows", "WER")])
            };

            if (!string.IsNullOrWhiteSpace(winDir))
            {
                specs.Add(("win-temp", "Windows System Temp", "System-level temporary files in Windows\\Temp.",
                    [Path.Combine(winDir, "Temp")]));
            }

            var categories = new List<CleanupCategory>();
            foreach (var (id, name, desc, paths) in specs)
            {
                ct.ThrowIfCancellationRequested();
                var (count, bytes) = MeasureDirectories(paths, ct);
                categories.Add(new CleanupCategory
                {
                    Id = id,
                    Name = name,
                    Description = desc,
                    FileCount = count,
                    SizeBytes = bytes,
                    TargetPaths = paths,
                    IsSelected = true
                });
            }

            return categories;
        }, ct);
    }

    public async Task<CleanupResult> CleanJunkAsync(IEnumerable<CleanupCategory> categories, CancellationToken ct = default)
    {
        var result = await Task.Run(() =>
        {
            var cleanup = new CleanupResult();
            var cutoff = DateTime.UtcNow.AddMinutes(-15); // Avoid deleting freshly written active temp files

            foreach (var cat in categories.Where(c => c.IsSelected))
            {
                foreach (var dir in cat.TargetPaths.Where(Directory.Exists))
                {
                    IEnumerable<string> files;
                    try
                    {
                        files = Directory.EnumerateFiles(dir, "*", new EnumerationOptions
                        {
                            RecurseSubdirectories = true,
                            IgnoreInaccessible = true,
                            AttributesToSkip = FileAttributes.ReparsePoint
                        });
                    }
                    catch
                    {
                        continue;
                    }

                    foreach (var file in files)
                    {
                        ct.ThrowIfCancellationRequested();
                        try
                        {
                            var fi = new FileInfo(file);
                            if (fi.LastWriteTimeUtc > cutoff)
                            {
                                cleanup.SkippedLockedFiles++;
                                continue;
                            }

                            var size = fi.Length;
                            fi.IsReadOnly = false;
                            fi.Delete();
                            cleanup.FilesDeleted++;
                            cleanup.BytesFreed += size;
                        }
                        catch
                        {
                            cleanup.SkippedLockedFiles++;
                        }
                    }
                }
            }

            cleanup.Summary = $"Freed {CleanupCategory.FormatBytes(cleanup.BytesFreed)} across {cleanup.FilesDeleted} temporary/cache file(s) ({cleanup.SkippedLockedFiles} active file(s) safely skipped).";
            return cleanup;
        }, ct).ConfigureAwait(false);

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "System Tune-Up",
            Severity = RiskLevel.Clean,
            Title = $"Junk Cleanup freed {CleanupCategory.FormatBytes(result.BytesFreed)}",
            Details = result.Summary,
            Resolved = true
        }, ct).ConfigureAwait(false);

        return result;
    }

    public async Task<IReadOnlyList<StartupAppItem>> GetStartupItemsAsync(CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return Array.Empty<StartupAppItem>();

        const string script = """
            $ErrorActionPreference = 'SilentlyContinue'
            $items = New-Object System.Collections.Generic.List[object]

            $activeKeys = @(
                'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
                'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
            )
            foreach ($k in $activeKeys) {
                if (Test-Path $k) {
                    $props = Get-ItemProperty -Path $k
                    foreach ($p in $props.PSObject.Properties) {
                        if ($p.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                        $items.Add([PSCustomObject]@{
                            Name = $p.Name
                            Command = [string]$p.Value
                            Location = $k
                            Impact = if ($k -like 'HKLM:*') { 'High' } else { 'Medium' }
                            IsEnabled = $true
                        })
                    }
                }
            }

            $disabledKey = 'HKCU:\Software\AegisGuard\DisabledStartup'
            if (Test-Path $disabledKey) {
                $props = Get-ItemProperty -Path $disabledKey
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -in @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider')) { continue }
                    $items.Add([PSCustomObject]@{
                        Name = $p.Name
                        Command = [string]$p.Value
                        Location = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
                        Impact = 'Paused'
                        IsEnabled = $false
                    })
                }
            }

            @($items) | ConvertTo-Json -Compress
            """;

        var res = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
        if (!res.Succeeded || string.IsNullOrWhiteSpace(res.StdOut))
            return Array.Empty<StartupAppItem>();

        var trimmed = res.StdOut.Trim();
        try
        {
            if (trimmed.StartsWith('['))
                return JsonSerializer.Deserialize<List<StartupAppItem>>(trimmed, JsonOptions) ?? new List<StartupAppItem>();
            if (trimmed.StartsWith('{'))
            {
                var single = JsonSerializer.Deserialize<StartupAppItem>(trimmed, JsonOptions);
                return single is not null ? [single] : new List<StartupAppItem>();
            }
        }
        catch { }

        return Array.Empty<StartupAppItem>();
    }

    public async Task<OperationResult> SetStartupItemEnabledAsync(StartupAppItem item, bool enable, CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
            return OperationResult.Fail("Startup Manager requires Windows 10/11.");

        var safeName = item.Name.Replace("'", "''");
        var safeCmd = item.Command.Replace("'", "''");
        var safeLoc = item.Location.Replace("'", "''");

        string script = enable
            ? $$"""
                $ErrorActionPreference = 'Stop'
                Set-ItemProperty -Path '{{safeLoc}}' -Name '{{safeName}}' -Value '{{safeCmd}}'
                Remove-ItemProperty -Path 'HKCU:\Software\AegisGuard\DisabledStartup' -Name '{{safeName}}' -ErrorAction SilentlyContinue
                """
            : $$"""
                $ErrorActionPreference = 'Stop'
                New-Item -Path 'HKCU:\Software\AegisGuard\DisabledStartup' -Force | Out-Null
                Set-ItemProperty -Path 'HKCU:\Software\AegisGuard\DisabledStartup' -Name '{{safeName}}' -Value '{{safeCmd}}'
                Remove-ItemProperty -Path '{{safeLoc}}' -Name '{{safeName}}'
                """;

        var res = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
        if (!res.Succeeded)
        {
            return OperationResult.Fail(
                $"Failed to {(enable ? "enable" : "disable")} startup item '{item.Name}': {res.StdErr.Trim()}",
                requiresElevation: !_shell.IsElevated);
        }

        return OperationResult.Ok($"Startup item '{item.Name}' is now {(enable ? "enabled" : "disabled (reversible)")}.");
    }

    public IReadOnlyList<DriveHealthInfo> GetDriveHealth()
    {
        var drives = new List<DriveHealthInfo>();
        try
        {
            foreach (var d in DriveInfo.GetDrives().Where(d => d.IsReady && d.DriveType == DriveType.Fixed))
            {
                drives.Add(new DriveHealthInfo
                {
                    DriveName = d.Name,
                    Label = string.IsNullOrWhiteSpace(d.VolumeLabel) ? "Local Disk" : d.VolumeLabel,
                    TotalBytes = d.TotalSize,
                    FreeBytes = d.AvailableFreeSpace
                });
            }
        }
        catch { }

        return drives;
    }

    public async Task<OperationResult> ShredFileAsync(string filePath, int passes = 3, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return OperationResult.Fail("Target file does not exist.");

        try
        {
            var fullPath = Path.GetFullPath(filePath);
            var fileName = Path.GetFileName(fullPath);
            File.SetAttributes(fullPath, FileAttributes.Normal);
            var length = new FileInfo(fullPath).Length;

            if (length > 0)
            {
                var buffer = new byte[(int)Math.Min(65536, length)];
                await using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Write, FileShare.None);

                for (var pass = 0; pass < Math.Max(1, passes); pass++)
                {
                    ct.ThrowIfCancellationRequested();
                    fs.Position = 0;
                    long remaining = length;
                    while (remaining > 0)
                    {
                        var chunk = (int)Math.Min(buffer.Length, remaining);
                        if (pass % 2 == 0)
                            RandomNumberGenerator.Fill(buffer.AsSpan(0, chunk));
                        else
                            Array.Clear(buffer, 0, chunk);

                        await fs.WriteAsync(buffer.AsMemory(0, chunk), ct).ConfigureAwait(false);
                        remaining -= chunk;
                    }
                    await fs.FlushAsync(ct).ConfigureAwait(false);
                }
            }

            // Randomize filename before deletion to obscure metadata recovery
            var dir = Path.GetDirectoryName(fullPath)!;
            var randomPath = Path.Combine(dir, $"{Guid.NewGuid():N}.tmp");
            File.Move(fullPath, randomPath);
            File.Delete(randomPath);

            await _store.RecordAsync(new IncidentEvent
            {
                Module = "Secure File Shredder",
                Severity = RiskLevel.Clean,
                Title = $"Securely shredded '{fileName}' ({passes}-pass overwrite)",
                Details = "Overwritten and permanently erased beyond standard recovery.",
                Resolved = true
            }, ct).ConfigureAwait(false);

            return OperationResult.Ok($"Securely shredded '{fileName}' with {passes}-pass cryptographic overwrite.");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"Shred failed: {ex.Message}");
        }
    }

    private static (int Count, long Bytes) MeasureDirectories(IEnumerable<string> paths, CancellationToken ct)
    {
        var count = 0;
        long total = 0;

        foreach (var dir in paths.Where(Directory.Exists))
        {
            try
            {
                foreach (var file in Directory.EnumerateFiles(dir, "*", new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = true,
                    AttributesToSkip = FileAttributes.ReparsePoint
                }))
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        total += new FileInfo(file).Length;
                        count++;
                    }
                    catch { }
                }
            }
            catch { }
        }

        return (count, total);
    }
}
