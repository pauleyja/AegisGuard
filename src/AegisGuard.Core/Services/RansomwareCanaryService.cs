using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AegisGuard.Core.Abstractions;
using AegisGuard.Core.Models;

namespace AegisGuard.Core.Services;

/// <summary>
/// Real-time Ransomware Canary Trap engine.
/// Deploys hidden decoy files with verified SHA-256 hashes and monitors them in real time
/// via FileSystemWatcher. Any unauthorized modification, encryption, rename, or deletion
/// immediately raises a Critical alert and captures suspect running processes.
/// </summary>
public sealed class RansomwareCanaryService : IRansomwareCanaryService
{
    private readonly IShellRunner _shell;
    private readonly IIncidentStore _store;
    private readonly object _sync = new();
    private readonly List<CanaryFile> _canaries = new();
    private readonly List<CanaryAlert> _alerts = new();
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly Dictionary<string, DateTime> _debounce = new(StringComparer.OrdinalIgnoreCase);

    private static readonly (string FileName, string DirectoryLabel, string DecoyBody)[] DefaultCanarySpecs =
    [
        (".aegis_canary_tax_return_2026.docx", "Documents", "AEGISGUARD RANSOMWARE CANARY DECOY - DO NOT MODIFY OR DELETE\nDocumentRef=AG-DOC-2026-TAX\n"),
        (".aegis_canary_financial_ledger.xlsx", "Desktop", "AEGISGUARD RANSOMWARE CANARY DECOY - DO NOT MODIFY OR DELETE\nDocumentRef=AG-DSK-2026-FIN\n"),
        (".aegis_canary_family_archive.txt", "Pictures", "AEGISGUARD RANSOMWARE CANARY DECOY - DO NOT MODIFY OR DELETE\nDocumentRef=AG-PIC-2026-ARC\n"),
        (".aegis_canary_backup_keys.pdf", "Downloads", "AEGISGUARD RANSOMWARE CANARY DECOY - DO NOT MODIFY OR DELETE\nDocumentRef=AG-DL-2026-KEY\n")
    ];

    public bool IsMonitoring { get; private set; }
    public bool IsNetworkIsolated { get; private set; }

    public event EventHandler<CanaryAlert>? AlertRaised;
    public event EventHandler? StatusChanged;

    public RansomwareCanaryService(IShellRunner shell, IIncidentStore store)
    {
        _shell = shell;
        _store = store;
        LoadPersistedCanaries();
    }

    public IReadOnlyList<CanaryFile> GetCanaries()
    {
        lock (_sync)
        {
            return _canaries.ToList();
        }
    }

    public IReadOnlyList<CanaryAlert> GetAlerts()
    {
        lock (_sync)
        {
            return _alerts.OrderByDescending(a => a.TimestampUtc).ToList();
        }
    }

    public async Task<IReadOnlyList<CanaryFile>> DeployCanariesAsync(
        IEnumerable<string>? targetDirectories = null,
        CancellationToken ct = default)
    {
        StopMonitoring();

        var resolvedTargets = new List<(string Dir, string Label, string FileName, string Body)>();

        if (targetDirectories is not null)
        {
            var idx = 0;
            foreach (var dir in targetDirectories.Where(d => !string.IsNullOrWhiteSpace(d)))
            {
                var spec = DefaultCanarySpecs[idx % DefaultCanarySpecs.Length];
                resolvedTargets.Add((dir, Path.GetFileName(dir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)) is { Length: > 0 } l ? l : $"Folder {idx + 1}", spec.FileName, spec.DecoyBody));
                idx++;
            }
        }
        else
        {
            var specialMap = new (Environment.SpecialFolder Folder, int SpecIdx)[]
            {
                (Environment.SpecialFolder.MyDocuments, 0),
                (Environment.SpecialFolder.DesktopDirectory, 1),
                (Environment.SpecialFolder.MyPictures, 2)
            };

            foreach (var (folder, specIdx) in specialMap)
            {
                var path = Environment.GetFolderPath(folder);
                if (!string.IsNullOrWhiteSpace(path) && Directory.Exists(path))
                {
                    var spec = DefaultCanarySpecs[specIdx];
                    resolvedTargets.Add((path, spec.DirectoryLabel, spec.FileName, spec.DecoyBody));
                }
            }

            // Downloads directory fallback
            var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var downloads = Path.Combine(userProfile, "Downloads");
            if (Directory.Exists(downloads))
            {
                var spec = DefaultCanarySpecs[3];
                resolvedTargets.Add((downloads, spec.DirectoryLabel, spec.FileName, spec.DecoyBody));
            }

            // Fallback to local app data canary vault if none of the standard folders exist (e.g., headless CI)
            if (resolvedTargets.Count == 0)
            {
                var fallbackDir = Path.Combine(_store.DataDirectory, "CanaryVault");
                Directory.CreateDirectory(fallbackDir);
                var spec = DefaultCanarySpecs[0];
                resolvedTargets.Add((fallbackDir, "CanaryVault", spec.FileName, spec.DecoyBody));
            }
        }

        var deployed = new List<CanaryFile>();
        foreach (var (dir, label, fileName, body) in resolvedTargets)
        {
            ct.ThrowIfCancellationRequested();
            Directory.CreateDirectory(dir);
            var filePath = Path.Combine(dir, fileName);

            // Reset hidden attribute if replacing an existing file
            if (File.Exists(filePath))
            {
                try { File.SetAttributes(filePath, FileAttributes.Normal); } catch { }
            }

            var content = $"{body}CanaryId={Guid.NewGuid():N}\nDeployedUtc={DateTime.UtcNow:O}\n{new string('#', 256)}\n";
            var bytes = Encoding.UTF8.GetBytes(content);
            await File.WriteAllBytesAsync(filePath, bytes, ct).ConfigureAwait(false);

            if (_shell.IsWindows)
            {
                try
                {
                    File.SetAttributes(filePath, FileAttributes.Hidden);
                }
                catch
                {
                    // Ignore if filesystem doesn't allow setting Hidden attribute.
                }
            }

            var hash = ComputeSha256(bytes);
            deployed.Add(new CanaryFile
            {
                FilePath = filePath,
                DirectoryLabel = label,
                ExpectedSha256 = hash,
                CurrentSha256 = hash,
                SizeBytes = bytes.Length,
                CreatedUtc = DateTime.UtcNow,
                LastVerifiedUtc = DateTime.UtcNow,
                Status = CanaryStatus.Armed
            });
        }

        lock (_sync)
        {
            _canaries.Clear();
            _canaries.AddRange(deployed);
        }

        SavePersistedCanaries();
        StartMonitoring();

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Ransomware Canaries",
            Severity = RiskLevel.Clean,
            Title = $"Deployed and armed {deployed.Count} ransomware canary trap(s)",
            Details = string.Join(", ", deployed.Select(c => c.DirectoryLabel)),
            Resolved = true
        }, ct).ConfigureAwait(false);

        StatusChanged?.Invoke(this, EventArgs.Empty);
        return deployed;
    }

    public async Task<IReadOnlyList<CanaryFile>> VerifyIntegrityAsync(CancellationToken ct = default)
    {
        List<CanaryFile> snapshot;
        lock (_sync)
        {
            snapshot = _canaries.ToList();
        }

        foreach (var canary in snapshot)
        {
            ct.ThrowIfCancellationRequested();
            canary.LastVerifiedUtc = DateTime.UtcNow;

            if (!File.Exists(canary.FilePath))
            {
                canary.Status = CanaryStatus.Missing;
                canary.CurrentSha256 = string.Empty;
                await RaiseAlertAsync(canary, "Deleted/Missing", "Canary file is missing — possible ransomware deletion or encryption rename.", ct).ConfigureAwait(false);
                continue;
            }

            try
            {
                var bytes = await File.ReadAllBytesAsync(canary.FilePath, ct).ConfigureAwait(false);
                var currentHash = ComputeSha256(bytes);
                canary.CurrentSha256 = currentHash;

                if (!string.Equals(currentHash, canary.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                {
                    canary.Status = CanaryStatus.Compromised;
                    await RaiseAlertAsync(canary, "Modified/Encrypted", "Canary SHA-256 hash mismatch detected — possible active ransomware encryption!", ct).ConfigureAwait(false);
                }
                else
                {
                    canary.Status = IsMonitoring ? CanaryStatus.Armed : CanaryStatus.Disarmed;
                }
            }
            catch (Exception ex)
            {
                canary.Status = CanaryStatus.Compromised;
                await RaiseAlertAsync(canary, "ReadError", $"Unable to read canary file ({ex.Message}).", ct).ConfigureAwait(false);
            }
        }

        SavePersistedCanaries();
        StatusChanged?.Invoke(this, EventArgs.Empty);
        return snapshot;
    }

    public void StartMonitoring()
    {
        lock (_sync)
        {
            DisposeWatchersUnsafe();

            var groupedByDir = _canaries
                .Where(c => !string.IsNullOrWhiteSpace(c.FilePath))
                .GroupBy(c => Path.GetDirectoryName(c.FilePath)!, StringComparer.OrdinalIgnoreCase);

            foreach (var group in groupedByDir)
            {
                if (!Directory.Exists(group.Key))
                    continue;

                var watcher = new FileSystemWatcher(group.Key)
                {
                    IncludeSubdirectories = false,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size | NotifyFilters.Security
                };

                watcher.Changed += OnFileChanged;
                watcher.Deleted += OnFileDeleted;
                watcher.Renamed += OnFileRenamed;
                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
            }

            IsMonitoring = _watchers.Count > 0;
            foreach (var canary in _canaries.Where(c => c.Status == CanaryStatus.Disarmed))
            {
                canary.Status = CanaryStatus.Armed;
            }
        }

        StatusChanged?.Invoke(this, EventArgs.Empty);
    }

    public void StopMonitoring()
    {
        lock (_sync)
        {
            DisposeWatchersUnsafe();
            IsMonitoring = false;
            foreach (var canary in _canaries.Where(c => c.Status == CanaryStatus.Armed))
            {
                canary.Status = CanaryStatus.Disarmed;
            }
        }

        StatusChanged?.Invoke(this, EventArgs.Empty);
    }

    public async Task<CanaryAlert?> SimulateCanaryTripAsync(CancellationToken ct = default)
    {
        CanaryFile? target;
        lock (_sync)
        {
            target = _canaries.FirstOrDefault();
        }

        if (target is null)
        {
            var deployed = await DeployCanariesAsync(ct: ct).ConfigureAwait(false);
            target = deployed.FirstOrDefault();
            if (target is null)
                return null;
        }

        target.Status = CanaryStatus.Compromised;
        var alert = await RaiseAlertAsync(
            target,
            "Simulated Ransomware Trip",
            $"Test alarm triggered on {Path.GetFileName(target.FilePath)} to verify AegisGuard canary response pipeline.",
            ct).ConfigureAwait(false);

        StatusChanged?.Invoke(this, EventArgs.Empty);
        return alert;
    }

    public async Task<OperationResult> ToggleNetworkIsolationAsync(bool isolate, CancellationToken ct = default)
    {
        if (!_shell.IsWindows)
        {
            IsNetworkIsolated = isolate;
            StatusChanged?.Invoke(this, EventArgs.Empty);
            return OperationResult.Fail("Windows Firewall network isolation requires Windows 10/11.");
        }

        var action = isolate ? "Block" : "Allow";
        var script = $"Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultOutboundAction {action} -ErrorAction Stop";
        var result = await _shell.RunPowerShellAsync(script, TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
        if (!result.Succeeded)
        {
            return OperationResult.Fail(
                $"Failed to {(isolate ? "enable" : "disable")} host network isolation: {result.StdErr.Trim()}",
                requiresElevation: !_shell.IsElevated);
        }

        IsNetworkIsolated = isolate;
        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Ransomware Canaries",
            Severity = isolate ? RiskLevel.High : RiskLevel.Low,
            Title = isolate ? "Host network isolation ENGAGED" : "Host network isolation RELEASED",
            Details = $"Windows Firewall default outbound policy set to {action}.",
            Resolved = !isolate
        }, ct).ConfigureAwait(false);

        StatusChanged?.Invoke(this, EventArgs.Empty);
        return OperationResult.Ok(isolate
            ? "Emergency Host Isolation enabled (all outbound traffic blocked via Windows Firewall)."
            : "Host network isolation disabled (normal outbound connectivity restored).");
    }

    public void AcknowledgeAllAlerts()
    {
        lock (_sync)
        {
            foreach (var alert in _alerts)
            {
                alert.Acknowledged = true;
            }
        }

        StatusChanged?.Invoke(this, EventArgs.Empty);
    }

    private void OnFileChanged(object sender, FileSystemEventArgs e)
    {
        try
        {
            var canary = FindCanary(e.FullPath);
            if (canary is null || IsDebounced(e.FullPath))
                return;

            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(120).ConfigureAwait(false);
                    if (!File.Exists(canary.FilePath))
                        return;

                    var bytes = await File.ReadAllBytesAsync(canary.FilePath).ConfigureAwait(false);
                    var currentHash = ComputeSha256(bytes);
                    if (string.Equals(currentHash, canary.ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                        return;

                    canary.CurrentSha256 = currentHash;
                    canary.Status = CanaryStatus.Compromised;
                    await RaiseAlertAsync(
                        canary,
                        "Modified/Encrypted",
                        $"Real-time canary trip! '{Path.GetFileName(canary.FilePath)}' was modified outside ReconDefender.").ConfigureAwait(false);
                    StatusChanged?.Invoke(this, EventArgs.Empty);
                }
                catch
                {
                    try
                    {
                        canary.Status = CanaryStatus.Compromised;
                        await RaiseAlertAsync(
                            canary,
                            "Locked/Modified",
                            $"Real-time canary trip! '{Path.GetFileName(canary.FilePath)}' was modified and locked.").ConfigureAwait(false);
                        StatusChanged?.Invoke(this, EventArgs.Empty);
                    }
                    catch { }
                }
            });
        }
        catch { }
    }

    private void OnFileDeleted(object sender, FileSystemEventArgs e)
    {
        try
        {
            var canary = FindCanary(e.FullPath);
            if (canary is null || IsDebounced(e.FullPath))
                return;

            canary.Status = CanaryStatus.Missing;
            canary.CurrentSha256 = string.Empty;
            _ = Task.Run(async () =>
            {
                try
                {
                    await RaiseAlertAsync(
                        canary,
                        "Deleted",
                        $"Real-time canary trip! '{Path.GetFileName(canary.FilePath)}' was deleted.").ConfigureAwait(false);
                    StatusChanged?.Invoke(this, EventArgs.Empty);
                }
                catch { }
            });
        }
        catch { }
    }

    private void OnFileRenamed(object sender, RenamedEventArgs e)
    {
        try
        {
            var canary = FindCanary(e.OldFullPath);
            if (canary is null || IsDebounced(e.OldFullPath))
                return;

            canary.Status = CanaryStatus.Compromised;
            _ = Task.Run(async () =>
            {
                try
                {
                    await RaiseAlertAsync(
                        canary,
                        "Renamed",
                        $"Real-time canary trip! '{Path.GetFileName(e.OldFullPath)}' was renamed to '{Path.GetFileName(e.FullPath)}' (typical ransomware extension append).").ConfigureAwait(false);
                    StatusChanged?.Invoke(this, EventArgs.Empty);
                }
                catch { }
            });
        }
        catch { }
    }

    private async Task<CanaryAlert> RaiseAlertAsync(
        CanaryFile canary,
        string changeType,
        string description,
        CancellationToken ct = default)
    {
        var suspects = CaptureSuspectProcesses();
        var alert = new CanaryAlert
        {
            TimestampUtc = DateTime.UtcNow,
            FilePath = canary.FilePath,
            ChangeType = changeType,
            Description = description,
            SuspectedProcesses = suspects,
            Severity = RiskLevel.Critical
        };

        lock (_sync)
        {
            _alerts.Insert(0, alert);
            if (_alerts.Count > 100)
                _alerts.RemoveRange(100, _alerts.Count - 100);
        }

        await _store.RecordAsync(new IncidentEvent
        {
            Module = "Ransomware Canaries",
            Severity = RiskLevel.Critical,
            Title = $"CANARY TRIPPED ({changeType}): {Path.GetFileName(canary.FilePath)}",
            Details = $"{description} Suspects: {alert.SuspectsSummary}"
        }, ct).ConfigureAwait(false);

        AlertRaised?.Invoke(this, alert);
        return alert;
    }

    private static List<string> CaptureSuspectProcesses()
    {
        var suspects = new List<string>();
        try
        {
            var currentPid = Environment.ProcessId;
            var recentThreshold = DateTime.Now.AddMinutes(-15);
            foreach (var proc in Process.GetProcesses())
            {
                try
                {
                    if (proc.Id == currentPid || proc.Id <= 4)
                        continue;

                    if (proc.StartTime >= recentThreshold)
                    {
                        suspects.Add($"{proc.ProcessName} (PID {proc.Id})");
                    }
                }
                catch
                {
                    // System/protected processes deny StartTime access; skip cleanly.
                }
                finally
                {
                    proc.Dispose();
                }

                if (suspects.Count >= 8)
                    break;
            }
        }
        catch
        {
            // Best-effort process capture.
        }

        return suspects;
    }

    private CanaryFile? FindCanary(string fullPath)
    {
        lock (_sync)
        {
            return _canaries.FirstOrDefault(c =>
                string.Equals(c.FilePath, fullPath, StringComparison.OrdinalIgnoreCase));
        }
    }

    private bool IsDebounced(string path)
    {
        lock (_sync)
        {
            var now = DateTime.UtcNow;
            if (_debounce.TryGetValue(path, out var last) && (now - last).TotalMilliseconds < 400)
            {
                return true;
            }

            _debounce[path] = now;
            return false;
        }
    }

    private string CanaryStatePath => Path.Combine(_store.DataDirectory, "canaries.json");

    private void LoadPersistedCanaries()
    {
        try
        {
            if (!File.Exists(CanaryStatePath))
                return;

            var json = File.ReadAllText(CanaryStatePath);
            var loaded = JsonSerializer.Deserialize<List<CanaryFile>>(json);
            if (loaded is { Count: > 0 })
            {
                lock (_sync)
                {
                    _canaries.Clear();
                    _canaries.AddRange(loaded);
                }
            }
        }
        catch
        {
            // Ignore corrupted local cache.
        }
    }

    private void SavePersistedCanaries()
    {
        try
        {
            Directory.CreateDirectory(_store.DataDirectory);
            List<CanaryFile> snapshot;
            lock (_sync)
            {
                snapshot = _canaries.ToList();
            }

            var json = JsonSerializer.Serialize(snapshot, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(CanaryStatePath, json);
        }
        catch
        {
            // Ignore write errors.
        }
    }

    private void DisposeWatchersUnsafe()
    {
        foreach (var watcher in _watchers)
        {
            try
            {
                watcher.EnableRaisingEvents = false;
                watcher.Dispose();
            }
            catch
            {
            }
        }

        _watchers.Clear();
    }

    private static string ComputeSha256(byte[] bytes) =>
        Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

    public void Dispose()
    {
        StopMonitoring();
    }
}
