using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Text;
using Microsoft.Win32;
using PriexoUninstaller.Models;

namespace PriexoUninstaller.Services;

public sealed class ProgramInventoryService
{
    private const string UninstallKeyPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    private static readonly (RegistryHive Hive, RegistryView View)[] UninstallLocations =
    [
        (RegistryHive.LocalMachine, RegistryView.Registry64),
        (RegistryHive.LocalMachine, RegistryView.Registry32),
        (RegistryHive.CurrentUser, RegistryView.Registry64),
        (RegistryHive.CurrentUser, RegistryView.Registry32)
    ];

    public Task<List<InstalledProgram>> GetInstalledProgramsAsync(CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            var results = new List<InstalledProgram>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var (hive, view) in UninstallLocations)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                    using var uninstallKey = baseKey.OpenSubKey(UninstallKeyPath, writable: false);
                    if (uninstallKey is null) continue;

                    foreach (string subName in uninstallKey.GetSubKeyNames())
                    {
                        ct.ThrowIfCancellationRequested();
                        try
                        {
                            using var appKey = uninstallKey.OpenSubKey(subName, writable: false);
                            if (appKey is null) continue;

                            if (IsHiddenOrUpdateComponent(appKey)) continue;

                            string? displayName = (appKey.GetValue("DisplayName") as string)?.Trim();
                            if (string.IsNullOrWhiteSpace(displayName)) continue;

                            string? uninstall = (appKey.GetValue("UninstallString") as string)?.Trim();
                            string? quietUninstall = (appKey.GetValue("QuietUninstallString") as string)?.Trim();
                            if (string.IsNullOrWhiteSpace(uninstall) && string.IsNullOrWhiteSpace(quietUninstall))
                                continue;

                            string publisher = (appKey.GetValue("Publisher") as string)?.Trim() ?? string.Empty;
                            string version = (appKey.GetValue("DisplayVersion") as string)?.Trim() ?? string.Empty;

                            string dedupeKey = $"{displayName}|{version}|{publisher}";
                            if (!seen.Add(dedupeKey)) continue;

                            string displayIcon = (appKey.GetValue("DisplayIcon") as string)?.Trim() ?? string.Empty;
                            string installLoc = ResolveInstallRoot(
                                CleanDirectoryPath(appKey.GetValue("InstallLocation") as string),
                                displayIcon,
                                uninstall ?? string.Empty,
                                displayName);

                            long sizeBytes = 0;
                            object? rawSize = appKey.GetValue("EstimatedSize");
                            if (rawSize is int kb && kb > 0)
                                sizeBytes = (long)kb * 1024L;
                            else if (rawSize is long kbl && kbl > 0)
                                sizeBytes = kbl * 1024L;

                            DateTime? installDate = ParseInstallDate(appKey.GetValue("InstallDate") as string);
                            if (installDate is null && !string.IsNullOrEmpty(installLoc) && Directory.Exists(installLoc))
                            {
                                try { installDate = Directory.GetCreationTime(installLoc); } catch { }
                            }

                            string driveRoot = ResolveDriveRoot(installLoc, displayIcon, uninstall);

                            results.Add(new InstalledProgram
                            {
                                RegistryKeyName = subName,
                                RegistrySubKeyPath = $@"{UninstallKeyPath}\{subName}",
                                Hive = hive,
                                View = view,
                                DisplayName = displayName,
                                Publisher = publisher,
                                Version = version,
                                DisplayIcon = displayIcon,
                                InstallLocation = installLoc,
                                UninstallString = uninstall ?? string.Empty,
                                QuietUninstallString = quietUninstall ?? string.Empty,
                                EstimatedSizeBytes = sizeBytes,
                                InstallDate = installDate,
                                DriveRoot = driveRoot
                            });
                        }
                        catch
                        {
                        }
                    }
                }
                catch
                {
                }
            }

            results.Sort((a, b) => string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase));
            return results;
        }, ct);
    }

    public async Task PopulateMissingIconsAndSizesAsync(IReadOnlyList<InstalledProgram> programs, CancellationToken ct = default)
    {
        await Task.Run(() =>
        {
            Parallel.ForEach(programs, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = ct }, p =>
            {
                ct.ThrowIfCancellationRequested();
                var icon = IconExtractorService.GetProgramIcon(p.DisplayIcon, p.InstallLocation, p.UninstallString);
                if (icon is not null)
                    p.Icon = icon;
            });
        }, ct);
    }

    public List<string> CaptureInstalledExeNames(InstalledProgram program)
    {
        var exes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(program.InstallLocation) && Directory.Exists(program.InstallLocation))
        {
            try
            {
                foreach (string f in Directory.EnumerateFiles(program.InstallLocation, "*.exe", SearchOption.AllDirectories))
                {
                    string stem = Path.GetFileNameWithoutExtension(f);
                    if (stem.Length >= 4 && !stem.StartsWith("unins", StringComparison.OrdinalIgnoreCase))
                        exes.Add(stem);
                    if (exes.Count >= 20) break;
                }
            }
            catch
            {
            }
        }
        return exes.ToList();
    }

    public async Task<(bool Success, string Message)> RunUninstallerAsync(
        InstalledProgram program,
        bool preferQuiet,
        CancellationToken ct = default)
    {
        string rawCmd = preferQuiet && !string.IsNullOrWhiteSpace(program.QuietUninstallString)
            ? program.QuietUninstallString
            : program.UninstallString;

        if (string.IsNullOrWhiteSpace(rawCmd))
            rawCmd = program.QuietUninstallString;

        if (string.IsNullOrWhiteSpace(rawCmd))
            return (false, "No uninstall command found for this program.");

        var (fileName, arguments) = ParseCommand(rawCmd, program.RegistryKeyName, preferQuiet);
        if (string.IsNullOrWhiteSpace(fileName))
            return (false, $"Could not parse uninstall command: {rawCmd}");

        try
        {
            // Snapshot existing temp uninstaller PIDs so we can detect spawned Inno/NSIS child installers
            var preTempPids = GetTempUninstallerPids();

            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = true
            };

            Process? proc;
            try
            {
                proc = Process.Start(psi);
            }
            catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 740)
            {
                psi.Verb = "runas";
                proc = Process.Start(psi);
            }

            if (proc is null)
                return (false, "Uninstaller process could not be started.");

            await proc.WaitForExitAsync(ct);

            // Wait for any newly spawned child uninstaller (_iu*.tmp / Au_.exe) or process inside InstallLocation
            await Task.Delay(800, ct);
            await WaitForSpawnedUninstallerChildrenAsync(preTempPids, program.InstallLocation, ct);

            return (true, $"Uninstaller exited with code {proc.ExitCode}.");
        }
        catch (OperationCanceledException)
        {
            return (false, "Uninstall cancelled.");
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    public Task<List<LeftoverItem>> ScanLeftoversAsync(
        InstalledProgram program,
        IReadOnlyList<string>? preCapturedExeNames = null,
        CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            var leftovers = new List<LeftoverItem>();
            var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var matchTokens = BuildSafeMatchNames(program.DisplayName, program.Publisher);
            string installRoot = ResolveInstallRoot(
                program.InstallLocation,
                program.DisplayIcon,
                program.UninstallString,
                program.DisplayName);

            // ==================== 1. SERVICES (STOP & REMOVE FIRST) ====================
            ScanServiceLeftovers(installRoot, matchTokens, leftovers, seenPaths, ct);

            // ==================== 2. REGISTRY LEFTOVERS ====================
            // 2a. Residual Uninstall registry key across 64/32-bit views
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(program.Hive, program.View);
                using var existing = baseKey.OpenSubKey(program.RegistrySubKeyPath, writable: false);
                if (existing is not null)
                {
                    string hivePrefix = program.Hive == RegistryHive.LocalMachine ? "HKLM" : "HKCU";
                    string fullKey = $@"{hivePrefix}\{program.RegistrySubKeyPath}";
                    if (seenPaths.Add(fullKey))
                    {
                        leftovers.Add(new LeftoverItem
                        {
                            Kind = LeftoverKind.RegistryKey,
                            Category = "Uninstall Registry Entry",
                            Path = fullKey,
                            Hive = program.Hive,
                            View = program.View,
                            RegistrySubKey = program.RegistrySubKeyPath
                        });
                    }
                }
            }
            catch
            {
            }

            // 2b. HKCU & HKLM SOFTWARE\<App> and SOFTWARE\<Publisher>\<App> (64-bit & 32-bit WOW6432Node)
            if (matchTokens.Count > 0)
            {
                foreach (var (hive, view) in UninstallLocations)
                {
                    ScanSoftwareSubkeys(hive, view, program.Publisher, matchTokens, leftovers, seenPaths, ct);
                }
            }

            // 2c. Scheduled Tasks matching app or InstallLocation
            ScanScheduledTaskLeftovers(installRoot, matchTokens, leftovers, seenPaths, ct);

            // 2d. UFH\SHC, AppCompatFlags, MuiCache, FeatureUsage, Run/RunOnce, Installer\Folders
            ScanPathReferencedRegistryValues(installRoot, program.DisplayIcon, matchTokens, leftovers, seenPaths, ct);

            // 2e. Context menu shell handlers (*\shell, Directory\shell, Folder\shell)
            if (!string.IsNullOrWhiteSpace(installRoot))
            {
                ScanShellContextMenuHandlers(installRoot, leftovers, seenPaths, ct);
            }

            // ==================== 3. FILE & FOLDER LEFTOVERS ====================
            // 3a. InstallLocation root
            if (!string.IsNullOrWhiteSpace(installRoot) &&
                !SafetyGuard.IsProtectedPath(installRoot) &&
                Directory.Exists(installRoot))
            {
                string full = Path.GetFullPath(installRoot);
                if (seenPaths.Add(full))
                {
                    leftovers.Add(new LeftoverItem
                    {
                        Kind = LeftoverKind.Folder,
                        Category = "Install Directory",
                        Path = full,
                        SizeBytes = SafetyGuard.GetDirectorySizeSafe(full)
                    });
                }
            }

            // 3b. Program Files, Program Files (x86), Common Files, LocalAppData\Programs, AppData, LocalLow, ProgramData
            if (matchTokens.Count > 0)
            {
                string localLow = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                    "AppData",
                    "LocalLow");

                string[] searchRoots =
                [
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Common Files"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Common Files"),
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs"),
                    Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    localLow,
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
                ];

                foreach (string root in searchRoots)
                {
                    ct.ThrowIfCancellationRequested();
                    ScanMatchingAppFoldersInRoot(root, program.Publisher, matchTokens, leftovers, seenPaths);
                }
            }

            // 3c. Package Cache & Downloaded Installations (large installer payloads)
            ScanPackageCacheLeftovers(program.RegistryKeyName, matchTokens, leftovers, seenPaths, ct);

            // 3d. Windows\Prefetch (.pf files matching app executables)
            ScanPrefetchLeftovers(preCapturedExeNames, matchTokens, leftovers, seenPaths, ct);

            // 3e. Start Menu, Desktop, Quick Launch & Taskbar Pinned shortcuts (by name OR target in installRoot)
            ScanShortcutLeftovers(installRoot, program.Publisher, matchTokens, leftovers, seenPaths, ct);

            return leftovers;
        }, ct);
    }

    public Task<(int RemovedCount, long FreedBytes, int FailedCount)> CleanLeftoversAsync(
        IEnumerable<LeftoverItem> items,
        CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            int removed = 0;
            int failed = 0;
            long freed = 0;

            var selected = items.Where(x => x.IsSelected).ToList();

            // 1. Stop and remove leftover services first so locked service logs/EXEs release handles
            foreach (var svc in selected.Where(x => x.Kind == LeftoverKind.Service))
            {
                ct.ThrowIfCancellationRequested();
                if (TryStopAndRemoveService(svc))
                    removed++;
                else
                    failed++;
            }

            // 2. Remove files, folders, shortcuts, and registry entries
            foreach (var item in selected.Where(x => x.Kind != LeftoverKind.Service))
            {
                ct.ThrowIfCancellationRequested();
                bool ok = false;

                switch (item.Kind)
                {
                    case LeftoverKind.Folder:
                        ok = SafetyGuard.TryDeleteDirectorySafe(item.Path);
                        if (!ok && SafetyGuard.TryScheduleDeleteOnReboot(item.Path))
                            ok = true;
                        break;

                    case LeftoverKind.File:
                    case LeftoverKind.Shortcut:
                        ok = SafetyGuard.TryDeleteFileSafe(item.Path);
                        if (!ok && SafetyGuard.TryScheduleDeleteOnReboot(item.Path))
                            ok = true;
                        break;

                    case LeftoverKind.RegistryKey:
                        if (item.Hive.HasValue && !string.IsNullOrWhiteSpace(item.RegistrySubKey))
                            ok = TryDeleteRegistrySubKey(item.Hive.Value, item.View, item.RegistrySubKey);
                        break;

                    case LeftoverKind.RegistryValue:
                        if (item.Hive.HasValue &&
                            !string.IsNullOrWhiteSpace(item.RegistrySubKey) &&
                            !string.IsNullOrWhiteSpace(item.RegistryValueName))
                        {
                            ok = TryDeleteRegistryValue(item.Hive.Value, item.View, item.RegistrySubKey, item.RegistryValueName);
                        }
                        break;
                }

                if (ok)
                {
                    removed++;
                    freed += item.SizeBytes;
                }
                else
                {
                    failed++;
                }
            }

            return (removed, freed, failed);
        }, ct);
    }

    private static void ScanSoftwareSubkeys(
        RegistryHive hive,
        RegistryView view,
        string publisher,
        List<string> matchTokens,
        List<LeftoverItem> leftovers,
        HashSet<string> seenPaths,
        CancellationToken ct)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var swKey = baseKey.OpenSubKey("SOFTWARE", writable: false);
            if (swKey is null) return;

            string hivePrefix = hive == RegistryHive.LocalMachine ? "HKLM" : "HKCU";
            string viewTag = view == RegistryView.Registry32 ? "\\WOW6432Node" : string.Empty;

            foreach (string sub in swKey.GetSubKeyNames())
            {
                ct.ThrowIfCancellationRequested();
                if (IsProtectedVendorFolder(sub)) continue;

                if (matchTokens.Any(t => sub.Equals(t, StringComparison.OrdinalIgnoreCase)))
                {
                    string keyPath = $@"SOFTWARE\{sub}";
                    string display = $@"{hivePrefix}\SOFTWARE{viewTag}\{sub}";
                    if (seenPaths.Add(display))
                    {
                        leftovers.Add(new LeftoverItem
                        {
                            Kind = LeftoverKind.RegistryKey,
                            Category = "Software Registry Key",
                            Path = display,
                            Hive = hive,
                            View = view,
                            RegistrySubKey = keyPath
                        });
                    }
                }
                else if (!string.IsNullOrWhiteSpace(publisher) &&
                         MatchesPublisherName(sub, publisher))
                {
                    using var pubKey = swKey.OpenSubKey(sub, writable: false);
                    if (pubKey is null) continue;
                    foreach (string appSub in pubKey.GetSubKeyNames())
                    {
                        if (matchTokens.Any(t => appSub.Equals(t, StringComparison.OrdinalIgnoreCase)))
                        {
                            string keyPath = $@"SOFTWARE\{sub}\{appSub}";
                            string display = $@"{hivePrefix}\SOFTWARE{viewTag}\{sub}\{appSub}";
                            if (seenPaths.Add(display))
                            {
                                leftovers.Add(new LeftoverItem
                                {
                                    Kind = LeftoverKind.RegistryKey,
                                    Category = "Software Registry Key",
                                    Path = display,
                                    Hive = hive,
                                    View = view,
                                    RegistrySubKey = keyPath
                                });
                            }
                        }
                    }
                }
            }
        }
        catch
        {
        }
    }

    private static void ScanServiceLeftovers(
        string installRoot,
        List<string> matchTokens,
        List<LeftoverItem> leftovers,
        HashSet<string> seenPaths,
        CancellationToken ct)
    {
        const string servicesPath = @"SYSTEM\CurrentControlSet\Services";
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var servicesKey = baseKey.OpenSubKey(servicesPath, writable: false);
            if (servicesKey is null) return;

            foreach (string svcName in servicesKey.GetSubKeyNames())
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using var svcKey = servicesKey.OpenSubKey(svcName, writable: false);
                    if (svcKey is null) continue;
                    string? imagePath = svcKey.GetValue("ImagePath") as string;
                    string? displayName = svcKey.GetValue("DisplayName") as string;
                    if (string.IsNullOrWhiteSpace(imagePath)) continue;

                    string expandedImage = Environment.ExpandEnvironmentVariables(imagePath);
                    bool pathMatches = !string.IsNullOrWhiteSpace(installRoot) &&
                        expandedImage.Contains(installRoot, StringComparison.OrdinalIgnoreCase);

                    bool nameMatches = !string.IsNullOrWhiteSpace(displayName) &&
                        matchTokens.Any(t => t.Length >= 5 && displayName.Contains(t, StringComparison.OrdinalIgnoreCase)) &&
                        !File.Exists(IconExtractorService.ExtractExecutablePath(expandedImage));

                    if (pathMatches || nameMatches)
                    {
                        string display = $@"HKLM\{servicesPath}\{svcName}";
                        if (seenPaths.Add(display))
                        {
                            leftovers.Add(new LeftoverItem
                            {
                                Kind = LeftoverKind.Service,
                                Category = "Windows Service",
                                Path = $"{svcName} ({display})",
                                Hive = RegistryHive.LocalMachine,
                                View = RegistryView.Registry64,
                                RegistrySubKey = $@"{servicesPath}\{svcName}",
                                ServiceName = svcName
                            });
                        }
                    }
                }
                catch
                {
                }
            }
        }
        catch
        {
        }
    }

    private static void ScanScheduledTaskLeftovers(
        string installRoot,
        List<string> matchTokens,
        List<LeftoverItem> leftovers,
        HashSet<string> seenPaths,
        CancellationToken ct)
    {
        const string taskTreePath = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree";
        if (matchTokens.Count == 0 && string.IsNullOrWhiteSpace(installRoot)) return;

        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var treeKey = baseKey.OpenSubKey(taskTreePath, writable: false);
            if (treeKey is null) return;

            foreach (string sub in treeKey.GetSubKeyNames())
            {
                ct.ThrowIfCancellationRequested();
                if (sub.Equals("Microsoft", StringComparison.OrdinalIgnoreCase)) continue;
                if (matchTokens.Any(t => t.Length >= 5 && sub.Contains(t, StringComparison.OrdinalIgnoreCase)))
                {
                    string keyPath = $@"{taskTreePath}\{sub}";
                    string display = $@"HKLM\{keyPath}";
                    if (seenPaths.Add(display))
                    {
                        leftovers.Add(new LeftoverItem
                        {
                            Kind = LeftoverKind.RegistryKey,
                            Category = "Scheduled Task Entry",
                            Path = display,
                            Hive = RegistryHive.LocalMachine,
                            View = RegistryView.Registry64,
                            RegistrySubKey = keyPath
                        });
                    }
                }
            }
        }
        catch
        {
        }
    }

    private static void ScanPathReferencedRegistryValues(
        string installRoot,
        string displayIcon,
        List<string> matchTokens,
        List<LeftoverItem> leftovers,
        HashSet<string> seenPaths,
        CancellationToken ct)
    {
        var pathNeedles = new List<string>();
        if (!string.IsNullOrWhiteSpace(installRoot))
            pathNeedles.Add(installRoot);

        string iconExe = IconExtractorService.ExtractExecutablePath(displayIcon);
        if (!string.IsNullOrWhiteSpace(iconExe) && iconExe.Contains('\\'))
            pathNeedles.Add(iconExe);

        if (pathNeedles.Count == 0 && matchTokens.Count == 0) return;

        // 1. Check value-name or value-data matches in UFH\SHC, AppCompatFlags, MuiCache, FeatureUsage, Run
        (RegistryHive Hive, RegistryView View, string SubKey, string Category)[] valueLocations =
        [
            (RegistryHive.CurrentUser, RegistryView.Default, @"SOFTWARE\Microsoft\Windows\CurrentVersion\UFH\SHC", "Start Menu Cache (UFH)"),
            (RegistryHive.CurrentUser, RegistryView.Default, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store", "Compatibility Store"),
            (RegistryHive.CurrentUser, RegistryView.Default, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Persisted", "Compatibility Persisted"),
            (RegistryHive.CurrentUser, RegistryView.Default, @"SOFTWARE\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache", "Shell MuiCache"),
            (RegistryHive.CurrentUser, RegistryView.Default, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppLaunch", "AppLaunch Usage"),
            (RegistryHive.CurrentUser, RegistryView.Default, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched", "AppSwitched Usage"),
            (RegistryHive.CurrentUser, RegistryView.Default, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Startup Entry"),
            (RegistryHive.CurrentUser, RegistryView.Default, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "Startup RunOnce"),
            (RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Startup Entry"),
            (RegistryHive.LocalMachine, RegistryView.Registry32, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "Startup Entry (32-bit)"),
            (RegistryHive.LocalMachine, RegistryView.Registry64, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders", "Installer Folder Reference")
        ];

        foreach (var (hive, view, subKey, category) in valueLocations)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                using var key = baseKey.OpenSubKey(subKey, writable: false);
                if (key is null) continue;

                string hivePrefix = hive == RegistryHive.LocalMachine ? "HKLM" : "HKCU";
                foreach (string valName in key.GetValueNames())
                {
                    if (string.IsNullOrEmpty(valName)) continue;

                    string valData = key.GetValue(valName) switch
                    {
                        string s => s,
                        string[] arr => string.Join(" | ", arr),
                        _ => string.Empty
                    };

                    bool matched = pathNeedles.Any(n =>
                        valName.Contains(n, StringComparison.OrdinalIgnoreCase) ||
                        valData.Contains(n, StringComparison.OrdinalIgnoreCase));

                    // For UFH\SHC, also check explicit app name tokens inside shortcut/display strings
                    if (!matched && subKey.EndsWith(@"UFH\SHC", StringComparison.OrdinalIgnoreCase))
                    {
                        matched = matchTokens.Any(t =>
                            t.Length >= 5 && valData.Contains(t, StringComparison.OrdinalIgnoreCase));
                    }

                    if (matched)
                    {
                        string fullDisplay = $@"{hivePrefix}\{subKey} :: {valName}";
                        if (seenPaths.Add(fullDisplay))
                        {
                            leftovers.Add(new LeftoverItem
                            {
                                Kind = LeftoverKind.RegistryValue,
                                Category = category,
                                Path = fullDisplay,
                                Hive = hive,
                                View = view,
                                RegistrySubKey = subKey,
                                RegistryValueName = valName
                            });
                        }
                    }
                }
            }
            catch
            {
            }
        }
    }

    private static void ScanShellContextMenuHandlers(
        string installRoot,
        List<LeftoverItem> leftovers,
        HashSet<string> seenPaths,
        CancellationToken ct)
    {
        string[] shellRoots =
        [
            @"SOFTWARE\Classes\*\shell",
            @"SOFTWARE\Classes\Directory\shell",
            @"SOFTWARE\Classes\Folder\shell"
        ];

        foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
        {
            string hivePrefix = hive == RegistryHive.LocalMachine ? "HKLM" : "HKCU";
            foreach (string shellRoot in shellRoots)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                    using var key = baseKey.OpenSubKey(shellRoot, writable: false);
                    if (key is null) continue;

                    foreach (string sub in key.GetSubKeyNames())
                    {
                        try
                        {
                            using var cmdKey = key.OpenSubKey($@"{sub}\command", writable: false);
                            string? cmd = cmdKey?.GetValue(null) as string;
                            if (!string.IsNullOrWhiteSpace(cmd) &&
                                cmd.Contains(installRoot, StringComparison.OrdinalIgnoreCase))
                            {
                                string subKeyPath = $@"{shellRoot}\{sub}";
                                string display = $@"{hivePrefix}\{subKeyPath}";
                                if (seenPaths.Add(display))
                                {
                                    leftovers.Add(new LeftoverItem
                                    {
                                        Kind = LeftoverKind.RegistryKey,
                                        Category = "Context Menu Entry",
                                        Path = display,
                                        Hive = hive,
                                        View = RegistryView.Registry64,
                                        RegistrySubKey = subKeyPath
                                    });
                                }
                            }
                        }
                        catch
                        {
                        }
                    }
                }
                catch
                {
                }
            }
        }
    }

    private static void ScanMatchingAppFoldersInRoot(
        string root,
        string publisher,
        List<string> matchTokens,
        List<LeftoverItem> leftovers,
        HashSet<string> seenPaths)
    {
        if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) return;
        try
        {
            foreach (string dir in Directory.EnumerateDirectories(root))
            {
                string dirName = Path.GetFileName(dir);
                if (IsProtectedVendorFolder(dirName)) continue;

                if (matchTokens.Any(t => dirName.Equals(t, StringComparison.OrdinalIgnoreCase)))
                {
                    string full = Path.GetFullPath(dir);
                    if (!SafetyGuard.IsProtectedPath(full) && seenPaths.Add(full))
                    {
                        leftovers.Add(new LeftoverItem
                        {
                            Kind = LeftoverKind.Folder,
                            Category = "Application Folder Leftover",
                            Path = full,
                            SizeBytes = SafetyGuard.GetDirectorySizeSafe(full)
                        });
                    }
                }
                else if (!string.IsNullOrWhiteSpace(publisher) &&
                         MatchesPublisherName(dirName, publisher))
                {
                    foreach (string sub in Directory.EnumerateDirectories(dir))
                    {
                        string subName = Path.GetFileName(sub);
                        if (matchTokens.Any(t => subName.Equals(t, StringComparison.OrdinalIgnoreCase)))
                        {
                            string full = Path.GetFullPath(sub);
                            if (!SafetyGuard.IsProtectedPath(full) && seenPaths.Add(full))
                            {
                                leftovers.Add(new LeftoverItem
                                {
                                    Kind = LeftoverKind.Folder,
                                    Category = "Application Folder Leftover",
                                    Path = full,
                                    SizeBytes = SafetyGuard.GetDirectorySizeSafe(full)
                                });
                            }
                        }
                    }
                }
            }
        }
        catch
        {
        }
    }

    private static void ScanPackageCacheLeftovers(
        string registryKeyName,
        List<string> matchTokens,
        List<LeftoverItem> leftovers,
        HashSet<string> seenPaths,
        CancellationToken ct)
    {
        string[] cacheRoots =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Package Cache"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Package Cache"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Downloaded Installations")
        ];

        string guid = ExtractGuid(registryKeyName);

        foreach (string root in cacheRoots)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
            try
            {
                foreach (string dir in Directory.EnumerateDirectories(root))
                {
                    ct.ThrowIfCancellationRequested();
                    string name = Path.GetFileName(dir);
                    bool matched = (!string.IsNullOrEmpty(guid) && name.Contains(guid, StringComparison.OrdinalIgnoreCase));

                    if (!matched && matchTokens.Count > 0)
                    {
                        try
                        {
                            matched = Directory.EnumerateFiles(dir, "*.*", SearchOption.TopDirectoryOnly)
                                .Any(f => matchTokens.Any(t =>
                                    t.Length >= 5 &&
                                    Path.GetFileNameWithoutExtension(f).Contains(t, StringComparison.OrdinalIgnoreCase)));
                        }
                        catch
                        {
                        }
                    }

                    if (matched)
                    {
                        string full = Path.GetFullPath(dir);
                        if (!SafetyGuard.IsProtectedPath(full) && seenPaths.Add(full))
                        {
                            leftovers.Add(new LeftoverItem
                            {
                                Kind = LeftoverKind.Folder,
                                Category = "Cached Installer Payload",
                                Path = full,
                                SizeBytes = SafetyGuard.GetDirectorySizeSafe(full)
                            });
                        }
                    }
                }
            }
            catch
            {
            }
        }
    }

    private static void ScanPrefetchLeftovers(
        IReadOnlyList<string>? preCapturedExeNames,
        List<string> matchTokens,
        List<LeftoverItem> leftovers,
        HashSet<string> seenPaths,
        CancellationToken ct)
    {
        string prefetch = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
        if (!Directory.Exists(prefetch)) return;

        var exeTokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (preCapturedExeNames is not null)
        {
            foreach (string e in preCapturedExeNames)
            {
                if (e.Length >= 5) exeTokens.Add(e.ToUpperInvariant() + ".EXE-");
            }
        }
        foreach (string t in matchTokens)
        {
            if (t.Length >= 6)
                exeTokens.Add(t.Replace(" ", string.Empty).ToUpperInvariant());
        }

        if (exeTokens.Count == 0) return;

        try
        {
            foreach (string pf in Directory.EnumerateFiles(prefetch, "*.pf"))
            {
                ct.ThrowIfCancellationRequested();
                string fn = Path.GetFileName(pf).ToUpperInvariant();
                if (exeTokens.Any(tok => fn.StartsWith(tok, StringComparison.OrdinalIgnoreCase)))
                {
                    string full = Path.GetFullPath(pf);
                    if (seenPaths.Add(full))
                    {
                        long sz = 0;
                        try { sz = new FileInfo(full).Length; } catch { }
                        leftovers.Add(new LeftoverItem
                        {
                            Kind = LeftoverKind.File,
                            Category = "Prefetch Trace",
                            Path = full,
                            SizeBytes = sz
                        });
                    }
                }
            }
        }
        catch
        {
        }
    }

    private static void ScanShortcutLeftovers(
        string installRoot,
        string publisher,
        List<string> matchTokens,
        List<LeftoverItem> leftovers,
        HashSet<string> seenPaths,
        CancellationToken ct)
    {
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string[] shortcutRoots =
        [
            Environment.GetFolderPath(Environment.SpecialFolder.StartMenu),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory),
            Path.Combine(appData, @"Microsoft\Internet Explorer\Quick Launch")
        ];

        foreach (string sRoot in shortcutRoots)
        {
            if (string.IsNullOrWhiteSpace(sRoot) || !Directory.Exists(sRoot)) continue;
            try
            {
                foreach (string lnk in Directory.EnumerateFiles(sRoot, "*.lnk", SearchOption.AllDirectories))
                {
                    ct.ThrowIfCancellationRequested();
                    string baseName = Path.GetFileNameWithoutExtension(lnk);
                    bool nameMatch = matchTokens.Any(t => baseName.Equals(t, StringComparison.OrdinalIgnoreCase));
                    bool targetMatch = !string.IsNullOrWhiteSpace(installRoot) &&
                                       ShortcutTargetsPath(lnk, installRoot);

                    if (nameMatch || targetMatch)
                    {
                        string full = Path.GetFullPath(lnk);
                        if (seenPaths.Add(full))
                        {
                            long sz = 0;
                            try { sz = new FileInfo(full).Length; } catch { }
                            leftovers.Add(new LeftoverItem
                            {
                                Kind = LeftoverKind.Shortcut,
                                Category = "Shortcut",
                                Path = full,
                                SizeBytes = sz
                            });
                        }
                    }
                }
            }
            catch
            {
            }
        }

        // Also match Start Menu program folder itself (e.g. Start Menu\Programs\Hasleo Disk Clone)
        string[] smPrograms =
        [
            Path.Combine(appData, @"Microsoft\Windows\Start Menu\Programs"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\Start Menu\Programs")
        ];
        foreach (string sm in smPrograms)
            ScanMatchingAppFoldersInRoot(sm, publisher, matchTokens, leftovers, seenPaths);
    }

    private static bool ShortcutTargetsPath(string lnkPath, string installRoot)
    {
        try
        {
            byte[] bytes = File.ReadAllBytes(lnkPath);
            string ascii = Encoding.ASCII.GetString(bytes);
            if (ascii.Contains(installRoot, StringComparison.OrdinalIgnoreCase))
                return true;
            string u16 = Encoding.Unicode.GetString(bytes);
            return u16.Contains(installRoot, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static bool TryStopAndRemoveService(LeftoverItem svcItem)
    {
        if (string.IsNullOrWhiteSpace(svcItem.ServiceName)) return false;
        try
        {
            RunQuietTool("sc.exe", $"stop \"{svcItem.ServiceName}\"", 5000);
            Thread.Sleep(350);
            RunQuietTool("sc.exe", $"delete \"{svcItem.ServiceName}\"", 5000);

            if (svcItem.Hive.HasValue && !string.IsNullOrWhiteSpace(svcItem.RegistrySubKey))
                TryDeleteRegistrySubKey(svcItem.Hive.Value, svcItem.View, svcItem.RegistrySubKey);

            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void RunQuietTool(string exe, string args, int timeoutMs)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                CreateNoWindow = true
            });
            p?.WaitForExit(timeoutMs);
        }
        catch
        {
        }
    }

    private static HashSet<int> GetTempUninstallerPids()
    {
        var set = new HashSet<int>();
        try
        {
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (p.ProcessName.StartsWith("_iu", StringComparison.OrdinalIgnoreCase) ||
                        p.ProcessName.StartsWith("Au_", StringComparison.OrdinalIgnoreCase))
                    {
                        set.Add(p.Id);
                    }
                }
                catch
                {
                }
            }
        }
        catch
        {
        }
        return set;
    }

    private static async Task WaitForSpawnedUninstallerChildrenAsync(
        HashSet<int> preTempPids,
        string installLocation,
        CancellationToken ct)
    {
        var deadline = DateTime.UtcNow.AddMinutes(3);
        while (DateTime.UtcNow < deadline)
        {
            ct.ThrowIfCancellationRequested();
            bool anyAlive = false;

            try
            {
                foreach (var p in Process.GetProcesses())
                {
                    try
                    {
                        if (!preTempPids.Contains(p.Id) &&
                            (p.ProcessName.StartsWith("_iu", StringComparison.OrdinalIgnoreCase) ||
                             p.ProcessName.StartsWith("Au_", StringComparison.OrdinalIgnoreCase)))
                        {
                            anyAlive = true;
                            break;
                        }

                        if (!string.IsNullOrWhiteSpace(installLocation))
                        {
                            string? modPath = p.MainModule?.FileName;
                            if (!string.IsNullOrWhiteSpace(modPath) &&
                                modPath.Contains(installLocation, StringComparison.OrdinalIgnoreCase) &&
                                Path.GetFileName(modPath).Contains("unins", StringComparison.OrdinalIgnoreCase))
                            {
                                anyAlive = true;
                                break;
                            }
                        }
                    }
                    catch
                    {
                    }
                }
            }
            catch
            {
            }

            if (!anyAlive) break;
            await Task.Delay(500, ct);
        }
    }

    private static string ResolveInstallRoot(
        string installLocation,
        string displayIcon,
        string uninstallString,
        string displayName)
    {
        string candidate = installLocation;
        if (string.IsNullOrWhiteSpace(candidate))
        {
            string exe = IconExtractorService.ExtractExecutablePath(
                !string.IsNullOrWhiteSpace(displayIcon) ? displayIcon : uninstallString);
            if (!string.IsNullOrEmpty(exe) &&
                !exe.EndsWith("msiexec.exe", StringComparison.OrdinalIgnoreCase) &&
                File.Exists(exe))
            {
                string? parent = Path.GetDirectoryName(exe);
                if (!SafetyGuard.IsProtectedPath(parent))
                    candidate = parent ?? string.Empty;
            }
        }

        if (string.IsNullOrWhiteSpace(candidate))
            return string.Empty;

        // If InstallLocation points to a "\bin" or "\app" subfolder inside an app-named parent, step up to app root
        string leaf = Path.GetFileName(candidate.TrimEnd('\\'));
        if (leaf.Equals("bin", StringComparison.OrdinalIgnoreCase) ||
            leaf.Equals("app", StringComparison.OrdinalIgnoreCase))
        {
            string? up = Path.GetDirectoryName(candidate.TrimEnd('\\'));
            if (!string.IsNullOrWhiteSpace(up) &&
                !SafetyGuard.IsProtectedPath(up) &&
                (up.Contains(StripVersionSuffix(displayName), StringComparison.OrdinalIgnoreCase) ||
                 Directory.Exists(up)))
            {
                string upLeaf = Path.GetFileName(up);
                if (displayName.Contains(upLeaf, StringComparison.OrdinalIgnoreCase) ||
                    upLeaf.Contains(StripVersionSuffix(displayName), StringComparison.OrdinalIgnoreCase))
                {
                    candidate = up;
                }
            }
        }

        return SafetyGuard.IsProtectedPath(candidate) ? string.Empty : candidate;
    }

    private static bool TryDeleteRegistrySubKey(RegistryHive hive, RegistryView view, string subKeyPath)
    {
        try
        {
            int lastSlash = subKeyPath.LastIndexOf('\\');
            if (lastSlash <= 0) return false;
            string parentPath = subKeyPath[..lastSlash];
            string leafName = subKeyPath[(lastSlash + 1)..];

            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var parent = baseKey.OpenSubKey(parentPath, writable: true);
            if (parent is null) return false;
            parent.DeleteSubKeyTree(leafName, throwOnMissingSubKey: false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryDeleteRegistryValue(RegistryHive hive, RegistryView view, string subKeyPath, string valueName)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var key = baseKey.OpenSubKey(subKeyPath, writable: true);
            if (key is null) return false;
            key.DeleteValue(valueName, throwOnMissingValue: false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool MatchesPublisherName(string folderName, string publisher)
    {
        string pub = publisher.Trim();
        if (folderName.Equals(pub, StringComparison.OrdinalIgnoreCase)) return true;
        string firstWord = pub.Split([' ', ',', '.'], StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
        return firstWord.Length >= 4 && folderName.Equals(firstWord, StringComparison.OrdinalIgnoreCase);
    }

    private static List<string> BuildSafeMatchNames(string displayName, string publisher)
    {
        var tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string cleaned = StripVersionSuffix(displayName).Trim();
        if (cleaned.Length >= 4) tokens.Add(cleaned);
        if (displayName.Trim().Length >= 4) tokens.Add(displayName.Trim());

        int paren = cleaned.IndexOf('(');
        if (paren > 4)
        {
            string noParen = cleaned[..paren].Trim();
            if (noParen.Length >= 4) tokens.Add(noParen);
        }

        if (!string.IsNullOrWhiteSpace(publisher) &&
            cleaned.StartsWith(publisher + " ", StringComparison.OrdinalIgnoreCase))
        {
            string withoutPub = cleaned[(publisher.Length + 1)..].Trim();
            if (withoutPub.Length >= 4) tokens.Add(withoutPub);
        }

        return tokens.ToList();
    }

    private static string StripVersionSuffix(string name)
    {
        var parts = name.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2 && char.IsDigit(parts[^1][0]))
            return string.Join(' ', parts[..^1]);
        return name;
    }

    private static bool IsProtectedVendorFolder(string name)
    {
        return name.Equals("Microsoft", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Windows", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Windows NT", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Packages", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Classes", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Policies", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Temp", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Google", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Mozilla", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Common Files", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("WindowsApps", StringComparison.OrdinalIgnoreCase);
    }

    private static (string FileName, string Arguments) ParseCommand(string rawCmd, string regKeyName, bool preferQuiet)
    {
        string cmd = Environment.ExpandEnvironmentVariables(rawCmd.Trim());

        if (cmd.Contains("msiexec", StringComparison.OrdinalIgnoreCase))
        {
            string guid = regKeyName.StartsWith('{') && regKeyName.EndsWith('}')
                ? regKeyName
                : ExtractGuid(cmd);

            if (!string.IsNullOrEmpty(guid))
            {
                string args = preferQuiet ? $"/x {guid} /passive /norestart" : $"/x {guid}";
                return ("msiexec.exe", args);
            }
        }

        if (cmd.StartsWith('"'))
        {
            int endQuote = cmd.IndexOf('"', 1);
            if (endQuote > 1)
            {
                string exe = cmd[1..endQuote];
                string args = cmd[(endQuote + 1)..].Trim();
                return (exe, args);
            }
        }

        int exePos = cmd.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exePos >= 0)
        {
            string exe = cmd[..(exePos + 4)].Trim('"');
            string args = cmd[(exePos + 4)..].Trim();
            return (exe, args);
        }

        int firstSpace = cmd.IndexOf(' ');
        if (firstSpace > 0)
            return (cmd[..firstSpace], cmd[(firstSpace + 1)..].Trim());

        return (cmd, string.Empty);
    }

    private static string ExtractGuid(string text)
    {
        int start = text.IndexOf('{');
        int end = start >= 0 ? text.IndexOf('}', start) : -1;
        return (start >= 0 && end > start) ? text[start..(end + 1)] : string.Empty;
    }

    private static bool IsHiddenOrUpdateComponent(RegistryKey appKey)
    {
        if (appKey.GetValue("SystemComponent") is int sc && sc == 1) return true;
        if (appKey.GetValue("ParentKeyName") is string pk && !string.IsNullOrWhiteSpace(pk)) return true;
        string? releaseType = appKey.GetValue("ReleaseType") as string;
        if (!string.IsNullOrWhiteSpace(releaseType) &&
            (releaseType.Contains("Update", StringComparison.OrdinalIgnoreCase) ||
             releaseType.Equals("Hotfix", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }
        return false;
    }

    private static string CleanDirectoryPath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        string expanded = Environment.ExpandEnvironmentVariables(raw.Trim().Trim('"'));
        return expanded.TrimEnd('\\');
    }

    private static DateTime? ParseInstallDate(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        string s = raw.Trim();
        if (s.Length == 8 && DateTime.TryParseExact(s, "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var dt))
            return dt;
        if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed))
            return parsed;
        return null;
    }

    private static string ResolveDriveRoot(string installLocation, string displayIcon, string? uninstall)
    {
        foreach (string? candidate in new[] { installLocation, displayIcon, uninstall })
        {
            if (string.IsNullOrWhiteSpace(candidate)) continue;
            string clean = IconExtractorService.ExtractExecutablePath(candidate);
            if (clean.Length >= 2 && char.IsLetter(clean[0]) && clean[1] == ':')
                return $"{char.ToUpperInvariant(clean[0])}:\\";
        }
        return "C:\\";
    }
}
