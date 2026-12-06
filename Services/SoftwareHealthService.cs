using System.Diagnostics;
using System.IO;
using System.Text;
using Microsoft.Win32;
using PriexoUninstaller.Models;

namespace PriexoUninstaller.Services;

public sealed class SoftwareHealthService
{
    public static List<HealthModuleItem> CreateDefaultModules()
    {
        return
        [
            new HealthModuleItem
            {
                Category = HealthCategory.UninstallationLeftovers,
                Title = "Uninstallation Leftovers",
                Description = "Delete uninstallation leftovers to free up more disk space",
                IconGlyph = "\uE74D",
                IsEnabled = true
            },
            new HealthModuleItem
            {
                Category = HealthCategory.SoftwareRedundantFiles,
                Title = "Software Redundant Files",
                Description = "Clean up temp files and privacy traces generated while using software",
                IconGlyph = "\uEA99",
                IsEnabled = true
            },
            new HealthModuleItem
            {
                Category = HealthCategory.SoftwareHibernation,
                Title = "Software Hibernation",
                Description = "Put software you're not using into sleep mode for a faster PC",
                IconGlyph = "\uE708",
                IsEnabled = false
            },
            new HealthModuleItem
            {
                Category = HealthCategory.SoftwarePermissions,
                Title = "Software Permissions",
                Description = "Detect hidden permissions and disable unneeded permissions",
                IconGlyph = "\uE72E",
                IsEnabled = false
            },
            new HealthModuleItem
            {
                Category = HealthCategory.DisturbingNotifications,
                Title = "Disturbing Notifications",
                Description = "Block popup notifications and unwanted ads from interrupting you",
                IconGlyph = "\uEA8F",
                IsEnabled = false
            },
            new HealthModuleItem
            {
                Category = HealthCategory.UninstallIssues,
                Title = "Programs with Uninstall Issues",
                Description = "Fix uninstall issues to uninstall programs easily",
                IconGlyph = "\uE90F",
                IsEnabled = true
            },
            new HealthModuleItem
            {
                Category = HealthCategory.InstallationFiles,
                Title = "Installation Files",
                Description = "Clean installation files to free up more disk space",
                IconGlyph = "\uE896",
                IsEnabled = true
            },
            new HealthModuleItem
            {
                Category = HealthCategory.MaliciousSoftwareExtensions,
                Title = "Malicious Software & Extensions",
                Description = "Remove malicious software and unwanted browser extensions",
                IconGlyph = "\uEA18",
                IsEnabled = true
            }
        ];
    }

    public async Task ScanModulesAsync(
        IReadOnlyList<HealthModuleItem> modules,
        IReadOnlyList<InstalledProgram> installedPrograms,
        IReadOnlyList<WindowsAppItem> windowsApps,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        foreach (var m in modules)
        {
            m.Findings.Clear();
            m.IssueCount = 0;
            m.SelectedIssueCount = 0;
            m.RecoverableBytes = 0;
            m.StatusText = "Pending...";
        }

        // Always scan all 8 modules (like IObit Software Health), while unselected modules keep 0 selected count
        foreach (var module in modules)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report($"Scanning {module.Title}...");
            module.StatusText = "Scanning...";

            List<HealthFindingItem> findings = await Task.Run(
                () => ScanSingleModule(module.Category, installedPrograms, windowsApps, ct), ct);
            await Task.Delay(50, ct);

            foreach (var f in findings)
                module.Findings.Add(f);

            if (findings.Count == 0)
            {
                module.IssueCount = 0;
                module.SelectedIssueCount = 0;
                module.RecoverableBytes = 0;
                module.StatusText = "Healthy";
            }
            else
            {
                module.RefreshCounts();
            }
        }
    }

    public async Task<(int FixedCount, long FreedBytes, int FailedCount)> ApplyFixesAsync(
        IEnumerable<HealthModuleItem> modules,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        var activeModules = modules.Where(m => m.IsEnabled).ToList();
        var pairs = activeModules
            .SelectMany(m => m.Findings.Where(f => f.IsSelected).Select(f => (Module: m, Finding: f)))
            .ToList();

        int fixedCount = 0;
        int failedCount = 0;
        long freedBytes = 0;
        var fixedPairs = new List<(HealthModuleItem Module, HealthFindingItem Finding)>();
        var failedFindings = new List<HealthFindingItem>();

        await Task.Run(() =>
        {
            foreach (var pair in pairs)
            {
                ct.ThrowIfCancellationRequested();
                var f = pair.Finding;
                progress?.Report($"Fixing: {f.Name}");

                bool ok = f.FixKind switch
                {
                    HealthFixKind.DeleteDirectory => SafetyGuard.TryDeleteDirectorySafe(f.TargetPath),
                    HealthFixKind.DeleteFile => SafetyGuard.TryDeleteFileSafe(f.TargetPath),
                    HealthFixKind.DisableStartupEntry => TryDisableStartupEntry(f),
                    HealthFixKind.DenyPermission => TrySetConsentDeny(f.TargetPath),
                    HealthFixKind.DisableBackgroundApp => TryDisableBackgroundApp(f.TargetPath),
                    HealthFixKind.DisableNotification => TryDisableNotification(f.TargetPath),
                    HealthFixKind.DeleteRegistryKey => TryDeleteRegistryKey(f.RegistryHive, f.RegistryView, f.TargetPath),
                    HealthFixKind.DeleteRegistryValue => TryDeleteRegistryValue(f.RegistryHive, f.RegistryView, f.TargetPath, f.RegistryValueName),
                    HealthFixKind.RemoveBrowserExtension => SafetyGuard.TryDeleteDirectorySafe(f.TargetPath),
                    _ => false
                };

                if (ok)
                {
                    fixedCount++;
                    freedBytes += f.SizeBytes;
                    fixedPairs.Add(pair);
                }
                else
                {
                    failedCount++;
                    failedFindings.Add(f);
                }
            }
        }, ct);

        foreach (var (mod, finding) in fixedPairs)
        {
            mod.Findings.Remove(finding);
        }

        foreach (var failed in failedFindings)
        {
            failed.IsSelected = false;
        }

        foreach (var mod in modules)
        {
            int hadFixed = fixedPairs.Count(p => ReferenceEquals(p.Module, mod));
            if (mod.Findings.Count == 0)
            {
                mod.IssueCount = 0;
                mod.SelectedIssueCount = 0;
                mod.RecoverableBytes = 0;
                mod.StatusText = hadFixed > 0 ? "Fixed" : "Healthy";
            }
            else
            {
                mod.RefreshCounts();
            }
        }

        return (fixedCount, freedBytes, failedCount);
    }

    private static List<HealthFindingItem> ScanSingleModule(
        HealthCategory category,
        IReadOnlyList<InstalledProgram> installedPrograms,
        IReadOnlyList<WindowsAppItem> windowsApps,
        CancellationToken ct)
    {
        return category switch
        {
            HealthCategory.UninstallationLeftovers => ScanUninstallationLeftovers(installedPrograms, windowsApps, ct),
            HealthCategory.SoftwareRedundantFiles => ScanRedundantFiles(ct),
            HealthCategory.SoftwareHibernation => ScanStartupHibernation(ct),
            HealthCategory.SoftwarePermissions => ScanSoftwarePermissions(ct),
            HealthCategory.DisturbingNotifications => ScanDisturbingNotifications(windowsApps, ct),
            HealthCategory.UninstallIssues => ScanBrokenUninstallEntries(installedPrograms, ct),
            HealthCategory.InstallationFiles => ScanInstallationFiles(ct),
            HealthCategory.MaliciousSoftwareExtensions => ScanSuspiciousStartupAndExtensions(ct),
            _ => []
        };
    }

    private static List<HealthFindingItem> ScanUninstallationLeftovers(
        IReadOnlyList<InstalledProgram> installedPrograms,
        IReadOnlyList<WindowsAppItem> windowsApps,
        CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var activeTokens = BuildActiveAppTokens(installedPrograms, windowsApps);

        string[] protectedFolders =
        [
            "Microsoft", "Packages", "Windows", "Temp", "CrashDumps", "SoftwareDistribution",
            "ssh", "USOPrivate", "USOShared", "Package Cache", "NVIDIA", "Intel", "AMD",
            "Realtek", "A-Volute", "Dolby", "Windows Defender", "ConnectedDevicesPlatform",
            "D3DSCache", "Publishers", "PeerDistRepub", "Comms", "ElevatedDiagnostics",
            "Google", "Mozilla", "Programs", "Start Menu", "Startup", "Administrative Tools",
            "Windows Accessories", "Windows System", "Accessibility", "Maintenance", "SystemTools",
            "Razer", "Antigravity", "dotnet", "NuGet", "pip", "npm", "Yarn", "OpenSSH"
        ];

        // 1. Dead Start Menu shortcuts & empty Start Menu folders
        string[] startMenuRoots =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Microsoft\Windows\Start Menu\Programs"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\Start Menu\Programs")
        ];

        foreach (string smRoot in startMenuRoots)
        {
            if (!Directory.Exists(smRoot)) continue;
            try
            {
                foreach (string dir in Directory.EnumerateDirectories(smRoot))
                {
                    ct.ThrowIfCancellationRequested();
                    string name = Path.GetFileName(dir);
                    if (protectedFolders.Any(p => name.Equals(p, StringComparison.OrdinalIgnoreCase)))
                        continue;

                    if (IsDirectorySafelyEmpty(dir) && seen.Add(dir) && SafetyGuard.CanDeleteDirectory(dir))
                    {
                        list.Add(new HealthFindingItem
                        {
                            Category = HealthCategory.UninstallationLeftovers,
                            FixKind = HealthFixKind.DeleteDirectory,
                            Name = $"Empty Start Menu folder: {name}",
                            Detail = dir,
                            TargetPath = dir
                        });
                    }
                }
            }
            catch
            {
            }
        }

        // 2. Empty or small orphaned leftover folders in AppData\Local, LocalLow, Roaming (and ProgramData if Admin)
        string localLow = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "AppData", "LocalLow");
        var appDataRoots = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            localLow,
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
        };
        if (SafetyGuard.IsAdministrator())
            appDataRoots.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));

        var staleCutoff = DateTime.Now.AddDays(-3);

        foreach (string root in appDataRoots)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
            try
            {
                foreach (string dir in Directory.EnumerateDirectories(root))
                {
                    ct.ThrowIfCancellationRequested();
                    string name = Path.GetFileName(dir);
                    if (SafetyGuard.IsProtectedPath(dir)) continue;
                    if (name.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) ||
                        name.StartsWith("Windows", StringComparison.OrdinalIgnoreCase) ||
                        name.StartsWith("regid.", StringComparison.OrdinalIgnoreCase) ||
                        name.StartsWith(".", StringComparison.OrdinalIgnoreCase) ||
                        protectedFolders.Any(p => name.Equals(p, StringComparison.OrdinalIgnoreCase)) ||
                        MatchesActiveToken(name, activeTokens))
                    {
                        continue;
                    }

                    try
                    {
                        var di = new DirectoryInfo(dir);
                        if ((di.Attributes & FileAttributes.ReparsePoint) != 0) continue;

                        if (IsDirectorySafelyEmpty(dir))
                        {
                            if (seen.Add(dir) && SafetyGuard.CanDeleteDirectory(dir))
                            {
                                list.Add(new HealthFindingItem
                                {
                                    Category = HealthCategory.UninstallationLeftovers,
                                    FixKind = HealthFixKind.DeleteDirectory,
                                    Name = $"{name} (empty leftover folder)",
                                    Detail = dir,
                                    TargetPath = dir
                                });
                            }
                        }
                        else if (di.LastWriteTime < staleCutoff &&
                                 TryGetSmallLeftoverSize(dir, maxBytes: 2 * 1024 * 1024, out long leftoverBytes) &&
                                 seen.Add(dir) &&
                                 SafetyGuard.CanDeleteDirectory(dir))
                        {
                            list.Add(new HealthFindingItem
                            {
                                Category = HealthCategory.UninstallationLeftovers,
                                FixKind = HealthFixKind.DeleteDirectory,
                                Name = $"{name} (orphaned app data)",
                                Detail = dir,
                                TargetPath = dir,
                                SizeBytes = leftoverBytes
                            });
                        }
                    }
                    catch
                    {
                    }

                    if (list.Count >= 40) break;
                }
            }
            catch
            {
            }
        }

        // 3. Empty orphaned keys directly under HKCU\SOFTWARE (0 values, 0 subkeys)
        try
        {
            using var swKey = Registry.CurrentUser.OpenSubKey("SOFTWARE", writable: false);
            if (swKey is not null)
            {
                foreach (string sub in swKey.GetSubKeyNames())
                {
                    ct.ThrowIfCancellationRequested();
                    if (sub.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) ||
                        sub.StartsWith("Windows", StringComparison.OrdinalIgnoreCase) ||
                        protectedFolders.Any(p => sub.Equals(p, StringComparison.OrdinalIgnoreCase)) ||
                        MatchesActiveToken(sub, activeTokens))
                    {
                        continue;
                    }

                    try
                    {
                        using var child = swKey.OpenSubKey(sub, writable: false);
                        if (child is not null && child.SubKeyCount == 0 && child.ValueCount == 0)
                        {
                            list.Add(new HealthFindingItem
                            {
                                Category = HealthCategory.UninstallationLeftovers,
                                FixKind = HealthFixKind.DeleteRegistryKey,
                                Name = $"Empty registry key: HKCU\\SOFTWARE\\{sub}",
                                Detail = $@"HKCU\SOFTWARE\{sub}",
                                TargetPath = $@"SOFTWARE\{sub}",
                                RegistryHive = RegistryHive.CurrentUser,
                                RegistryView = RegistryView.Default
                            });
                        }
                    }
                    catch
                    {
                    }

                    if (list.Count >= 60) break;
                }
            }
        }
        catch
        {
        }

        // 4. Dead SharedDLLs & Installer\Folders references (when Admin)
        if (SafetyGuard.IsAdministrator())
        {
            ScanDeadPathRegistryValues(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs",
                "Dead SharedDLL reference",
                isDirectory: false,
                list,
                ct);

            ScanDeadPathRegistryValues(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\Folders",
                "Dead Installer folder reference",
                isDirectory: true,
                list,
                ct);
        }

        return list;
    }

    private static List<HealthFindingItem> ScanRedundantFiles(CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var safeTempCutoff = DateTime.Now.AddMinutes(-15);
        var staleLogCutoff = DateTime.Now.AddHours(-1);

        // 1. User %TEMP% files (older than 15 mins so active tasks aren't disrupted)
        string tempDir = Path.GetTempPath();
        if (Directory.Exists(tempDir))
        {
            ScanRedundantDirectoryFiles(
                tempDir,
                maxDepth: 2,
                cutoff: safeTempCutoff,
                allExtensions: true,
                defaultSelected: true,
                labelPrefix: "Temp",
                list,
                seen,
                maxItems: 80,
                ct);
        }

        // 2. Windows\Temp (accessible items)
        string winTemp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
        if (Directory.Exists(winTemp))
        {
            ScanRedundantDirectoryFiles(
                winTemp,
                maxDepth: 2,
                cutoff: safeTempCutoff,
                allExtensions: true,
                defaultSelected: true,
                labelPrefix: "Windows Temp",
                list,
                seen,
                maxItems: 110,
                ct);
        }

        // 3. CrashDumps & Windows Error Reporting (WER)
        string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string crashDumps = Path.Combine(localApp, "CrashDumps");
        if (Directory.Exists(crashDumps))
        {
            ScanRedundantDirectoryFiles(
                crashDumps,
                maxDepth: 1,
                cutoff: safeTempCutoff,
                allExtensions: true,
                defaultSelected: true,
                labelPrefix: "Crash dump",
                list,
                seen,
                maxItems: 130,
                ct);
        }

        string werArchive = Path.Combine(localApp, @"Microsoft\Windows\WER\ReportArchive");
        string werQueue = Path.Combine(localApp, @"Microsoft\Windows\WER\ReportQueue");
        foreach (string werDir in new[] { werArchive, werQueue })
        {
            if (!Directory.Exists(werDir)) continue;
            try
            {
                foreach (string sub in Directory.EnumerateDirectories(werDir))
                {
                    ct.ThrowIfCancellationRequested();
                    if (seen.Add(sub) && SafetyGuard.CanDeleteDirectory(sub))
                    {
                        list.Add(new HealthFindingItem
                        {
                            Category = HealthCategory.SoftwareRedundantFiles,
                            FixKind = HealthFixKind.DeleteDirectory,
                            Name = $"Error report: {Path.GetFileName(sub)}",
                            Detail = sub,
                            TargetPath = sub,
                            SizeBytes = SafetyGuard.GetDirectorySizeSafe(sub, 500),
                            IsSelected = true
                        });
                    }
                    if (list.Count >= 160) break;
                }
            }
            catch
            {
            }
        }

        // 4. Software-generated logs, Crashpad, CrashReports, and Temp subdirectories in AppData
        string[] appRoots =
        [
            localApp,
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "AppData", "LocalLow")
        ];

        string[] redundantSubNames = ["logs", "log", "crashpad", "crashreports", "crashes", "dumps", "temp"];
        string[] redundantExts = [".log", ".tmp", ".dmp", ".bak", ".old"];

        foreach (string root in appRoots)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
            try
            {
                foreach (string appDir in Directory.EnumerateDirectories(root))
                {
                    ct.ThrowIfCancellationRequested();
                    string appName = Path.GetFileName(appDir);
                    if (appName.Equals("Temp", StringComparison.OrdinalIgnoreCase) ||
                        appName.Equals("Packages", StringComparison.OrdinalIgnoreCase) ||
                        appName.Equals("Microsoft", StringComparison.OrdinalIgnoreCase) ||
                        SafetyGuard.IsProtectedPath(appDir))
                    {
                        continue;
                    }

                    try
                    {
                        foreach (string sub in Directory.EnumerateDirectories(appDir))
                        {
                            string subName = Path.GetFileName(sub);
                            if (redundantSubNames.Contains(subName, StringComparer.OrdinalIgnoreCase))
                            {
                                ScanRedundantDirectoryFiles(
                                    sub,
                                    maxDepth: 2,
                                    cutoff: staleLogCutoff,
                                    allExtensions: true,
                                    defaultSelected: false, // Optional app logs/crashpads shown in total, opt-in
                                    labelPrefix: $"{appName} {subName}",
                                    list,
                                    seen,
                                    maxItems: 220,
                                    ct);
                            }
                        }

                        foreach (string f in Directory.EnumerateFiles(appDir))
                        {
                            string ext = Path.GetExtension(f);
                            if (!redundantExts.Contains(ext, StringComparer.OrdinalIgnoreCase)) continue;
                            var fi = new FileInfo(f);
                            if (fi.LastWriteTime < staleLogCutoff &&
                                fi.Length > 0 &&
                                seen.Add(fi.FullName) &&
                                SafetyGuard.CanDeleteFile(fi.FullName))
                            {
                                list.Add(new HealthFindingItem
                                {
                                    Category = HealthCategory.SoftwareRedundantFiles,
                                    FixKind = HealthFixKind.DeleteFile,
                                    Name = $"{appName}: {fi.Name}",
                                    Detail = fi.FullName,
                                    TargetPath = fi.FullName,
                                    SizeBytes = fi.Length,
                                    IsSelected = false
                                });
                            }
                        }
                    }
                    catch
                    {
                    }

                    if (list.Count >= 220) break;
                }
            }
            catch
            {
            }
        }

        return list;
    }

    private static List<HealthFindingItem> ScanStartupHibernation(CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        var seenNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        ScanRunKeyForHibernation(
            RegistryHive.CurrentUser,
            RegistryView.Default,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            "HKCU",
            list,
            seenNames,
            ct);

        ScanRunKeyForHibernation(
            RegistryHive.LocalMachine,
            RegistryView.Registry64,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
            "HKLM",
            list,
            seenNames,
            ct);

        ScanRunKeyForHibernation(
            RegistryHive.LocalMachine,
            RegistryView.Registry32,
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32",
            "HKLM32",
            list,
            seenNames,
            ct);

        // User Startup folder shortcuts
        string userStartup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        if (Directory.Exists(userStartup))
        {
            try
            {
                using var approved = Registry.CurrentUser.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder", false);
                foreach (string file in Directory.EnumerateFiles(userStartup))
                {
                    ct.ThrowIfCancellationRequested();
                    string fn = Path.GetFileName(file);
                    if (fn.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    if (approved?.GetValue(fn) is byte[] raw && raw.Length >= 1 && (raw[0] & 0x01) != 0)
                        continue;

                    if (seenNames.Add(fn))
                    {
                        list.Add(new HealthFindingItem
                        {
                            Category = HealthCategory.SoftwareHibernation,
                            FixKind = HealthFixKind.DisableStartupEntry,
                            Name = Path.GetFileNameWithoutExtension(fn),
                            Detail = $"Startup folder item: {file}",
                            TargetPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder",
                            RegistryHive = RegistryHive.CurrentUser,
                            RegistryView = RegistryView.Default,
                            RegistryValueName = fn,
                            IsSelected = true
                        });
                    }
                }
            }
            catch
            {
            }
        }

        return list;
    }

    private static void ScanRunKeyForHibernation(
        RegistryHive hive,
        RegistryView view,
        string runPath,
        string approvedPath,
        string hiveLabel,
        List<HealthFindingItem> list,
        HashSet<string> seenNames,
        CancellationToken ct)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var runKey = baseKey.OpenSubKey(runPath, writable: false);
            if (runKey is null) return;

            using var approvedKey = baseKey.OpenSubKey(approvedPath, writable: false);

            foreach (string valueName in runKey.GetValueNames())
            {
                ct.ThrowIfCancellationRequested();
                if (string.IsNullOrWhiteSpace(valueName)) continue;

                if (valueName.Contains("SecurityHealth", StringComparison.OrdinalIgnoreCase) ||
                    valueName.Contains("RtkAudUService", StringComparison.OrdinalIgnoreCase) ||
                    valueName.Contains("WindowsDefender", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (approvedKey?.GetValue(valueName) is byte[] raw && raw.Length >= 1 && (raw[0] & 0x01) != 0)
                    continue;

                if (hive == RegistryHive.LocalMachine && !SafetyGuard.IsAdministrator())
                {
                    // Still report HKLM startup entries so user can see them; fixing requires Admin
                }

                string cmd = runKey.GetValue(valueName)?.ToString() ?? string.Empty;
                if (seenNames.Add($"{hiveLabel}:{valueName}"))
                {
                    list.Add(new HealthFindingItem
                    {
                        Category = HealthCategory.SoftwareHibernation,
                        FixKind = HealthFixKind.DisableStartupEntry,
                        Name = valueName,
                        Detail = $"[{hiveLabel}] {cmd}",
                        TargetPath = approvedPath,
                        RegistryHive = hive,
                        RegistryView = view,
                        RegistryValueName = valueName,
                        IsSelected = true
                    });
                }
            }
        }
        catch
        {
        }
    }

    private static List<HealthFindingItem> ScanSoftwarePermissions(CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        const string baseConsent = @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

        // 1. Scan ALL ConsentStore capabilities, including both UWP and NonPackaged Win32 apps
        try
        {
            using var rootConsent = Registry.CurrentUser.OpenSubKey(baseConsent, writable: false);
            if (rootConsent is not null)
            {
                foreach (string cap in rootConsent.GetSubKeyNames())
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        using var capKey = rootConsent.OpenSubKey(cap, writable: false);
                        if (capKey is null) continue;

                        foreach (string sub in capKey.GetSubKeyNames())
                        {
                            if (sub.Equals("NonPackaged", StringComparison.OrdinalIgnoreCase))
                            {
                                using var npKey = capKey.OpenSubKey("NonPackaged", writable: false);
                                if (npKey is null) continue;
                                foreach (string npSub in npKey.GetSubKeyNames())
                                {
                                    using var npAppKey = npKey.OpenSubKey(npSub, writable: false);
                                    string? npVal = npAppKey?.GetValue("Value") as string;
                                    if (string.Equals(npVal, "Allow", StringComparison.OrdinalIgnoreCase))
                                    {
                                        string exeName = Path.GetFileName(npSub.Replace('#', '\\'));
                                        list.Add(new HealthFindingItem
                                        {
                                            Category = HealthCategory.SoftwarePermissions,
                                            FixKind = HealthFixKind.DenyPermission,
                                            Name = $"{exeName} ({cap})",
                                            Detail = $@"HKCU\{baseConsent}\{cap}\NonPackaged\{npSub} = Allow",
                                            TargetPath = $@"{baseConsent}\{cap}\NonPackaged\{npSub}",
                                            IsSelected = true
                                        });
                                    }
                                }
                                continue;
                            }

                            using var appKey = capKey.OpenSubKey(sub, writable: false);
                            string? val = appKey?.GetValue("Value") as string;
                            if (string.Equals(val, "Allow", StringComparison.OrdinalIgnoreCase))
                            {
                                string friendly = sub.Split('_')[0];
                                list.Add(new HealthFindingItem
                                {
                                    Category = HealthCategory.SoftwarePermissions,
                                    FixKind = HealthFixKind.DenyPermission,
                                    Name = $"{friendly} ({cap})",
                                    Detail = $@"HKCU\{baseConsent}\{cap}\{sub} = Allow",
                                    TargetPath = $@"{baseConsent}\{cap}\{sub}",
                                    IsSelected = true
                                });
                            }
                        }
                    }
                    catch
                    {
                    }
                }
            }
        }
        catch
        {
        }

        // 2. Scan UWP BackgroundAccessApplications
        const string bgAppsPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications";
        try
        {
            using var bgKey = Registry.CurrentUser.OpenSubKey(bgAppsPath, writable: false);
            if (bgKey is not null)
            {
                foreach (string sub in bgKey.GetSubKeyNames())
                {
                    ct.ThrowIfCancellationRequested();
                    if (sub.StartsWith("Microsoft.Windows.", StringComparison.OrdinalIgnoreCase))
                        continue;

                    try
                    {
                        using var appKey = bgKey.OpenSubKey(sub, writable: false);
                        if (appKey is null) continue;
                        int disabled = appKey.GetValue("Disabled") is int d ? d : 0;
                        int disabledByUser = appKey.GetValue("DisabledByUser") is int du ? du : 0;
                        if (disabled == 0 && disabledByUser == 0)
                        {
                            string friendly = sub.Split('_')[0];
                            list.Add(new HealthFindingItem
                            {
                                Category = HealthCategory.SoftwarePermissions,
                                FixKind = HealthFixKind.DisableBackgroundApp,
                                Name = $"{friendly} (background run)",
                                Detail = $@"HKCU\{bgAppsPath}\{sub} allowed in background",
                                TargetPath = $@"{bgAppsPath}\{sub}",
                                IsSelected = true
                            });
                        }
                    }
                    catch
                    {
                    }
                }
            }
        }
        catch
        {
        }

        return list;
    }

    private static List<HealthFindingItem> ScanDisturbingNotifications(
        IReadOnlyList<WindowsAppItem> windowsApps,
        CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var disabledFamilies = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        const string notifRoot = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Notifications\Settings";

        // 1. Explicitly registered entries in Notifications\Settings
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(notifRoot, writable: false);
            if (key is not null)
            {
                foreach (string sub in key.GetSubKeyNames())
                {
                    ct.ThrowIfCancellationRequested();
                    if (sub.StartsWith("Windows.SystemToast", StringComparison.OrdinalIgnoreCase))
                        continue;

                    string baseId = sub.Contains('!') ? sub.Split('!')[0] : sub;
                    try
                    {
                        using var appKey = key.OpenSubKey(sub, writable: false);
                        object? enabled = appKey?.GetValue("Enabled");
                        if (enabled is int e && e == 0)
                        {
                            disabledFamilies.Add(baseId);
                            disabledFamilies.Add(sub);
                            continue;
                        }

                        string friendly = baseId.Split('_')[0];
                        if (seen.Add(baseId))
                        {
                            list.Add(new HealthFindingItem
                            {
                                Category = HealthCategory.DisturbingNotifications,
                                FixKind = HealthFixKind.DisableNotification,
                                Name = friendly,
                                Detail = $"Toast notifications enabled ({sub})",
                                TargetPath = $@"{notifRoot}\{sub}",
                                IsSelected = true
                            });
                        }
                    }
                    catch
                    {
                    }
                }
            }
        }
        catch
        {
        }

        // 2. Installed Windows Apps allowed to send notifications by default unless disabled in Notifications\Settings
        foreach (var app in windowsApps)
        {
            ct.ThrowIfCancellationRequested();
            if (disabledFamilies.Contains(app.PackageFamilyName) ||
                seen.Contains(app.PackageFamilyName))
            {
                continue;
            }

            if (seen.Add(app.PackageFamilyName))
            {
                list.Add(new HealthFindingItem
                {
                    Category = HealthCategory.DisturbingNotifications,
                    FixKind = HealthFixKind.DisableNotification,
                    Name = app.DisplayName,
                    Detail = $"Notifications allowed ({app.PackageFamilyName})",
                    TargetPath = $@"{notifRoot}\{app.PackageFamilyName}",
                    IsSelected = true
                });
            }
        }

        return list;
    }

    private static List<HealthFindingItem> ScanBrokenUninstallEntries(
        IReadOnlyList<InstalledProgram> installedPrograms,
        CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        foreach (var p in installedPrograms)
        {
            ct.ThrowIfCancellationRequested();
            string cmd = !string.IsNullOrWhiteSpace(p.UninstallString) ? p.UninstallString : p.QuietUninstallString;
            if (string.IsNullOrWhiteSpace(cmd)) continue;

            if (cmd.Contains("msiexec", StringComparison.OrdinalIgnoreCase) ||
                cmd.Contains("rundll32", StringComparison.OrdinalIgnoreCase) ||
                cmd.Contains("cmd.exe", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            string exe = IconExtractorService.ExtractExecutablePath(cmd);
            if (!string.IsNullOrWhiteSpace(exe) &&
                exe.Contains('\\') &&
                !File.Exists(exe) &&
                (string.IsNullOrWhiteSpace(p.InstallLocation) || !Directory.Exists(p.InstallLocation)))
            {
                list.Add(new HealthFindingItem
                {
                    Category = HealthCategory.UninstallIssues,
                    FixKind = HealthFixKind.DeleteRegistryKey,
                    Name = $"{p.DisplayName} (missing uninstaller)",
                    Detail = $"Missing target: {exe}",
                    TargetPath = p.RegistrySubKeyPath,
                    RegistryHive = p.Hive,
                    RegistryView = p.View
                });
            }
        }
        return list;
    }

    private static List<HealthFindingItem> ScanInstallationFiles(CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        string[] candidateDirs =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Downloaded Installations"),
            Path.GetTempPath()
        ];

        foreach (string dir in candidateDirs)
        {
            if (string.IsNullOrWhiteSpace(dir) || !Directory.Exists(dir)) continue;
            try
            {
                foreach (string file in Directory.EnumerateFiles(dir, "*.*", SearchOption.AllDirectories))
                {
                    ct.ThrowIfCancellationRequested();
                    string ext = Path.GetExtension(file);
                    if (!ext.Equals(".msi", StringComparison.OrdinalIgnoreCase) &&
                        !ext.Equals(".msp", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    try
                    {
                        var fi = new FileInfo(file);
                        list.Add(new HealthFindingItem
                        {
                            Category = HealthCategory.InstallationFiles,
                            FixKind = HealthFixKind.DeleteFile,
                            Name = fi.Name,
                            Detail = fi.FullName,
                            TargetPath = fi.FullName,
                            SizeBytes = fi.Length
                        });
                    }
                    catch
                    {
                    }
                    if (list.Count >= 40) break;
                }
            }
            catch
            {
            }
        }
        return list;
    }

    private static List<HealthFindingItem> ScanSuspiciousStartupAndExtensions(CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        const string runPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        string tempDir = Path.GetTempPath().TrimEnd('\\');

        try
        {
            using var runKey = Registry.CurrentUser.OpenSubKey(runPath, writable: false);
            if (runKey is not null)
            {
                foreach (string name in runKey.GetValueNames())
                {
                    ct.ThrowIfCancellationRequested();
                    string val = runKey.GetValue(name)?.ToString() ?? string.Empty;
                    string exe = IconExtractorService.ExtractExecutablePath(val);
                    if (!string.IsNullOrWhiteSpace(exe) &&
                        exe.StartsWith(tempDir, StringComparison.OrdinalIgnoreCase))
                    {
                        list.Add(new HealthFindingItem
                        {
                            Category = HealthCategory.MaliciousSoftwareExtensions,
                            FixKind = HealthFixKind.DisableStartupEntry,
                            Name = $"Suspicious Temp Startup: {name}",
                            Detail = exe,
                            TargetPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run",
                            RegistryHive = RegistryHive.CurrentUser,
                            RegistryView = RegistryView.Default,
                            RegistryValueName = name
                        });
                    }
                }
            }
        }
        catch
        {
        }

        return list;
    }

    private static void ScanDeadPathRegistryValues(
        string subKeyPath,
        string label,
        bool isDirectory,
        List<HealthFindingItem> list,
        CancellationToken ct)
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(subKeyPath, writable: false);
            if (key is null) return;
            foreach (string valName in key.GetValueNames())
            {
                ct.ThrowIfCancellationRequested();
                if (string.IsNullOrWhiteSpace(valName)) continue;
                bool exists = isDirectory ? Directory.Exists(valName) : File.Exists(valName);
                if (!exists)
                {
                    list.Add(new HealthFindingItem
                    {
                        Category = HealthCategory.UninstallationLeftovers,
                        FixKind = HealthFixKind.DeleteRegistryValue,
                        Name = $"{label}: {Path.GetFileName(valName.TrimEnd('\\'))}",
                        Detail = valName,
                        TargetPath = subKeyPath,
                        RegistryHive = RegistryHive.LocalMachine,
                        RegistryView = RegistryView.Registry64,
                        RegistryValueName = valName
                    });
                    if (list.Count >= 60) break;
                }
            }
        }
        catch
        {
        }
    }

    private static void ScanRedundantDirectoryFiles(
        string rootDir,
        int maxDepth,
        DateTime cutoff,
        bool allExtensions,
        bool defaultSelected,
        string labelPrefix,
        List<HealthFindingItem> list,
        HashSet<string> seen,
        int maxItems,
        CancellationToken ct)
    {
        var stack = new Stack<(string Path, int Depth)>();
        stack.Push((rootDir, 0));

        while (stack.Count > 0 && list.Count < maxItems)
        {
            ct.ThrowIfCancellationRequested();
            var (cur, depth) = stack.Pop();

            try
            {
                var di = new DirectoryInfo(cur);
                if ((di.Attributes & FileAttributes.ReparsePoint) != 0) continue;

                foreach (var fi in di.EnumerateFiles())
                {
                    ct.ThrowIfCancellationRequested();
                    if (fi.LastWriteTime >= cutoff || fi.Length <= 0) continue;
                    if (!allExtensions &&
                        !fi.Extension.Equals(".tmp", StringComparison.OrdinalIgnoreCase) &&
                        !fi.Extension.Equals(".log", StringComparison.OrdinalIgnoreCase) &&
                        !fi.Extension.Equals(".dmp", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (seen.Add(fi.FullName) && SafetyGuard.CanDeleteFile(fi.FullName))
                    {
                        list.Add(new HealthFindingItem
                        {
                            Category = HealthCategory.SoftwareRedundantFiles,
                            FixKind = HealthFixKind.DeleteFile,
                            Name = $"{labelPrefix}: {fi.Name}",
                            Detail = fi.FullName,
                            TargetPath = fi.FullName,
                            SizeBytes = fi.Length,
                            IsSelected = defaultSelected
                        });
                    }
                    if (list.Count >= maxItems) break;
                }

                if (depth < maxDepth)
                {
                    foreach (var sub in di.EnumerateDirectories())
                    {
                        if ((sub.Attributes & FileAttributes.ReparsePoint) == 0)
                            stack.Push((sub.FullName, depth + 1));
                    }
                }
            }
            catch
            {
            }
        }
    }

    private static HashSet<string> BuildActiveAppTokens(
        IReadOnlyList<InstalledProgram> installedPrograms,
        IReadOnlyList<WindowsAppItem> windowsApps)
    {
        var tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddWords(string? text)
        {
            if (string.IsNullOrWhiteSpace(text)) return;
            tokens.Add(text.Trim());
            foreach (string part in text.Split([' ', '-', '_', '.', '(', ')'], StringSplitOptions.RemoveEmptyEntries))
            {
                if (part.Length >= 4)
                    tokens.Add(part);
            }
        }

        foreach (var p in installedPrograms)
        {
            AddWords(p.DisplayName);
            AddWords(p.Publisher);
            if (!string.IsNullOrWhiteSpace(p.InstallLocation))
                tokens.Add(Path.GetFileName(p.InstallLocation.TrimEnd('\\')));
        }

        foreach (var a in windowsApps)
        {
            AddWords(a.DisplayName);
            AddWords(a.Publisher);
            AddWords(a.PackageName);
        }

        try
        {
            foreach (var proc in Process.GetProcesses())
            {
                try { tokens.Add(proc.ProcessName); } catch { }
            }
        }
        catch
        {
        }

        return tokens;
    }

    private static bool MatchesActiveToken(string folderName, HashSet<string> activeTokens)
    {
        if (activeTokens.Contains(folderName)) return true;
        foreach (string tok in activeTokens)
        {
            if (tok.Length >= 4 &&
                (folderName.Contains(tok, StringComparison.OrdinalIgnoreCase) ||
                 tok.Contains(folderName, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }
        return false;
    }

    private static bool TryGetSmallLeftoverSize(string dir, long maxBytes, out long totalBytes)
    {
        totalBytes = 0;
        try
        {
            int files = 0;
            foreach (string file in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
            {
                string ext = Path.GetExtension(file);
                // Never treat folders containing executables/libraries as orphaned data leftovers
                if (ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
                    ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
                    ext.Equals(".sys", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                totalBytes += new FileInfo(file).Length;
                if (totalBytes > maxBytes || ++files > 25)
                    return false;
            }
            return files > 0;
        }
        catch
        {
            return false;
        }
    }

    private static bool IsDirectorySafelyEmpty(string path)
    {
        try
        {
            var stack = new Stack<string>();
            stack.Push(path);
            while (stack.Count > 0)
            {
                string current = stack.Pop();
                if (Directory.EnumerateFiles(current).Any())
                    return false;
                foreach (string sub in Directory.EnumerateDirectories(current))
                {
                    var subInfo = new DirectoryInfo(sub);
                    if ((subInfo.Attributes & FileAttributes.ReparsePoint) != 0)
                        return false;
                    stack.Push(sub);
                }
            }
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryDisableStartupEntry(HealthFindingItem finding)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(finding.RegistryValueName)) return false;
            using var baseKey = RegistryKey.OpenBaseKey(finding.RegistryHive, finding.RegistryView);
            using var key = baseKey.CreateSubKey(finding.TargetPath, writable: true);
            byte[] disabledBytes = new byte[12];
            disabledBytes[0] = 0x03;
            key.SetValue(finding.RegistryValueName, disabledBytes, RegistryValueKind.Binary);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TrySetConsentDeny(string subKeyPath)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(subKeyPath, writable: true);
            if (key is null) return false;
            key.SetValue("Value", "Deny", RegistryValueKind.String);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryDisableBackgroundApp(string subKeyPath)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(subKeyPath, writable: true);
            if (key is null) return false;
            key.SetValue("Disabled", 1, RegistryValueKind.DWord);
            key.SetValue("DisabledByUser", 1, RegistryValueKind.DWord);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryDisableNotification(string subKeyPath)
    {
        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(subKeyPath, writable: true);
            key.SetValue("Enabled", 0, RegistryValueKind.DWord);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryDeleteRegistryKey(RegistryHive hive, RegistryView view, string subKeyPath)
    {
        try
        {
            int idx = subKeyPath.LastIndexOf('\\');
            if (idx <= 0) return false;
            string parentPath = subKeyPath[..idx];
            string child = subKeyPath[(idx + 1)..];
            using var baseKey = RegistryKey.OpenBaseKey(hive, view);
            using var parent = baseKey.OpenSubKey(parentPath, writable: true);
            if (parent is null) return false;
            parent.DeleteSubKeyTree(child, throwOnMissingSubKey: false);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool TryDeleteRegistryValue(RegistryHive hive, RegistryView view, string subKeyPath, string? valueName)
    {
        if (string.IsNullOrWhiteSpace(valueName)) return false;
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
}
