using System.Diagnostics;
using System.IO;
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
                IconGlyph = "\uE74D"
            },
            new HealthModuleItem
            {
                Category = HealthCategory.SoftwareRedundantFiles,
                Title = "Software Redundant Files",
                Description = "Clean up temp files and privacy traces generated while using software",
                IconGlyph = "\uEA99"
            },
            new HealthModuleItem
            {
                Category = HealthCategory.SoftwareHibernation,
                Title = "Software Hibernation",
                Description = "Put software you're not using into sleep mode for a faster PC",
                IconGlyph = "\uE708"
            },
            new HealthModuleItem
            {
                Category = HealthCategory.SoftwarePermissions,
                Title = "Software Permissions",
                Description = "Detect hidden permissions and disable unneeded permissions",
                IconGlyph = "\uE72E"
            },
            new HealthModuleItem
            {
                Category = HealthCategory.DisturbingNotifications,
                Title = "Disturbing Notifications",
                Description = "Block popup notifications and unwanted ads from interrupting you",
                IconGlyph = "\uEA8F"
            },
            new HealthModuleItem
            {
                Category = HealthCategory.UninstallIssues,
                Title = "Programs with Uninstall Issues",
                Description = "Fix uninstall issues to uninstall programs easily",
                IconGlyph = "\uE90F"
            },
            new HealthModuleItem
            {
                Category = HealthCategory.InstallationFiles,
                Title = "Installation Files",
                Description = "Clean installation files to free up more disk space",
                IconGlyph = "\uE896"
            },
            new HealthModuleItem
            {
                Category = HealthCategory.MaliciousSoftwareExtensions,
                Title = "Malicious Software & Extensions",
                Description = "Remove malicious software and unwanted browser extensions",
                IconGlyph = "\uEA18"
            }
        ];
    }

    public async Task ScanModulesAsync(
        IReadOnlyList<HealthModuleItem> modules,
        IReadOnlyList<InstalledProgram> installedPrograms,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        foreach (var m in modules)
        {
            m.Findings.Clear();
            m.IssueCount = 0;
            m.RecoverableBytes = 0;
            m.StatusText = m.IsEnabled ? "Pending..." : "Skipped";
        }

        var enabled = modules.Where(m => m.IsEnabled).ToList();
        foreach (var module in enabled)
        {
            ct.ThrowIfCancellationRequested();
            progress?.Report($"Scanning {module.Title}...");
            module.StatusText = "Scanning...";

            List<HealthFindingItem> findings = await Task.Run(
                () => ScanSingleModule(module.Category, installedPrograms, ct), ct);
            await Task.Delay(75, ct);

            foreach (var f in findings)
                module.Findings.Add(f);

            module.IssueCount = findings.Count;
            module.RecoverableBytes = findings.Sum(x => x.SizeBytes);
            module.StatusText = findings.Count == 0
                ? "Healthy"
                : findings.Sum(x => x.SizeBytes) > 0
                    ? $"{findings.Count} issue(s) • {Infrastructure.SizeFormatter.FormatBytes(module.RecoverableBytes)}"
                    : $"{findings.Count} item(s) found";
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
                    HealthFixKind.DisableStartupEntry => TryDisableStartupEntry(f.TargetPath),
                    HealthFixKind.DenyPermission => TrySetConsentDeny(f.TargetPath),
                    HealthFixKind.DisableNotification => TryDisableNotification(f.TargetPath),
                    HealthFixKind.DeleteRegistryKey => TryDeleteRegistryKey(f.RegistryHive, f.RegistryView, f.TargetPath),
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
                }
            }
        }, ct);

        foreach (var (mod, finding) in fixedPairs)
        {
            mod.Findings.Remove(finding);
        }

        foreach (var mod in activeModules)
        {
            int hadFixed = fixedPairs.Count(p => ReferenceEquals(p.Module, mod));
            mod.IssueCount = mod.Findings.Count;
            mod.RecoverableBytes = mod.Findings.Sum(x => x.SizeBytes);
            if (mod.Findings.Count == 0 && hadFixed > 0)
                mod.StatusText = "Fixed";
            else if (mod.Findings.Count == 0)
                mod.StatusText = "Healthy";
            else
                mod.StatusText = $"{mod.Findings.Count} remaining";
        }

        return (fixedCount, freedBytes, failedCount);
    }

    private static List<HealthFindingItem> ScanSingleModule(
        HealthCategory category,
        IReadOnlyList<InstalledProgram> installedPrograms,
        CancellationToken ct)
    {
        return category switch
        {
            HealthCategory.UninstallationLeftovers => ScanUninstallationLeftovers(installedPrograms, ct),
            HealthCategory.SoftwareRedundantFiles => ScanRedundantFiles(ct),
            HealthCategory.SoftwareHibernation => ScanStartupHibernation(ct),
            HealthCategory.SoftwarePermissions => ScanSoftwarePermissions(ct),
            HealthCategory.DisturbingNotifications => ScanDisturbingNotifications(ct),
            HealthCategory.UninstallIssues => ScanBrokenUninstallEntries(installedPrograms, ct),
            HealthCategory.InstallationFiles => ScanInstallationFiles(ct),
            HealthCategory.MaliciousSoftwareExtensions => ScanSuspiciousStartupAndExtensions(ct),
            _ => []
        };
    }

    private static List<HealthFindingItem> ScanUninstallationLeftovers(
        IReadOnlyList<InstalledProgram> installedPrograms,
        CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        string[] roots = SafetyGuard.IsAdministrator()
            ? [
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
            ]
            : [
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
            ];

        string[] protectedSystemFolders =
        [
            "Microsoft", "Packages", "Windows", "Temp", "CrashDumps",
            "SoftwareDistribution", "ssh", "USOPrivate", "USOShared",
            "Package Cache", "NVIDIA", "Intel", "AMD", "Realtek",
            "A-Volute", "Dolby", "Windows Defender", "ConnectedDevicesPlatform",
            "D3DSCache", "Publishers", "PeerDistRepub", "Comms", "ElevatedDiagnostics"
        ];

        // Build set of active app/publisher words to avoid false positives
        var activeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in installedPrograms)
        {
            activeNames.Add(p.DisplayName);
            if (!string.IsNullOrWhiteSpace(p.Publisher))
                activeNames.Add(p.Publisher);
        }

        foreach (string root in roots)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
            try
            {
                foreach (string dir in Directory.EnumerateDirectories(root))
                {
                    ct.ThrowIfCancellationRequested();
                    string name = Path.GetFileName(dir);
                    if (SafetyGuard.IsProtectedPath(dir)) continue;

                    try
                    {
                        var di = new DirectoryInfo(dir);
                        if ((di.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        if (name.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) ||
                            name.StartsWith("regid.", StringComparison.OrdinalIgnoreCase) ||
                            name.StartsWith(".", StringComparison.OrdinalIgnoreCase) ||
                            protectedSystemFolders.Any(p => name.Equals(p, StringComparison.OrdinalIgnoreCase)) ||
                            activeNames.Any(a => a.Contains(name, StringComparison.OrdinalIgnoreCase)))
                        {
                            continue;
                        }

                        if (!IsDirectorySafelyEmpty(dir))
                            continue;

                        list.Add(new HealthFindingItem
                        {
                            Category = HealthCategory.UninstallationLeftovers,
                            FixKind = HealthFixKind.DeleteDirectory,
                            Name = $"{name} (empty leftover folder)",
                            Detail = dir,
                            TargetPath = dir,
                            SizeBytes = 0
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
            // Access denied or locked -> treat as NOT empty/not safe to remove
            return false;
        }
    }

    private static List<HealthFindingItem> ScanRedundantFiles(CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        string tempDir = Path.GetTempPath();
        string crashDumps = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "CrashDumps");

        var cutoff = DateTime.Now.AddDays(-2);

        if (Directory.Exists(tempDir))
        {
            try
            {
                foreach (string file in Directory.EnumerateFiles(tempDir, "*", SearchOption.TopDirectoryOnly))
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        var fi = new FileInfo(file);
                        if (fi.LastWriteTime < cutoff && fi.Length > 0)
                        {
                            list.Add(new HealthFindingItem
                            {
                                Category = HealthCategory.SoftwareRedundantFiles,
                                FixKind = HealthFixKind.DeleteFile,
                                Name = fi.Name,
                                Detail = fi.FullName,
                                TargetPath = fi.FullName,
                                SizeBytes = fi.Length
                            });
                        }
                    }
                    catch
                    {
                    }
                    if (list.Count >= 120) break;
                }
            }
            catch
            {
            }
        }

        if (Directory.Exists(crashDumps))
        {
            try
            {
                foreach (string dmp in Directory.EnumerateFiles(crashDumps, "*.dmp"))
                {
                    ct.ThrowIfCancellationRequested();
                    try
                    {
                        var fi = new FileInfo(dmp);
                        list.Add(new HealthFindingItem
                        {
                            Category = HealthCategory.SoftwareRedundantFiles,
                            FixKind = HealthFixKind.DeleteFile,
                            Name = $"Crash dump: {fi.Name}",
                            Detail = fi.FullName,
                            TargetPath = fi.FullName,
                            SizeBytes = fi.Length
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

        return list;
    }

    private static List<HealthFindingItem> ScanStartupHibernation(CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        const string runPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
        const string approvedPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";

        try
        {
            using var runKey = Registry.CurrentUser.OpenSubKey(runPath, writable: false);
            using var approvedKey = Registry.CurrentUser.OpenSubKey(approvedPath, writable: false);
            if (runKey is null) return list;

            foreach (string valueName in runKey.GetValueNames())
            {
                ct.ThrowIfCancellationRequested();
                if (string.IsNullOrWhiteSpace(valueName)) continue;

                // Skip critical OS security/audio entries
                if (valueName.Contains("SecurityHealth", StringComparison.OrdinalIgnoreCase) ||
                    valueName.Contains("OneDrive", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                // Check if already disabled in StartupApproved
                if (approvedKey?.GetValue(valueName) is byte[] raw && raw.Length >= 1 && (raw[0] & 0x01) != 0)
                    continue;

                string cmd = runKey.GetValue(valueName)?.ToString() ?? string.Empty;
                list.Add(new HealthFindingItem
                {
                    Category = HealthCategory.SoftwareHibernation,
                    FixKind = HealthFixKind.DisableStartupEntry,
                    Name = valueName,
                    Detail = $"Auto-start enabled: {cmd}",
                    TargetPath = valueName,
                    RegistryValueName = valueName,
                    SizeBytes = 0,
                    IsSelected = true
                });
            }
        }
        catch
        {
        }

        return list;
    }

    private static List<HealthFindingItem> ScanSoftwarePermissions(CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        string[] capabilities = ["location", "webcam", "microphone", "appDiagnostics"];
        const string baseConsent = @"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

        foreach (string cap in capabilities)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var capKey = Registry.CurrentUser.OpenSubKey($@"{baseConsent}\{cap}", writable: false);
                if (capKey is null) continue;

                foreach (string sub in capKey.GetSubKeyNames())
                {
                    if (sub.Equals("NonPackaged", StringComparison.OrdinalIgnoreCase)) continue;
                    try
                    {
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

    private static List<HealthFindingItem> ScanDisturbingNotifications(CancellationToken ct)
    {
        var list = new List<HealthFindingItem>();
        const string notifRoot = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Notifications\Settings";

        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(notifRoot, writable: false);
            if (key is null) return list;

            foreach (string sub in key.GetSubKeyNames())
            {
                ct.ThrowIfCancellationRequested();
                if (sub.StartsWith("Windows.SystemToast", StringComparison.OrdinalIgnoreCase))
                    continue;

                try
                {
                    using var appKey = key.OpenSubKey(sub, writable: false);
                    object? enabled = appKey?.GetValue("Enabled");
                    if (enabled is null || (enabled is int e && e != 0))
                    {
                        string friendly = sub.Contains('!') ? sub.Split('!')[0] : sub;
                        friendly = friendly.Split('_')[0];
                        list.Add(new HealthFindingItem
                        {
                            Category = HealthCategory.DisturbingNotifications,
                            FixKind = HealthFixKind.DisableNotification,
                            Name = friendly,
                            Detail = $@"Toast notifications enabled ({sub})",
                            TargetPath = $@"{notifRoot}\{sub}",
                            IsSelected = true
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
                            TargetPath = name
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

    private static bool TryDisableStartupEntry(string valueName)
    {
        try
        {
            const string approvedPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
            using var key = Registry.CurrentUser.CreateSubKey(approvedPath, writable: true);
            byte[] disabledBytes = new byte[12];
            disabledBytes[0] = 0x03; // Windows Task Manager "Disabled" marker
            key.SetValue(valueName, disabledBytes, RegistryValueKind.Binary);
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

    private static bool TryDisableNotification(string subKeyPath)
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(subKeyPath, writable: true);
            if (key is null) return false;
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
}
