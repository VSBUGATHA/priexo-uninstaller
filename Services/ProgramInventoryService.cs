using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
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
                            string installLoc = CleanDirectoryPath(appKey.GetValue("InstallLocation") as string);
                            if (string.IsNullOrEmpty(installLoc))
                            {
                                string exeGuess = IconExtractorService.ExtractExecutablePath(
                                    !string.IsNullOrEmpty(displayIcon) ? displayIcon : uninstall ?? string.Empty);
                                if (!string.IsNullOrEmpty(exeGuess) &&
                                    !exeGuess.EndsWith("msiexec.exe", StringComparison.OrdinalIgnoreCase) &&
                                    File.Exists(exeGuess))
                                {
                                    string? parent = Path.GetDirectoryName(exeGuess);
                                    if (!SafetyGuard.IsProtectedPath(parent))
                                        installLoc = parent ?? string.Empty;
                                }
                            }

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
                            // Skip unreadable subkeys
                        }
                    }
                }
                catch
                {
                    // Skip unreadable registry view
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
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                UseShellExecute = true
            };

            Process? proc = null;
            try
            {
                proc = Process.Start(psi);
            }
            catch (System.ComponentModel.Win32Exception ex) when (ex.NativeErrorCode == 740) // ERROR_ELEVATION_REQUIRED
            {
                psi.Verb = "runas";
                proc = Process.Start(psi);
            }

            if (proc is null)
                return (false, "Uninstaller process could not be started.");

            await proc.WaitForExitAsync(ct);

            // Inno Setup / NSIS often spawn a temp copy and exit quickly; wait briefly if still cleaning up
            await Task.Delay(700, ct);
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

    public Task<List<LeftoverItem>> ScanLeftoversAsync(InstalledProgram program, CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            var leftovers = new List<LeftoverItem>();
            var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            // 1. Check original uninstall registry key if still present
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(program.Hive, program.View);
                using var existing = baseKey.OpenSubKey(program.RegistrySubKeyPath, writable: false);
                if (existing is not null)
                {
                    string hivePrefix = program.Hive == RegistryHive.LocalMachine ? "HKLM" : "HKCU";
                    leftovers.Add(new LeftoverItem
                    {
                        Kind = LeftoverKind.RegistryKey,
                        Category = "Uninstall Registry Entry",
                        Path = $@"{hivePrefix}\{program.RegistrySubKeyPath}",
                        Hive = program.Hive,
                        View = program.View,
                        RegistrySubKey = program.RegistrySubKeyPath
                    });
                }
            }
            catch
            {
            }

            // 2. Check InstallLocation folder
            if (!string.IsNullOrWhiteSpace(program.InstallLocation) &&
                !SafetyGuard.IsProtectedPath(program.InstallLocation) &&
                Directory.Exists(program.InstallLocation))
            {
                string full = Path.GetFullPath(program.InstallLocation);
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

            // 3. Scan AppData / LocalAppData / ProgramData for exact app name matches (safe length >= 4)
            var searchTokens = BuildSafeMatchNames(program.DisplayName, program.Publisher);
            if (searchTokens.Count > 0)
            {
                string[] roots =
                [
                    Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
                ];

                foreach (string root in roots)
                {
                    ct.ThrowIfCancellationRequested();
                    if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;

                    try
                    {
                        foreach (string dir in Directory.EnumerateDirectories(root))
                        {
                            string dirName = Path.GetFileName(dir);
                            if (IsProtectedVendorFolder(dirName)) continue;

                            if (searchTokens.Any(t => dirName.Equals(t, StringComparison.OrdinalIgnoreCase)))
                            {
                                string full = Path.GetFullPath(dir);
                                if (!SafetyGuard.IsProtectedPath(full) && seenPaths.Add(full))
                                {
                                    leftovers.Add(new LeftoverItem
                                    {
                                        Kind = LeftoverKind.Folder,
                                        Category = "App Data Leftover",
                                        Path = full,
                                        SizeBytes = SafetyGuard.GetDirectorySizeSafe(full)
                                    });
                                }
                            }
                            else if (!string.IsNullOrWhiteSpace(program.Publisher) &&
                                     dirName.Equals(program.Publisher.Trim(), StringComparison.OrdinalIgnoreCase))
                            {
                                // Check inside Publisher folder for matching app subfolder
                                foreach (string sub in Directory.EnumerateDirectories(dir))
                                {
                                    string subName = Path.GetFileName(sub);
                                    if (searchTokens.Any(t => subName.Equals(t, StringComparison.OrdinalIgnoreCase)))
                                    {
                                        string full = Path.GetFullPath(sub);
                                        if (!SafetyGuard.IsProtectedPath(full) && seenPaths.Add(full))
                                        {
                                            leftovers.Add(new LeftoverItem
                                            {
                                                Kind = LeftoverKind.Folder,
                                                Category = "App Data Leftover",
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

                // 4. Scan HKCU\Software\<AppName> and HKLM\SOFTWARE\<AppName>
                foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
                {
                    try
                    {
                        using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
                        using var swKey = baseKey.OpenSubKey("SOFTWARE", writable: false);
                        if (swKey is null) continue;
                        string hivePrefix = hive == RegistryHive.LocalMachine ? "HKLM" : "HKCU";

                        foreach (string sub in swKey.GetSubKeyNames())
                        {
                            if (IsProtectedVendorFolder(sub)) continue;
                            if (searchTokens.Any(t => sub.Equals(t, StringComparison.OrdinalIgnoreCase)))
                            {
                                string keyPath = $@"SOFTWARE\{sub}";
                                leftovers.Add(new LeftoverItem
                                {
                                    Kind = LeftoverKind.RegistryKey,
                                    Category = "Software Registry Key",
                                    Path = $@"{hivePrefix}\{keyPath}",
                                    Hive = hive,
                                    View = RegistryView.Registry64,
                                    RegistrySubKey = keyPath
                                });
                            }
                        }
                    }
                    catch
                    {
                    }
                }

                // 5. Scan Start Menu & Desktop shortcuts matching DisplayName
                string[] shortcutRoots =
                [
                    Environment.GetFolderPath(Environment.SpecialFolder.StartMenu),
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu),
                    Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                    Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory)
                ];

                foreach (string sRoot in shortcutRoots)
                {
                    if (string.IsNullOrWhiteSpace(sRoot) || !Directory.Exists(sRoot)) continue;
                    try
                    {
                        foreach (string lnk in Directory.EnumerateFiles(sRoot, "*.lnk", SearchOption.AllDirectories))
                        {
                            string baseName = Path.GetFileNameWithoutExtension(lnk);
                            if (searchTokens.Any(t => baseName.Equals(t, StringComparison.OrdinalIgnoreCase)))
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
            }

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

            foreach (var item in items.Where(x => x.IsSelected))
            {
                ct.ThrowIfCancellationRequested();
                bool ok = false;

                switch (item.Kind)
                {
                    case LeftoverKind.Folder:
                        ok = SafetyGuard.TryDeleteDirectorySafe(item.Path);
                        break;
                    case LeftoverKind.File:
                    case LeftoverKind.Shortcut:
                        ok = SafetyGuard.TryDeleteFileSafe(item.Path);
                        break;
                    case LeftoverKind.RegistryKey:
                        if (item.Hive.HasValue && !string.IsNullOrWhiteSpace(item.RegistrySubKey))
                        {
                            ok = TryDeleteRegistrySubKey(item.Hive.Value, item.View, item.RegistrySubKey);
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

    private static List<string> BuildSafeMatchNames(string displayName, string publisher)
    {
        var tokens = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string cleaned = StripVersionSuffix(displayName).Trim();
        if (cleaned.Length >= 4) tokens.Add(cleaned);
        if (displayName.Trim().Length >= 4) tokens.Add(displayName.Trim());

        // Remove common suffixes like "(x64)", "(64-bit)"
        int paren = cleaned.IndexOf('(');
        if (paren > 4)
        {
            string noParen = cleaned[..paren].Trim();
            if (noParen.Length >= 4) tokens.Add(noParen);
        }

        // Remove publisher prefix if included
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
               name.Equals("Packages", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Classes", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Policies", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Temp", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Google", StringComparison.OrdinalIgnoreCase) ||
               name.Equals("Mozilla", StringComparison.OrdinalIgnoreCase);
    }

    private static (string FileName, string Arguments) ParseCommand(string rawCmd, string regKeyName, bool preferQuiet)
    {
        string cmd = Environment.ExpandEnvironmentVariables(rawCmd.Trim());

        // Handle MSI installers cleanly: MsiExec.exe /I{GUID} -> MsiExec.exe /X{GUID}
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
