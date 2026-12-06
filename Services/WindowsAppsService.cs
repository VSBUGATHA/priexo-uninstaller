using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Xml.Linq;
using Microsoft.Win32;
using PriexoUninstaller.Models;

namespace PriexoUninstaller.Services;

public sealed class WindowsAppsService
{
    private const string PackagesRepoPath =
        @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";

    private const string InboxAppsPath =
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\InboxApplications";

    private static readonly string[] FrameworkPrefixes =
    [
        "Microsoft.NET.Native.",
        "Microsoft.VCLibs.",
        "Microsoft.UI.Xaml.",
        "Microsoft.WindowsAppRuntime.",
        "Microsoft.DirectX.",
        "Microsoft.Advertising.",
        "Microsoft.Services.Store.Engagement",
        "Microsoft.WinJS."
    ];

    [DllImport("shlwapi.dll", CharSet = CharSet.Unicode, PreserveSig = true)]
    private static extern int SHLoadIndirectString(
        string pszSource,
        StringBuilder pszOutBuf,
        int cchOutBuf,
        IntPtr ppvReserved);

    public Task<List<WindowsAppItem>> GetWindowsAppsAsync(CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            var results = new List<WindowsAppItem>();
            var seenFamilies = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var inboxFullNames = LoadInboxPackageNames();

            using var repoKey = Registry.CurrentUser.OpenSubKey(PackagesRepoPath, writable: false);
            if (repoKey is null) return results;

            foreach (string subName in repoKey.GetSubKeyNames())
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using var pkgKey = repoKey.OpenSubKey(subName, writable: false);
                    if (pkgKey is null) continue;

                    string rootFolder = (pkgKey.GetValue("PackageRootFolder") as string)?.Trim() ?? string.Empty;
                    if (string.IsNullOrEmpty(rootFolder)) continue;

                    // Keep user-facing WindowsApps packages; exclude internal SystemApps shell overlays
                    if (!rootFolder.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase))
                        continue;

                    string fullName = (pkgKey.GetValue("PackageID") as string)?.Trim() ?? subName;
                    var (pkgName, version, familyName) = ParsePackageFullName(fullName);

                    if (string.IsNullOrWhiteSpace(pkgName) ||
                        FrameworkPrefixes.Any(p => pkgName.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
                    {
                        continue;
                    }

                    string manifestPath = Path.Combine(rootFolder, "AppxManifest.xml");
                    var meta = ReadManifestMetadata(manifestPath);
                    if (meta.IsFramework || meta.IsResourcePackage)
                        continue;

                    if (!seenFamilies.Add(familyName))
                        continue;

                    string rawDisplay = (pkgKey.GetValue("DisplayName") as string)?.Trim() ?? string.Empty;
                    string displayName = ResolveDisplayName(rawDisplay, meta.DisplayName, fullName, pkgName);
                    string publisher = !string.IsNullOrWhiteSpace(meta.PublisherDisplayName)
                        ? meta.PublisherDisplayName
                        : CleanPublisherName(pkgName);

                    DateTime? installDate = null;
                    try
                    {
                        if (Directory.Exists(rootFolder))
                            installDate = Directory.GetCreationTime(rootFolder);
                    }
                    catch
                    {
                    }

                    bool isInboxCritical = inboxFullNames.Contains(fullName) &&
                        (pkgName.Equals("Microsoft.WindowsStore", StringComparison.OrdinalIgnoreCase) ||
                         pkgName.Equals("Microsoft.DesktopAppInstaller", StringComparison.OrdinalIgnoreCase));

                    results.Add(new WindowsAppItem
                    {
                        PackageFullName = fullName,
                        PackageFamilyName = familyName,
                        PackageName = pkgName,
                        DisplayName = displayName,
                        Publisher = publisher,
                        Version = version,
                        PackageRootFolder = rootFolder,
                        InstallDate = installDate,
                        IsRemovable = !isInboxCritical
                    });
                }
                catch
                {
                }
            }

            results.Sort((a, b) => string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase));
            return results;
        }, ct);
    }

    public async Task PopulateIconsAndSizesAsync(IReadOnlyList<WindowsAppItem> apps, CancellationToken ct = default)
    {
        await Task.Run(() =>
        {
            Parallel.ForEach(apps, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = ct }, app =>
            {
                ct.ThrowIfCancellationRequested();

                string manifestPath = Path.Combine(app.PackageRootFolder, "AppxManifest.xml");
                var meta = ReadManifestMetadata(manifestPath);
                if (!string.IsNullOrWhiteSpace(meta.LogoRelativePath))
                {
                    string? resolvedLogo = ResolveLogoFile(app.PackageRootFolder, meta.LogoRelativePath);
                    if (resolvedLogo is not null)
                    {
                        var icon = IconExtractorService.GetImageFileIcon(resolvedLogo);
                        if (icon is not null) app.Icon = icon;
                    }
                }
            });
        }, ct);

        // Compute sizes separately so icons appear immediately
        await Task.Run(() =>
        {
            Parallel.ForEach(apps, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = ct }, app =>
            {
                ct.ThrowIfCancellationRequested();
                long pkgSize = SafetyGuard.GetDirectorySizeSafe(app.PackageRootFolder, maxFiles: 6000);
                string localPkg = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "Packages",
                    app.PackageFamilyName);
                long dataSize = Directory.Exists(localPkg)
                    ? SafetyGuard.GetDirectorySizeSafe(localPkg, maxFiles: 4000)
                    : 0;

                long total = pkgSize + dataSize;
                if (total > 0)
                    app.EstimatedSizeBytes = total;
            });
        }, ct);
    }

    public async Task<(bool Success, string Message)> UninstallAppAsync(WindowsAppItem app, CancellationToken ct = default)
    {
        if (!app.IsRemovable)
            return (false, $"{app.DisplayName} is marked as a core system-protected Windows package.");

        try
        {
            string escaped = app.PackageFullName.Replace("'", "''");
            var psi = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"Remove-AppxPackage -Package '{escaped}' -ErrorAction Stop\"",
                UseShellExecute = false,
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                CreateNoWindow = true
            };

            using var proc = Process.Start(psi);
            if (proc is null)
                return (false, "Failed to launch PowerShell Remove-AppxPackage.");

            string stderr = await proc.StandardError.ReadToEndAsync(ct);
            await proc.WaitForExitAsync(ct);

            if (proc.ExitCode == 0)
                return (true, $"Removed {app.DisplayName}.");

            return (false, string.IsNullOrWhiteSpace(stderr)
                ? $"Remove-AppxPackage exited with code {proc.ExitCode}."
                : stderr.Trim());
        }
        catch (Exception ex)
        {
            return (false, ex.Message);
        }
    }

    public Task<List<LeftoverItem>> ScanAppLeftoversAsync(WindowsAppItem app, CancellationToken ct = default)
    {
        return Task.Run(() =>
        {
            ct.ThrowIfCancellationRequested();
            var list = new List<LeftoverItem>();
            string dataFolder = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Packages",
                app.PackageFamilyName);

            if (!SafetyGuard.IsProtectedPath(dataFolder) && Directory.Exists(dataFolder))
            {
                list.Add(new LeftoverItem
                {
                    Kind = LeftoverKind.Folder,
                    Category = "Windows App Data Leftover",
                    Path = dataFolder,
                    SizeBytes = SafetyGuard.GetDirectorySizeSafe(dataFolder)
                });
            }
            return list;
        }, ct);
    }

    private static HashSet<string> LoadInboxPackageNames()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(InboxAppsPath, writable: false);
            if (key is null) return set;
            foreach (string name in key.GetSubKeyNames())
                set.Add(name);
        }
        catch
        {
        }
        return set;
    }

    private static (string Name, string Version, string FamilyName) ParsePackageFullName(string fullName)
    {
        // Format: Name_Version_Arch_ResourceId_PublisherId
        string[] parts = fullName.Split('_');
        if (parts.Length >= 5)
        {
            string name = parts[0];
            string version = parts[1];
            string pubId = parts[^1];
            return (name, version, $"{name}_{pubId}");
        }
        return (fullName, string.Empty, fullName);
    }

    private static string ResolveDisplayName(
        string registryDisplayName,
        string manifestDisplayName,
        string packageFullName,
        string packageName)
    {
        foreach (string raw in new[] { registryDisplayName, manifestDisplayName })
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;

            if (!raw.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase) &&
                !raw.StartsWith("@{", StringComparison.OrdinalIgnoreCase))
            {
                return raw;
            }

            string indirect = raw.StartsWith("@{", StringComparison.OrdinalIgnoreCase)
                ? raw
                : $"@{{{packageFullName}?{raw}}}";

            string? resolved = TryLoadIndirectString(indirect);
            if (!string.IsNullOrWhiteSpace(resolved) &&
                !resolved.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
            {
                return resolved;
            }

            if (raw.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase))
            {
                string key = raw["ms-resource:".Length..].TrimStart('/');
                if (!key.Contains('/'))
                {
                    string alt = $"@{{{packageFullName}?ms-resource://{packageFullName.Split('_')[0]}/Resources/{key}}}";
                    resolved = TryLoadIndirectString(alt);
                    if (!string.IsNullOrWhiteSpace(resolved))
                        return resolved;
                }
            }
        }

        // Clean fallback from package name (e.g. Microsoft.WindowsCalculator -> Windows Calculator)
        int dot = packageName.IndexOf('.');
        string shortName = dot > 0 ? packageName[(dot + 1)..] : packageName;
        return SplitCamelCase(shortName);
    }

    private static string? TryLoadIndirectString(string indirect)
    {
        try
        {
            var sb = new StringBuilder(512);
            int hr = SHLoadIndirectString(indirect, sb, sb.Capacity, IntPtr.Zero);
            if (hr == 0)
            {
                string val = sb.ToString().Trim();
                if (!string.IsNullOrWhiteSpace(val))
                    return val;
            }
        }
        catch
        {
        }
        return null;
    }

    private static string SplitCamelCase(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) return text;
        var sb = new StringBuilder(text.Length + 8);
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (i > 0 && char.IsUpper(c) && char.IsLower(text[i - 1]))
                sb.Append(' ');
            sb.Append(c);
        }
        return sb.ToString();
    }

    private static string CleanPublisherName(string packageName)
    {
        int dot = packageName.IndexOf('.');
        return dot > 0 ? packageName[..dot] : string.Empty;
    }

    private sealed record ManifestMetadata(
        string DisplayName,
        string PublisherDisplayName,
        string LogoRelativePath,
        bool IsFramework,
        bool IsResourcePackage);

    private static ManifestMetadata ReadManifestMetadata(string manifestPath)
    {
        if (!File.Exists(manifestPath))
            return new ManifestMetadata(string.Empty, string.Empty, string.Empty, false, false);

        try
        {
            var doc = XDocument.Load(manifestPath);
            var root = doc.Root;
            if (root is null)
                return new ManifestMetadata(string.Empty, string.Empty, string.Empty, false, false);

            XElement? props = root.Elements().FirstOrDefault(e => e.Name.LocalName == "Properties");
            string displayName = props?.Elements().FirstOrDefault(e => e.Name.LocalName == "DisplayName")?.Value?.Trim() ?? string.Empty;
            string pubDisplay = props?.Elements().FirstOrDefault(e => e.Name.LocalName == "PublisherDisplayName")?.Value?.Trim() ?? string.Empty;
            string logo = props?.Elements().FirstOrDefault(e => e.Name.LocalName == "Logo")?.Value?.Trim() ?? string.Empty;

            bool isFramework = string.Equals(
                props?.Elements().FirstOrDefault(e => e.Name.LocalName == "Framework")?.Value?.Trim(),
                "true",
                StringComparison.OrdinalIgnoreCase);

            bool isResource = string.Equals(
                props?.Elements().FirstOrDefault(e => e.Name.LocalName == "ResourcePackage")?.Value?.Trim(),
                "true",
                StringComparison.OrdinalIgnoreCase);

            // Prefer Square44x44Logo from VisualElements if available
            var visualElements = root.Descendants().FirstOrDefault(e => e.Name.LocalName == "VisualElements");
            string? sq44 = visualElements?.Attributes().FirstOrDefault(a => a.Name.LocalName == "Square44x44Logo")?.Value?.Trim();
            if (!string.IsNullOrWhiteSpace(sq44))
                logo = sq44;

            return new ManifestMetadata(displayName, pubDisplay, logo, isFramework, isResource);
        }
        catch
        {
            return new ManifestMetadata(string.Empty, string.Empty, string.Empty, false, false);
        }
    }

    private static string? ResolveLogoFile(string rootFolder, string relativeLogoPath)
    {
        string rel = relativeLogoPath.Replace('/', '\\').TrimStart('\\');
        string exact = Path.Combine(rootFolder, rel);
        if (File.Exists(exact)) return exact;

        string? dir = Path.GetDirectoryName(exact);
        string stem = Path.GetFileNameWithoutExtension(exact);
        string ext = Path.GetExtension(exact);
        if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return null;

        try
        {
            string[] preferredSuffixes =
            [
                ".targetsize-48_altform-unplated",
                ".targetsize-48",
                ".targetsize-32_altform-unplated",
                ".targetsize-32",
                ".scale-150",
                ".scale-125",
                ".scale-100",
                ".scale-200"
            ];

            foreach (string suffix in preferredSuffixes)
            {
                string candidate = Path.Combine(dir, stem + suffix + ext);
                if (File.Exists(candidate)) return candidate;
            }

            return Directory.EnumerateFiles(dir, $"{stem}*{ext}").FirstOrDefault();
        }
        catch
        {
            return null;
        }
    }
}
