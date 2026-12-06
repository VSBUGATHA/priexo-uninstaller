using System.Collections.Concurrent;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace PriexoUninstaller.Services;

public static class IconExtractorService
{
    private static readonly ConcurrentDictionary<string, ImageSource?> Cache = new(StringComparer.OrdinalIgnoreCase);

    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    private static extern uint ExtractIconEx(
        string lpszFile,
        int nIconIndex,
        IntPtr[]? phiconLarge,
        IntPtr[]? phiconSmall,
        uint nIcons);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public static ImageSource? GetProgramIcon(string? displayIcon, string? installLocation, string? uninstallString)
    {
        string? rawPath = FirstValidCandidate(displayIcon, uninstallString, installLocation);
        if (string.IsNullOrWhiteSpace(rawPath)) return null;

        return Cache.GetOrAdd(rawPath, key => ExtractFromSpec(key));
    }

    public static ImageSource? GetImageFileIcon(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath)) return null;
        return Cache.GetOrAdd(filePath, path =>
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                var bmp = new BitmapImage();
                bmp.BeginInit();
                bmp.CacheOption = BitmapCacheOption.OnLoad;
                bmp.DecodePixelWidth = 36;
                bmp.StreamSource = fs;
                bmp.EndInit();
                bmp.Freeze();
                return bmp;
            }
            catch
            {
                return null;
            }
        });
    }

    private static string? FirstValidCandidate(string? displayIcon, string? uninstallString, string? installLocation)
    {
        if (!string.IsNullOrWhiteSpace(displayIcon))
            return displayIcon.Trim();

        if (!string.IsNullOrWhiteSpace(installLocation) && Directory.Exists(installLocation))
        {
            try
            {
                var exe = Directory.EnumerateFiles(installLocation, "*.exe", SearchOption.TopDirectoryOnly)
                    .FirstOrDefault(f => !Path.GetFileName(f).StartsWith("unins", StringComparison.OrdinalIgnoreCase));
                if (exe is not null) return exe;
            }
            catch
            {
            }
        }

        if (!string.IsNullOrWhiteSpace(uninstallString))
        {
            string exe = ExtractExecutablePath(uninstallString);
            if (!string.IsNullOrWhiteSpace(exe) &&
                !exe.EndsWith("msiexec.exe", StringComparison.OrdinalIgnoreCase) &&
                File.Exists(exe))
            {
                return exe;
            }
        }

        return null;
    }

    private static ImageSource? ExtractFromSpec(string spec)
    {
        try
        {
            string path = spec.Trim();
            int iconIndex = 0;

            int comma = path.LastIndexOf(',');
            if (comma > 2 && int.TryParse(path[(comma + 1)..].Trim().Trim('"'), out int parsedIndex))
            {
                iconIndex = parsedIndex;
                path = path[..comma];
            }

            path = ExtractExecutablePath(path);
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                return null;

            if (path.EndsWith(".ico", StringComparison.OrdinalIgnoreCase) ||
                path.EndsWith(".png", StringComparison.OrdinalIgnoreCase))
            {
                return LoadBitmapFile(path);
            }

            var large = new IntPtr[1];
            uint extracted = ExtractIconEx(path, iconIndex, large, null, 1);
            if (extracted > 0 && large[0] != IntPtr.Zero)
            {
                try
                {
                    var src = Imaging.CreateBitmapSourceFromHIcon(
                        large[0],
                        Int32Rect.Empty,
                        BitmapSizeOptions.FromWidthAndHeight(32, 32));
                    src.Freeze();
                    return src;
                }
                finally
                {
                    DestroyIcon(large[0]);
                }
            }
        }
        catch
        {
        }
        return null;
    }

    private static ImageSource? LoadBitmapFile(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var bmp = new BitmapImage();
            bmp.BeginInit();
            bmp.CacheOption = BitmapCacheOption.OnLoad;
            bmp.DecodePixelWidth = 32;
            bmp.StreamSource = fs;
            bmp.EndInit();
            bmp.Freeze();
            return bmp;
        }
        catch
        {
            return null;
        }
    }

    public static string ExtractExecutablePath(string commandLine)
    {
        if (string.IsNullOrWhiteSpace(commandLine)) return string.Empty;
        string trimmed = Environment.ExpandEnvironmentVariables(commandLine.Trim());
        if (trimmed.StartsWith('"'))
        {
            int end = trimmed.IndexOf('"', 1);
            if (end > 1) return trimmed[1..end];
        }

        int exeIdx = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIdx >= 0) return trimmed[..(exeIdx + 4)].Trim('"');

        int space = trimmed.IndexOf(' ');
        return (space > 0 ? trimmed[..space] : trimmed).Trim('"');
    }
}
