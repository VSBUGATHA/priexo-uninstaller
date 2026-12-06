using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace PriexoUninstaller.Services;

public static class SafetyGuard
{
    private const uint DeleteAccess = 0x00010000;
    private const uint FileShareAll = 0x00000001 | 0x00000002 | 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint MoveFileDelayUntilReboot = 0x00000004;
    private static readonly IntPtr InvalidHandleValue = new(-1);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileExW(
        string lpExistingFileName,
        string? lpNewFileName,
        uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    private static readonly HashSet<string> ProtectedPaths = BuildProtectedPaths();

    private static HashSet<string> BuildProtectedPaths()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void Add(string? p)
        {
            if (string.IsNullOrWhiteSpace(p)) return;
            try
            {
                set.Add(Path.GetFullPath(p).TrimEnd('\\'));
            }
            catch
            {
                // Ignore invalid environment paths
            }
        }

        foreach (var drive in DriveInfo.GetDrives())
            Add(drive.RootDirectory.FullName);

        Add(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.System));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.SystemX86));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.MyPictures));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.MyVideos));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.MyMusic));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Common Files"));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Common Files"));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs"));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Package Cache"));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Package Cache"));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WindowsApps"));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SystemApps"));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "WinSxS"));

        return set;
    }

    public static bool IsProtectedPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return true;
        try
        {
            string full = Path.GetFullPath(path).TrimEnd('\\');
            if (full.Length <= 3) return true; // Drive root
            if (ProtectedPaths.Contains(full)) return true;

            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
            if (full.StartsWith(winDir + "\\System32", StringComparison.OrdinalIgnoreCase) ||
                full.StartsWith(winDir + "\\SysWOW64", StringComparison.OrdinalIgnoreCase) ||
                full.StartsWith(winDir + "\\WinSxS", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // Protect personal user folders from accidental recursive deletion
            string[] personalRoots =
            [
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),
                Environment.GetFolderPath(Environment.SpecialFolder.MyVideos),
                Environment.GetFolderPath(Environment.SpecialFolder.MyMusic)
            ];

            foreach (var root in personalRoots)
            {
                if (!string.IsNullOrWhiteSpace(root) &&
                    full.StartsWith(root.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }
        catch
        {
            return true;
        }
    }

    public static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static long GetDirectorySizeSafe(string path, int maxFiles = 15_000)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path)) return 0;
        long total = 0;
        int seen = 0;
        var stack = new Stack<string>();
        stack.Push(path);

        while (stack.Count > 0 && seen < maxFiles)
        {
            string current = stack.Pop();
            try
            {
                var di = new DirectoryInfo(current);
                if ((di.Attributes & FileAttributes.ReparsePoint) != 0)
                    continue;

                foreach (var fi in di.EnumerateFiles())
                {
                    total += fi.Length;
                    if (++seen >= maxFiles) break;
                }

                foreach (var sub in di.EnumerateDirectories())
                {
                    if ((sub.Attributes & FileAttributes.ReparsePoint) == 0)
                        stack.Push(sub.FullName);
                }
            }
            catch
            {
                // Skip inaccessible subdirectories
            }
        }
        return total;
    }

    public static bool TryDeleteDirectorySafe(string path)
    {
        if (IsProtectedPath(path) || !Directory.Exists(path)) return false;
        try
        {
            Directory.Delete(path, recursive: true);
            return true;
        }
        catch
        {
            // Try clearing read-only attributes on individual files
            try
            {
                foreach (var file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
                {
                    try
                    {
                        File.SetAttributes(file, FileAttributes.Normal);
                        File.Delete(file);
                    }
                    catch
                    {
                    }
                }
                Directory.Delete(path, recursive: true);
                return !Directory.Exists(path);
            }
            catch
            {
                return false;
            }
        }
    }

    public static bool TryDeleteFileSafe(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return false;
        try
        {
            string? dir = Path.GetDirectoryName(path);
            if (dir is not null)
            {
                string winSys = Environment.GetFolderPath(Environment.SpecialFolder.System);
                if (dir.Equals(winSys, StringComparison.OrdinalIgnoreCase))
                    return false;
            }

            File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static bool TryScheduleDeleteOnReboot(string path)
    {
        if (IsProtectedPath(path)) return false;
        try
        {
            return MoveFileExW(path, null, MoveFileDelayUntilReboot);
        }
        catch
        {
            return false;
        }
    }

    public static bool CanDeleteFile(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return false;
        try
        {
            string? dir = Path.GetDirectoryName(path);
            if (dir is not null)
            {
                string winSys = Environment.GetFolderPath(Environment.SpecialFolder.System);
                if (dir.Equals(winSys, StringComparison.OrdinalIgnoreCase))
                    return false;
            }

            // Check exact DELETE access + exclusive test to avoid flagging files locked by running processes
            IntPtr h = CreateFileW(path, DeleteAccess, FileShareAll, IntPtr.Zero, OpenExisting, 0, IntPtr.Zero);
            if (h == InvalidHandleValue)
                return false;
            CloseHandle(h);

            using var fs = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static bool CanDeleteDirectory(string path)
    {
        if (IsProtectedPath(path) || !Directory.Exists(path)) return false;
        try
        {
            IntPtr h = CreateFileW(path, DeleteAccess, FileShareAll, IntPtr.Zero, OpenExisting, FileFlagBackupSemantics, IntPtr.Zero);
            if (h == InvalidHandleValue)
                return false;
            CloseHandle(h);

            int checkedFiles = 0;
            foreach (string file in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories))
            {
                if (!CanDeleteFile(file))
                    return false;
                if (++checkedFiles >= 200) break;
            }
            return true;
        }
        catch
        {
            return false;
        }
    }
}
