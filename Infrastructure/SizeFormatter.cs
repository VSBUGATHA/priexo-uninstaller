namespace PriexoUninstaller.Infrastructure;

public static class SizeFormatter
{
    public static string FormatBytes(long bytes)
    {
        if (bytes <= 0) return "—";
        const double kb = 1024.0;
        const double mb = kb * 1024.0;
        const double gb = mb * 1024.0;
        if (bytes >= gb) return $"{bytes / gb:0.0} GB";
        if (bytes >= mb) return $"{bytes / mb:0.0} MB";
        if (bytes >= kb) return $"{bytes / kb:0.0} KB";
        return $"{bytes} B";
    }

    public static string FormatRelativeDate(DateTime? date)
    {
        if (date is null) return string.Empty;
        var d = date.Value.Date;
        var today = DateTime.Today;
        if (d == today) return "Today";
        if (d == today.AddDays(-1)) return "Yesterday";
        return d.ToString("dd-MM-yyyy");
    }
}
