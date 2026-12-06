using System.Windows.Media;
using Microsoft.Win32;
using PriexoUninstaller.Infrastructure;

namespace PriexoUninstaller.Models;

public sealed class InstalledProgram : ObservableObject
{
    private bool _isSelected;
    private ImageSource? _icon;

    public required string RegistryKeyName { get; init; }
    public required string RegistrySubKeyPath { get; init; }
    public required RegistryHive Hive { get; init; }
    public required RegistryView View { get; init; }

    public required string DisplayName { get; init; }
    public string Publisher { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public string DisplayIcon { get; init; } = string.Empty;
    public string InstallLocation { get; init; } = string.Empty;
    public string UninstallString { get; init; } = string.Empty;
    public string QuietUninstallString { get; init; } = string.Empty;
    public long EstimatedSizeBytes { get; init; }
    public DateTime? InstallDate { get; init; }
    public string DriveRoot { get; init; } = string.Empty;

    public string SizeDisplay => SizeFormatter.FormatBytes(EstimatedSizeBytes);
    public string InstallDateDisplay => InstallDate?.ToString("dd-MM-yyyy") ?? "—";
    public string RelativeDateDisplay => SizeFormatter.FormatRelativeDate(InstallDate);

    public string Subtitle
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(Publisher) && !string.IsNullOrWhiteSpace(Version))
                return $"{Publisher}  •  v{Version}";
            if (!string.IsNullOrWhiteSpace(Publisher))
                return Publisher;
            if (!string.IsNullOrWhiteSpace(Version))
                return $"v{Version}";
            return string.Empty;
        }
    }

    public bool IsSelected
    {
        get => _isSelected;
        set => SetProperty(ref _isSelected, value);
    }

    public ImageSource? Icon
    {
        get => _icon;
        set => SetProperty(ref _icon, value);
    }
}
