using System.Windows.Media;
using PriexoUninstaller.Infrastructure;

namespace PriexoUninstaller.Models;

public sealed class WindowsAppItem : ObservableObject
{
    private bool _isSelected;
    private ImageSource? _icon;
    private long _estimatedSizeBytes;

    public required string PackageFullName { get; init; }
    public required string PackageFamilyName { get; init; }
    public required string PackageName { get; init; }
    public required string DisplayName { get; init; }
    public string Publisher { get; init; } = string.Empty;
    public string Version { get; init; } = string.Empty;
    public string PackageRootFolder { get; init; } = string.Empty;
    public DateTime? InstallDate { get; init; }
    public bool IsRemovable { get; init; } = true;

    public long EstimatedSizeBytes
    {
        get => _estimatedSizeBytes;
        set
        {
            if (SetProperty(ref _estimatedSizeBytes, value))
                OnPropertyChanged(nameof(SizeDisplay));
        }
    }

    public string SizeDisplay => SizeFormatter.FormatBytes(EstimatedSizeBytes);
    public string InstallDateDisplay => InstallDate?.ToString("dd-MM-yyyy") ?? "—";
    public string RelativeDateDisplay => SizeFormatter.FormatRelativeDate(InstallDate);

    public string Subtitle
    {
        get
        {
            var baseText = !string.IsNullOrWhiteSpace(Version) ? $"v{Version}" : string.Empty;
            if (!string.IsNullOrWhiteSpace(Publisher))
                baseText = string.IsNullOrEmpty(baseText) ? Publisher : $"{Publisher}  •  {baseText}";
            if (!IsRemovable)
                baseText = string.IsNullOrEmpty(baseText) ? "System Protected" : $"{baseText}  •  System Protected";
            return baseText;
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
