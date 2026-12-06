using Microsoft.Win32;
using PriexoUninstaller.Infrastructure;

namespace PriexoUninstaller.Models;

public enum LeftoverKind
{
    Folder,
    File,
    Shortcut,
    RegistryKey
}

public sealed class LeftoverItem : ObservableObject
{
    private bool _isSelected = true;

    public required LeftoverKind Kind { get; init; }
    public required string Path { get; init; }
    public required string Category { get; init; }
    public long SizeBytes { get; init; }
    public RegistryHive? Hive { get; init; }
    public RegistryView View { get; init; } = RegistryView.Default;
    public string? RegistrySubKey { get; init; }

    public string KindLabel => Kind switch
    {
        LeftoverKind.Folder => "Folder",
        LeftoverKind.File => "File",
        LeftoverKind.Shortcut => "Shortcut",
        LeftoverKind.RegistryKey => "Registry",
        _ => "Item"
    };

    public string SizeDisplay => Kind == LeftoverKind.RegistryKey ? "Key" : SizeFormatter.FormatBytes(SizeBytes);

    public bool IsSelected
    {
        get => _isSelected;
        set => SetProperty(ref _isSelected, value);
    }
}
