using System.Collections.ObjectModel;
using Microsoft.Win32;
using PriexoUninstaller.Infrastructure;

namespace PriexoUninstaller.Models;

public enum HealthCategory
{
    UninstallationLeftovers,
    SoftwareRedundantFiles,
    SoftwareHibernation,
    SoftwarePermissions,
    DisturbingNotifications,
    UninstallIssues,
    InstallationFiles,
    MaliciousSoftwareExtensions
}

public enum HealthFixKind
{
    DeleteDirectory,
    DeleteFile,
    DisableStartupEntry,
    DenyPermission,
    DisableNotification,
    DeleteRegistryKey,
    RemoveBrowserExtension
}

public sealed class HealthFindingItem : ObservableObject
{
    private bool _isSelected = true;

    public required HealthCategory Category { get; init; }
    public required HealthFixKind FixKind { get; init; }
    public required string Name { get; init; }
    public required string Detail { get; init; }
    public required string TargetPath { get; init; }
    public long SizeBytes { get; init; }

    public RegistryHive RegistryHive { get; init; } = RegistryHive.CurrentUser;
    public RegistryView RegistryView { get; init; } = RegistryView.Default;
    public string? RegistryValueName { get; init; }

    public string SizeDisplay => SizeBytes > 0 ? SizeFormatter.FormatBytes(SizeBytes) : "Config";

    public bool IsSelected
    {
        get => _isSelected;
        set => SetProperty(ref _isSelected, value);
    }
}

public sealed class HealthModuleItem : ObservableObject
{
    private bool _isEnabled = true;
    private bool _isExpanded;
    private string _statusText = string.Empty;
    private int _issueCount;
    private long _recoverableBytes;

    public required HealthCategory Category { get; init; }
    public required string Title { get; init; }
    public required string Description { get; init; }
    public required string IconGlyph { get; init; }

    public ObservableCollection<HealthFindingItem> Findings { get; } = [];

    public bool IsEnabled
    {
        get => _isEnabled;
        set => SetProperty(ref _isEnabled, value);
    }

    public bool IsExpanded
    {
        get => _isExpanded;
        set => SetProperty(ref _isExpanded, value);
    }

    public string StatusText
    {
        get => _statusText;
        set => SetProperty(ref _statusText, value);
    }

    public int IssueCount
    {
        get => _issueCount;
        set
        {
            if (SetProperty(ref _issueCount, value))
                OnPropertyChanged(nameof(HasIssues));
        }
    }

    public long RecoverableBytes
    {
        get => _recoverableBytes;
        set
        {
            if (SetProperty(ref _recoverableBytes, value))
                OnPropertyChanged(nameof(RecoverableDisplay));
        }
    }

    public bool HasIssues => IssueCount > 0;
    public string RecoverableDisplay => RecoverableBytes > 0 ? SizeFormatter.FormatBytes(RecoverableBytes) : string.Empty;
}
