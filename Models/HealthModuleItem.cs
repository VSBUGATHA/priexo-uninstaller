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
    DisableBackgroundApp,
    DisableNotification,
    DeleteRegistryKey,
    DeleteRegistryValue,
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
    private int _selectedIssueCount;
    private long _recoverableBytes;

    public required HealthCategory Category { get; init; }
    public required string Title { get; init; }
    public required string Description { get; init; }
    public required string IconGlyph { get; init; }

    public ObservableCollection<HealthFindingItem> Findings { get; } = [];

    public bool IsEnabled
    {
        get => _isEnabled;
        set
        {
            if (SetProperty(ref _isEnabled, value))
                RefreshCounts();
        }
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

    public int SelectedIssueCount
    {
        get => _selectedIssueCount;
        set => SetProperty(ref _selectedIssueCount, value);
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

    public void RefreshCounts()
    {
        IssueCount = Findings.Count;
        SelectedIssueCount = IsEnabled ? Findings.Count(f => f.IsSelected) : 0;
        RecoverableBytes = Findings.Where(f => IsEnabled && f.IsSelected).Sum(x => x.SizeBytes);

        if (Findings.Count == 0)
            return;

        string sizeSuffix = RecoverableBytes > 0
            ? $" • {SizeFormatter.FormatBytes(RecoverableBytes)}"
            : string.Empty;

        StatusText = $"{SelectedIssueCount} selected / {Findings.Count} total{sizeSuffix}";
    }
}
