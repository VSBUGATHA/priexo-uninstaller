using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Input;
using PriexoUninstaller.Infrastructure;
using PriexoUninstaller.Models;
using PriexoUninstaller.Services;

namespace PriexoUninstaller.ViewModels;

public enum AppSection
{
    Programs,
    SoftwareHealth,
    WindowsApps
}

public enum UninstallModalStage
{
    None,
    ConfirmUninstall,
    RunningUninstall,
    ReviewLeftovers,
    Completed
}

public sealed class MainViewModel : ObservableObject
{
    private readonly ProgramInventoryService _programService = new();
    private readonly SoftwareHealthService _healthService = new();
    private readonly WindowsAppsService _windowsAppsService = new();

    private readonly List<InstalledProgram> _allPrograms = [];
    private readonly List<WindowsAppItem> _allWindowsApps = [];

    private AppSection _activeSection = AppSection.Programs;
    private string _searchQuery = string.Empty;
    private string _selectedDrive = "All drives";
    private string _selectedProgramSort = "Name (A–Z)";
    private string _selectedWindowsAppSort = "Name (A–Z)";
    private bool _isLoadingPrograms;
    private bool _isLoadingWindowsApps;
    private bool _isScanningHealth;
    private bool _isFixingHealth;
    private bool _hasScannedHealth;
    private DateTime? _lastHealthScanTime;
    private string _healthSummaryHeadline = "Need a scan";
    private string _healthSummaryDetail = "Analyze and fix software issues to improve performance and reduce security risks.";
    private string _healthStatusMetric = "Ready to scan";
    private string _statusMessage = string.Empty;

    // Modal overlay state for Uninstall & Leftover Cleanup
    private UninstallModalStage _modalStage = UninstallModalStage.None;
    private string _modalTitle = string.Empty;
    private string _modalSubtitle = string.Empty;
    private string _modalProgressText = string.Empty;
    private bool _scanLeftoversAfterUninstall = true;
    private bool _preferQuietUninstall;
    private List<InstalledProgram> _pendingPrograms = [];
    private List<WindowsAppItem> _pendingWindowsApps = [];

    public MainViewModel()
    {
        DriveFilters = ["All drives"];
        SortOptions = ["Name (A–Z)", "Name (Z–A)", "Size (Largest)", "Install Date (Newest)"];

        FilteredPrograms = [];
        RecentPrograms = [];
        FilteredWindowsApps = [];
        RecentWindowsApps = [];
        HealthModules = new ObservableCollection<HealthModuleItem>(SoftwareHealthService.CreateDefaultModules());
        foreach (var mod in HealthModules)
        {
            mod.PropertyChanged += HealthModule_PropertyChanged;
            mod.Findings.CollectionChanged += HealthFindings_CollectionChanged;
        }
        DetectedLeftovers = [];

        SelectSectionCommand = new RelayCommand(p =>
        {
            if (p is AppSection sec)
                ActiveSection = sec;
        });

        RefreshCommand = new AsyncRelayCommand(RefreshActiveSectionAsync);
        ClearSearchCommand = new RelayCommand(() => SearchQuery = string.Empty);

        UninstallSelectedProgramsCommand = new RelayCommand(
            () => OpenProgramUninstallModal(_allPrograms.Where(x => x.IsSelected).ToList()),
            () => _allPrograms.Any(x => x.IsSelected));

        UninstallSingleProgramCommand = new RelayCommand(p =>
        {
            if (p is InstalledProgram prog)
                OpenProgramUninstallModal([prog]);
        });

        UninstallSelectedWindowsAppsCommand = new RelayCommand(
            () => OpenWindowsAppUninstallModal(_allWindowsApps.Where(x => x.IsSelected).ToList()),
            () => _allWindowsApps.Any(x => x.IsSelected));

        UninstallSingleWindowsAppCommand = new RelayCommand(p =>
        {
            if (p is WindowsAppItem app && app.IsRemovable)
                OpenWindowsAppUninstallModal([app]);
        });

        OpenInstallFolderCommand = new RelayCommand(p =>
        {
            if (p is InstalledProgram prog && !string.IsNullOrWhiteSpace(prog.InstallLocation) && Directory.Exists(prog.InstallLocation))
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{prog.InstallLocation}\"") { UseShellExecute = true });
        });

        ScanHealthCommand = new AsyncRelayCommand(RunHealthScanAsync, () => !IsBusyHealth);
        FixHealthCommand = new AsyncRelayCommand(ApplyHealthFixesAsync, () => !IsBusyHealth && SelectedHealthIssuesCount > 0);

        CancelModalCommand = new RelayCommand(() =>
        {
            if (ModalStage != UninstallModalStage.RunningUninstall)
                ModalStage = UninstallModalStage.None;
        });

        ConfirmUninstallCommand = new AsyncRelayCommand(ExecutePendingUninstallAsync);
        CleanLeftoversCommand = new AsyncRelayCommand(ExecuteLeftoverCleanupAsync);
        SkipLeftoversCommand = new RelayCommand(() =>
        {
            ModalStage = UninstallModalStage.Completed;
            ModalTitle = "Uninstall Complete";
            ModalProgressText = "Uninstallation finished. Leftover cleanup was skipped.";
        });
        CloseModalCommand = new RelayCommand(() => ModalStage = UninstallModalStage.None);

        RestartAsAdminCommand = new RelayCommand(RestartAsAdministrator, () => !IsAdministrator);
    }

    public bool IsAdministrator => SafetyGuard.IsAdministrator();
    public string AdminButtonLabel => IsAdministrator ? "Admin" : "Run as Admin";

    public ObservableCollection<string> DriveFilters { get; }
    public ObservableCollection<string> SortOptions { get; }

    public ObservableCollection<InstalledProgram> FilteredPrograms { get; }
    public ObservableCollection<InstalledProgram> RecentPrograms { get; }

    public ObservableCollection<WindowsAppItem> FilteredWindowsApps { get; }
    public ObservableCollection<WindowsAppItem> RecentWindowsApps { get; }

    public ObservableCollection<HealthModuleItem> HealthModules { get; }
    public ObservableCollection<LeftoverItem> DetectedLeftovers { get; }

    public ICommand SelectSectionCommand { get; }
    public ICommand RefreshCommand { get; }
    public ICommand ClearSearchCommand { get; }
    public ICommand UninstallSelectedProgramsCommand { get; }
    public ICommand UninstallSingleProgramCommand { get; }
    public ICommand UninstallSelectedWindowsAppsCommand { get; }
    public ICommand UninstallSingleWindowsAppCommand { get; }
    public ICommand OpenInstallFolderCommand { get; }
    public ICommand ScanHealthCommand { get; }
    public ICommand FixHealthCommand { get; }
    public ICommand CancelModalCommand { get; }
    public ICommand ConfirmUninstallCommand { get; }
    public ICommand CleanLeftoversCommand { get; }
    public ICommand SkipLeftoversCommand { get; }
    public ICommand CloseModalCommand { get; }
    public ICommand RestartAsAdminCommand { get; }

    public AppSection ActiveSection
    {
        get => _activeSection;
        set
        {
            if (SetProperty(ref _activeSection, value))
            {
                OnPropertyChanged(nameof(IsProgramsActive));
                OnPropertyChanged(nameof(IsSoftwareHealthActive));
                OnPropertyChanged(nameof(IsWindowsAppsActive));
                OnPropertyChanged(nameof(SearchPlaceholder));
                ApplyFilters();
                if (value == AppSection.WindowsApps && _allWindowsApps.Count == 0 && !IsLoadingWindowsApps)
                {
                    _ = LoadWindowsAppsAsync();
                }
            }
        }
    }

    public bool IsProgramsActive
    {
        get => ActiveSection == AppSection.Programs;
        set { if (value) ActiveSection = AppSection.Programs; }
    }

    public bool IsSoftwareHealthActive
    {
        get => ActiveSection == AppSection.SoftwareHealth;
        set { if (value) ActiveSection = AppSection.SoftwareHealth; }
    }

    public bool IsWindowsAppsActive
    {
        get => ActiveSection == AppSection.WindowsApps;
        set { if (value) ActiveSection = AppSection.WindowsApps; }
    }

    public string SearchPlaceholder => ActiveSection switch
    {
        AppSection.Programs => "Search all installed programs...",
        AppSection.SoftwareHealth => "Filter health check options...",
        AppSection.WindowsApps => "Search all Windows apps...",
        _ => "Search..."
    };

    public string SearchQuery
    {
        get => _searchQuery;
        set
        {
            if (SetProperty(ref _searchQuery, value))
                ApplyFilters();
        }
    }

    public string SelectedDrive
    {
        get => _selectedDrive;
        set
        {
            if (SetProperty(ref _selectedDrive, value))
                ApplyProgramFilters();
        }
    }

    public string SelectedProgramSort
    {
        get => _selectedProgramSort;
        set
        {
            if (SetProperty(ref _selectedProgramSort, value))
                ApplyProgramFilters();
        }
    }

    public string SelectedWindowsAppSort
    {
        get => _selectedWindowsAppSort;
        set
        {
            if (SetProperty(ref _selectedWindowsAppSort, value))
                ApplyWindowsAppFilters();
        }
    }

    public bool IsLoadingPrograms
    {
        get => _isLoadingPrograms;
        set => SetProperty(ref _isLoadingPrograms, value);
    }

    public bool IsLoadingWindowsApps
    {
        get => _isLoadingWindowsApps;
        set => SetProperty(ref _isLoadingWindowsApps, value);
    }

    public bool IsScanningHealth
    {
        get => _isScanningHealth;
        set
        {
            if (SetProperty(ref _isScanningHealth, value))
            {
                OnPropertyChanged(nameof(IsBusyHealth));
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsFixingHealth
    {
        get => _isFixingHealth;
        set
        {
            if (SetProperty(ref _isFixingHealth, value))
            {
                OnPropertyChanged(nameof(IsBusyHealth));
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsBusyHealth => IsScanningHealth || IsFixingHealth;

    public bool HasScannedHealth
    {
        get => _hasScannedHealth;
        set => SetProperty(ref _hasScannedHealth, value);
    }

    public string HealthSummaryHeadline
    {
        get => _healthSummaryHeadline;
        set => SetProperty(ref _healthSummaryHeadline, value);
    }

    public string HealthSummaryDetail
    {
        get => _healthSummaryDetail;
        set => SetProperty(ref _healthSummaryDetail, value);
    }

    public string HealthStatusMetric
    {
        get => _healthStatusMetric;
        set => SetProperty(ref _healthStatusMetric, value);
    }

    public string StatusMessage
    {
        get => _statusMessage;
        set => SetProperty(ref _statusMessage, value);
    }

    public int TotalProgramsCount => FilteredPrograms.Count;
    public int SelectedProgramsCount => _allPrograms.Count(p => p.IsSelected);
    public string ProgramsUninstallButtonText => SelectedProgramsCount > 0 ? $"Uninstall ({SelectedProgramsCount})" : "Uninstall";

    public int TotalWindowsAppsCount => FilteredWindowsApps.Count;
    public int SelectedWindowsAppsCount => _allWindowsApps.Count(a => a.IsSelected);
    public string WindowsAppsUninstallButtonText => SelectedWindowsAppsCount > 0 ? $"Uninstall ({SelectedWindowsAppsCount})" : "Uninstall";

    public int TotalHealthIssues => HealthModules.Sum(m => m.IssueCount);
    public int SelectedHealthIssuesCount => HealthModules
        .Where(m => m.IsEnabled)
        .SelectMany(m => m.Findings)
        .Count(f => f.IsSelected);
    public string FixHealthButtonText => SelectedHealthIssuesCount > 0
        ? $"Fix Selected ({SelectedHealthIssuesCount})"
        : "Fix Selected";
    public bool CanFixHealth => HasScannedHealth && TotalHealthIssues > 0;

    public bool? AllProgramsSelected
    {
        get
        {
            if (FilteredPrograms.Count == 0) return false;
            int sel = FilteredPrograms.Count(p => p.IsSelected);
            if (sel == 0) return false;
            if (sel == FilteredPrograms.Count) return true;
            return null;
        }
        set
        {
            bool target = value ?? false;
            foreach (var p in FilteredPrograms)
                p.IsSelected = target;
            OnPropertyChanged(nameof(AllProgramsSelected));
            UpdateProgramSelectionStats();
        }
    }

    public bool? AllWindowsAppsSelected
    {
        get
        {
            var removable = FilteredWindowsApps.Where(a => a.IsRemovable).ToList();
            if (removable.Count == 0) return false;
            int sel = removable.Count(a => a.IsSelected);
            if (sel == 0) return false;
            if (sel == removable.Count) return true;
            return null;
        }
        set
        {
            bool target = value ?? false;
            foreach (var a in FilteredWindowsApps.Where(x => x.IsRemovable))
                a.IsSelected = target;
            OnPropertyChanged(nameof(AllWindowsAppsSelected));
            UpdateWindowsAppSelectionStats();
        }
    }

    public UninstallModalStage ModalStage
    {
        get => _modalStage;
        set
        {
            if (SetProperty(ref _modalStage, value))
            {
                OnPropertyChanged(nameof(IsModalVisible));
                OnPropertyChanged(nameof(IsConfirmStage));
                OnPropertyChanged(nameof(IsRunningStage));
                OnPropertyChanged(nameof(IsReviewLeftoversStage));
                OnPropertyChanged(nameof(IsCompletedStage));
            }
        }
    }

    public bool IsModalVisible => ModalStage != UninstallModalStage.None;
    public bool IsConfirmStage => ModalStage == UninstallModalStage.ConfirmUninstall;
    public bool IsRunningStage => ModalStage == UninstallModalStage.RunningUninstall;
    public bool IsReviewLeftoversStage => ModalStage == UninstallModalStage.ReviewLeftovers;
    public bool IsCompletedStage => ModalStage == UninstallModalStage.Completed;

    public string ModalTitle
    {
        get => _modalTitle;
        set => SetProperty(ref _modalTitle, value);
    }

    public string ModalSubtitle
    {
        get => _modalSubtitle;
        set => SetProperty(ref _modalSubtitle, value);
    }

    public string ModalProgressText
    {
        get => _modalProgressText;
        set => SetProperty(ref _modalProgressText, value);
    }

    public bool ScanLeftoversAfterUninstall
    {
        get => _scanLeftoversAfterUninstall;
        set => SetProperty(ref _scanLeftoversAfterUninstall, value);
    }

    public bool PreferQuietUninstall
    {
        get => _preferQuietUninstall;
        set => SetProperty(ref _preferQuietUninstall, value);
    }

    public async Task InitializeAsync()
    {
        await LoadProgramsAsync();
    }

    private async Task RefreshActiveSectionAsync()
    {
        switch (ActiveSection)
        {
            case AppSection.Programs:
                await LoadProgramsAsync();
                break;
            case AppSection.WindowsApps:
                await LoadWindowsAppsAsync();
                break;
            case AppSection.SoftwareHealth:
                await RunHealthScanAsync();
                break;
        }
    }

    public async Task LoadProgramsAsync()
    {
        if (IsLoadingPrograms) return;
        IsLoadingPrograms = true;
        StatusMessage = "Scanning installed programs...";

        try
        {
            foreach (var old in _allPrograms)
                old.PropertyChanged -= Program_PropertyChanged;

            var items = await _programService.GetInstalledProgramsAsync();
            _allPrograms.Clear();
            _allPrograms.AddRange(items);

            foreach (var p in _allPrograms)
                p.PropertyChanged += Program_PropertyChanged;

            // Populate drives dropdown
            var drives = _allPrograms
                .Select(p => p.DriveRoot)
                .Where(d => !string.IsNullOrWhiteSpace(d))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(d => d)
                .ToList();

            DriveFilters.Clear();
            DriveFilters.Add("All drives");
            foreach (string d in drives)
                DriveFilters.Add(d);

            if (!DriveFilters.Contains(SelectedDrive))
                SelectedDrive = "All drives";

            // Top 3 Recently Installed
            RecentPrograms.Clear();
            foreach (var recent in _allPrograms
                .Where(p => p.InstallDate.HasValue)
                .OrderByDescending(p => p.InstallDate)
                .Take(3))
            {
                RecentPrograms.Add(recent);
            }

            ApplyProgramFilters();
            StatusMessage = $"Loaded {_allPrograms.Count} programs.";

            // Extract icons asynchronously off UI thread
            _ = _programService.PopulateMissingIconsAndSizesAsync(_allPrograms);
        }
        finally
        {
            IsLoadingPrograms = false;
        }
    }

    public async Task LoadWindowsAppsAsync()
    {
        if (IsLoadingWindowsApps) return;
        IsLoadingWindowsApps = true;
        StatusMessage = "Scanning Windows Apps...";

        try
        {
            foreach (var old in _allWindowsApps)
                old.PropertyChanged -= WindowsApp_PropertyChanged;

            var items = await _windowsAppsService.GetWindowsAppsAsync();
            _allWindowsApps.Clear();
            _allWindowsApps.AddRange(items);

            foreach (var a in _allWindowsApps)
                a.PropertyChanged += WindowsApp_PropertyChanged;

            RecentWindowsApps.Clear();
            foreach (var recent in _allWindowsApps
                .Where(a => a.InstallDate.HasValue)
                .OrderByDescending(a => a.InstallDate)
                .Take(3))
            {
                RecentWindowsApps.Add(recent);
            }

            ApplyWindowsAppFilters();
            StatusMessage = $"Loaded {_allWindowsApps.Count} Windows apps.";

            _ = _windowsAppsService.PopulateIconsAndSizesAsync(_allWindowsApps);
        }
        finally
        {
            IsLoadingWindowsApps = false;
        }
    }

    private void Program_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(InstalledProgram.IsSelected))
        {
            UpdateProgramSelectionStats();
            OnPropertyChanged(nameof(AllProgramsSelected));
        }
    }

    private void WindowsApp_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(WindowsAppItem.IsSelected))
        {
            UpdateWindowsAppSelectionStats();
            OnPropertyChanged(nameof(AllWindowsAppsSelected));
        }
    }

    private void UpdateProgramSelectionStats()
    {
        OnPropertyChanged(nameof(SelectedProgramsCount));
        OnPropertyChanged(nameof(ProgramsUninstallButtonText));
        RelayCommand.RaiseCanExecuteChanged();
    }

    private void UpdateWindowsAppSelectionStats()
    {
        OnPropertyChanged(nameof(SelectedWindowsAppsCount));
        OnPropertyChanged(nameof(WindowsAppsUninstallButtonText));
        RelayCommand.RaiseCanExecuteChanged();
    }

    private void ApplyFilters()
    {
        ApplyProgramFilters();
        ApplyWindowsAppFilters();
    }

    private void ApplyProgramFilters()
    {
        string q = SearchQuery.Trim();
        IEnumerable<InstalledProgram> query = _allPrograms;

        if (!string.IsNullOrEmpty(SelectedDrive) && SelectedDrive != "All drives")
            query = query.Where(p => string.Equals(p.DriveRoot, SelectedDrive, StringComparison.OrdinalIgnoreCase));

        if (!string.IsNullOrEmpty(q))
        {
            query = query.Where(p =>
                p.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                p.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        query = SelectedProgramSort switch
        {
            "Name (Z–A)" => query.OrderByDescending(p => p.DisplayName, StringComparer.OrdinalIgnoreCase),
            "Size (Largest)" => query.OrderByDescending(p => p.EstimatedSizeBytes).ThenBy(p => p.DisplayName),
            "Install Date (Newest)" => query.OrderByDescending(p => p.InstallDate ?? DateTime.MinValue).ThenBy(p => p.DisplayName),
            _ => query.OrderBy(p => p.DisplayName, StringComparer.OrdinalIgnoreCase)
        };

        FilteredPrograms.Clear();
        foreach (var item in query)
            FilteredPrograms.Add(item);

        OnPropertyChanged(nameof(TotalProgramsCount));
        OnPropertyChanged(nameof(AllProgramsSelected));
        UpdateProgramSelectionStats();
    }

    private void ApplyWindowsAppFilters()
    {
        string q = SearchQuery.Trim();
        IEnumerable<WindowsAppItem> query = _allWindowsApps;

        if (!string.IsNullOrEmpty(q))
        {
            query = query.Where(a =>
                a.DisplayName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                a.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        query = SelectedWindowsAppSort switch
        {
            "Name (Z–A)" => query.OrderByDescending(a => a.DisplayName, StringComparer.OrdinalIgnoreCase),
            "Size (Largest)" => query.OrderByDescending(a => a.EstimatedSizeBytes).ThenBy(a => a.DisplayName),
            "Install Date (Newest)" => query.OrderByDescending(a => a.InstallDate ?? DateTime.MinValue).ThenBy(a => a.DisplayName),
            _ => query.OrderBy(a => a.DisplayName, StringComparer.OrdinalIgnoreCase)
        };

        FilteredWindowsApps.Clear();
        foreach (var item in query)
            FilteredWindowsApps.Add(item);

        OnPropertyChanged(nameof(TotalWindowsAppsCount));
        OnPropertyChanged(nameof(AllWindowsAppsSelected));
        UpdateWindowsAppSelectionStats();
    }

    private void OpenProgramUninstallModal(List<InstalledProgram> targets)
    {
        if (targets.Count == 0) return;
        _pendingPrograms = targets;
        _pendingWindowsApps = [];

        ModalTitle = targets.Count == 1
            ? $"Uninstall {targets[0].DisplayName}?"
            : $"Uninstall {targets.Count} selected programs?";

        ModalSubtitle = targets.Count == 1
            ? $"Publisher: {(string.IsNullOrWhiteSpace(targets[0].Publisher) ? "Unknown" : targets[0].Publisher)}  •  Size: {targets[0].SizeDisplay}"
            : string.Join(", ", targets.Take(4).Select(t => t.DisplayName)) + (targets.Count > 4 ? $" +{targets.Count - 4} more" : string.Empty);

        ModalProgressText = string.Empty;
        ModalStage = UninstallModalStage.ConfirmUninstall;
    }

    private void OpenWindowsAppUninstallModal(List<WindowsAppItem> targets)
    {
        var removable = targets.Where(t => t.IsRemovable).ToList();
        if (removable.Count == 0) return;

        _pendingPrograms = [];
        _pendingWindowsApps = removable;

        ModalTitle = removable.Count == 1
            ? $"Uninstall {removable[0].DisplayName}?"
            : $"Uninstall {removable.Count} Windows apps?";

        ModalSubtitle = removable.Count == 1
            ? $"{removable[0].PackageFamilyName}  •  Size: {removable[0].SizeDisplay}"
            : string.Join(", ", removable.Take(4).Select(t => t.DisplayName)) + (removable.Count > 4 ? $" +{removable.Count - 4} more" : string.Empty);

        ModalProgressText = string.Empty;
        ModalStage = UninstallModalStage.ConfirmUninstall;
    }

    private async Task ExecutePendingUninstallAsync()
    {
        ModalStage = UninstallModalStage.RunningUninstall;
        DetectedLeftovers.Clear();

        if (_pendingPrograms.Count > 0)
        {
            int okCount = 0;
            var allLeftovers = new List<LeftoverItem>();
            var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (var prog in _pendingPrograms)
            {
                var preExeNames = _programService.CaptureInstalledExeNames(prog);
                ModalProgressText = $"Running uninstaller for {prog.DisplayName}...";
                var (ok, msg) = await _programService.RunUninstallerAsync(prog, PreferQuietUninstall);
                if (ok) okCount++;

                if (ScanLeftoversAfterUninstall)
                {
                    ModalProgressText = $"Deep scanning leftovers for {prog.DisplayName}...";
                    var found = await _programService.ScanLeftoversAsync(prog, preExeNames);
                    foreach (var item in found)
                    {
                        if (seenPaths.Add(item.Path))
                            allLeftovers.Add(item);
                    }
                }
            }

            await LoadProgramsAsync();

            if (ScanLeftoversAfterUninstall && allLeftovers.Count > 0)
            {
                foreach (var l in allLeftovers)
                    DetectedLeftovers.Add(l);

                int regCount = allLeftovers.Count(x => x.Kind is LeftoverKind.RegistryKey or LeftoverKind.RegistryValue or LeftoverKind.Service);
                int fileCount = allLeftovers.Count - regCount;
                long bytes = allLeftovers.Sum(x => x.SizeBytes);

                ModalTitle = $"{allLeftovers.Count} Leftover Item(s) Found";
                ModalSubtitle = $"{regCount} Registry/Service item(s)  •  {fileCount} File/Folder item(s)" +
                                (bytes > 0 ? $" ({SizeFormatter.FormatBytes(bytes)})" : string.Empty);
                ModalStage = UninstallModalStage.ReviewLeftovers;
            }
            else
            {
                ModalTitle = "Uninstall Complete";
                ModalSubtitle = $"{okCount} of {_pendingPrograms.Count} uninstaller(s) completed.";
                ModalProgressText = ScanLeftoversAfterUninstall
                    ? "No leftover files or registry entries were found."
                    : "Uninstallation finished.";
                ModalStage = UninstallModalStage.Completed;
            }
        }
        else if (_pendingWindowsApps.Count > 0)
        {
            int okCount = 0;
            string lastError = string.Empty;
            var allLeftovers = new List<LeftoverItem>();

            foreach (var app in _pendingWindowsApps)
            {
                ModalProgressText = $"Removing {app.DisplayName}...";
                var (ok, msg) = await _windowsAppsService.UninstallAppAsync(app);
                if (ok)
                {
                    okCount++;
                    if (ScanLeftoversAfterUninstall)
                    {
                        var found = await _windowsAppsService.ScanAppLeftoversAsync(app);
                        allLeftovers.AddRange(found);
                    }
                }
                else
                {
                    lastError = msg;
                }
            }

            await LoadWindowsAppsAsync();

            if (ScanLeftoversAfterUninstall && allLeftovers.Count > 0)
            {
                foreach (var l in allLeftovers)
                    DetectedLeftovers.Add(l);

                ModalTitle = $"{allLeftovers.Count} Leftover Folder(s) Found";
                ModalSubtitle = $"Residual Windows App package data ({SizeFormatter.FormatBytes(allLeftovers.Sum(x => x.SizeBytes))}).";
                ModalStage = UninstallModalStage.ReviewLeftovers;
            }
            else
            {
                ModalTitle = okCount > 0 ? "Windows App Removed" : "Removal Failed";
                ModalSubtitle = $"{okCount} of {_pendingWindowsApps.Count} app(s) removed.";
                ModalProgressText = string.IsNullOrEmpty(lastError)
                    ? "No leftover app data folders found."
                    : lastError;
                ModalStage = UninstallModalStage.Completed;
            }
        }
    }

    private async Task ExecuteLeftoverCleanupAsync()
    {
        ModalStage = UninstallModalStage.RunningUninstall;
        ModalProgressText = "Removing selected leftover files and registry entries...";

        var (removed, freed, failed) = await _programService.CleanLeftoversAsync(DetectedLeftovers);
        await LoadProgramsAsync();

        ModalTitle = "Leftovers Cleaned";
        ModalSubtitle = $"Removed {removed} leftover item(s) • Freed {SizeFormatter.FormatBytes(freed)}";
        ModalProgressText = failed > 0
            ? $"{failed} item(s) were in use or required administrator privileges."
            : "All selected leftovers were removed cleanly.";
        ModalStage = UninstallModalStage.Completed;
    }

    private void HealthModule_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(HealthModuleItem.IsEnabled) ||
            e.PropertyName == nameof(HealthModuleItem.IssueCount))
        {
            UpdateHealthSelectionStats();
        }
    }

    private void HealthFindings_CollectionChanged(object? sender, System.Collections.Specialized.NotifyCollectionChangedEventArgs e)
    {
        if (e.OldItems is not null)
        {
            foreach (HealthFindingItem old in e.OldItems)
                old.PropertyChanged -= HealthFinding_PropertyChanged;
        }
        if (e.NewItems is not null)
        {
            foreach (HealthFindingItem item in e.NewItems)
                item.PropertyChanged += HealthFinding_PropertyChanged;
        }
        UpdateHealthSelectionStats();
    }

    private void HealthFinding_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(HealthFindingItem.IsSelected))
        {
            if (sender is HealthFindingItem item)
            {
                var owner = HealthModules.FirstOrDefault(m => m.Category == item.Category);
                owner?.RefreshCounts();
            }
            UpdateHealthSelectionStats();
        }
    }

    private void UpdateHealthSelectionStats()
    {
        OnPropertyChanged(nameof(TotalHealthIssues));
        OnPropertyChanged(nameof(SelectedHealthIssuesCount));
        OnPropertyChanged(nameof(FixHealthButtonText));
        OnPropertyChanged(nameof(CanFixHealth));
        RelayCommand.RaiseCanExecuteChanged();
    }

    private async Task RunHealthScanAsync()
    {
        if (IsBusyHealth) return;
        IsScanningHealth = true;
        HasScannedHealth = false;
        HealthStatusMetric = "Scanning...";
        HealthSummaryHeadline = "Scanning system";
        HealthSummaryDetail = "Inspecting leftover traces, redundant files, startup items, permissions, notifications, and uninstall integrity...";

        try
        {
            if (_allPrograms.Count == 0)
                await LoadProgramsAsync();
            if (_allWindowsApps.Count == 0)
                await LoadWindowsAppsAsync();

            var progress = new Progress<string>(msg =>
            {
                StatusMessage = msg;
                HealthSummaryDetail = msg;
            });

            await _healthService.ScanModulesAsync(HealthModules, _allPrograms, _allWindowsApps, progress);

            _lastHealthScanTime = DateTime.Now;
            HasScannedHealth = true;

            int issues = TotalHealthIssues;
            int selected = SelectedHealthIssuesCount;
            long selectedBytes = HealthModules.Where(m => m.IsEnabled).Sum(m => m.RecoverableBytes);

            UpdateHealthSelectionStats();

            if (issues == 0)
            {
                HealthStatusMetric = "0 issues found";
                HealthSummaryHeadline = "Your software looks healthy";
                HealthSummaryDetail = $"Last scanned at {_lastHealthScanTime:HH:mm}. No cleanup actions needed.";
            }
            else
            {
                HealthStatusMetric = selected > 0
                    ? $"{selected} issue(s) to fix"
                    : $"{issues} optional item(s)";
                HealthSummaryHeadline = selectedBytes > 0
                    ? $"{SizeFormatter.FormatBytes(selectedBytes)} recoverable ({issues} total)"
                    : $"{issues} total item(s) detected";
                HealthSummaryDetail = "Check modules or expand items on the left to customize, then click Fix Selected.";
            }

            StatusMessage = $"Software Health scan finished: {selected} selected ({issues} total found).";
        }
        finally
        {
            IsScanningHealth = false;
        }
    }

    private async Task ApplyHealthFixesAsync()
    {
        if (IsBusyHealth || SelectedHealthIssuesCount == 0) return;
        IsFixingHealth = true;
        HealthStatusMetric = "Fixing...";
        HealthSummaryHeadline = "Applying selected fixes";
        HealthSummaryDetail = "Cleaning selected items...";
        StatusMessage = "Applying selected Software Health fixes...";

        try
        {
            var progress = new Progress<string>(msg =>
            {
                StatusMessage = msg;
                HealthSummaryDetail = msg;
            });

            var (fixedCount, freedBytes, failedCount) = await _healthService.ApplyFixesAsync(HealthModules, progress);
            await Task.Delay(120);

            UpdateHealthSelectionStats();

            int remaining = TotalHealthIssues;
            HealthStatusMetric = remaining == 0
                ? "All fixed!"
                : $"{remaining} remaining";

            if (fixedCount > 0)
            {
                HealthSummaryHeadline = freedBytes > 0
                    ? $"Fixed {fixedCount} • Freed {SizeFormatter.FormatBytes(freedBytes)}"
                    : $"Fixed {fixedCount} item(s)";
            }
            else
            {
                HealthSummaryHeadline = "No items modified";
            }

            HealthSummaryDetail = failedCount > 0
                ? (IsAdministrator
                    ? $"{failedCount} item(s) are currently in use by running apps and were skipped."
                    : $"{failedCount} item(s) could not be modified (in use or requires Administrator privileges — try Run as Admin).")
                : "Selected optimizations were applied cleanly. Click Scan Now anytime to re-check.";

            StatusMessage = $"Fixed {fixedCount} item(s)" +
                            (freedBytes > 0 ? $", freed {SizeFormatter.FormatBytes(freedBytes)}" : string.Empty) +
                            (failedCount > 0 ? $" ({failedCount} skipped/locked)." : ".");
        }
        finally
        {
            IsFixingHealth = false;
        }
    }

    private static void RestartAsAdministrator()
    {
        try
        {
            string? exe = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exe)) return;
            Process.Start(new ProcessStartInfo(exe)
            {
                UseShellExecute = true,
                Verb = "runas"
            });
            Application.Current.Shutdown();
        }
        catch
        {
            // User declined UAC prompt
        }
    }
}
