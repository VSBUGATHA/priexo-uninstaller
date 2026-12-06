# Priexo Uninstaller

An open-source, fast, and lightweight Windows application uninstaller and leftover cleaner built with C# and WPF (.NET 10), featuring a clean dark interface inspired by [Roomy](https://github.com/krezio/roomy)'s visual design, color tokens, and virtualized WPF performance.

## Features

Priexo Uninstaller focuses strictly on streamlined app removal and software hygiene without bloat, ads, telemetry, or upsells:

1. **Programs (All)**
   - Lists all installed Win32/Desktop programs with real extracted icons, publisher, version, size, and install date.
   - Filter by drive and sort by Name, Size, or Install Date, with live search.
   - Single-item or batch uninstallation followed by a read-only **Leftover Scanner** (install directories, AppData/ProgramData traces, Start Menu/Desktop shortcuts, and residual registry keys) with user review before deletion.

2. **Software Health**
   - Includes 8 targeted hygiene modules (with no software updater/outdated software checks):
     - **Uninstallation Leftovers** — Empty leftover app folders
     - **Software Redundant Files** — Stale temp files and crash dumps
     - **Software Hibernation** — Disable non-essential auto-start entries cleanly via `StartupApproved`
     - **Software Permissions** — Review and deny unneeded capability consent permissions
     - **Disturbing Notifications** — Silence noisy app toast notifications
     - **Programs with Uninstall Issues** — Clean broken/orphaned Uninstall registry entries
     - **Installation Files** — Remove leftover `.msi`/`.msp` installer packages
     - **Malicious Software & Extensions** — Detect suspicious temp-path startup entries
   - Every scan is read-only until you expand, review, and click **Fix Selected**.

3. **Windows Apps (All)**
   - Lists all user-installed Microsoft Store / UWP / MSIX apps with localized display names, manifest logos, sizes, and install dates.
   - Supports single or batch removal via `Remove-AppxPackage` and cleans leftover package data folders.
   - Protects critical inbox store/installer dependencies from accidental removal.

## Design & Performance

- **Roomy-Inspired Dark Palette & UI**: `#111113` canvas, `#18181B` cards, `#222226` elevated surfaces, `#6EDC9C` mint accent, `#F4F4F5` typography, custom `WindowChrome` title bar, and `#B8000000` modal dialogs.
- **Native WPF Performance**: Frozen brushes and `BitmapSource` icons, background thread enumeration, and `VirtualizingPanel` recycling for smooth scrolling.
- **Safety Guards**: Built-in `SafetyGuard` prevents recursive deletion of Windows system directories, drive roots, and personal user folders (`Desktop`, `Documents`, `Pictures`, `Videos`, `Music`, `Downloads`).

## Building from Source

### Prerequisites
- Windows 10/11 (x64)
- [.NET 10 SDK](https://dotnet.microsoft.com/) (with Windows Desktop runtime)

### Build & Run
```powershell
dotnet build PriexoUninstaller.csproj -c Release
dotnet run --project PriexoUninstaller.csproj -c Release
```

### Publish Single-File Executable
```powershell
dotnet publish PriexoUninstaller.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o publish
```

## License

MIT License — see [LICENSE](LICENSE).
