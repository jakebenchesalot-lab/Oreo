# Oreo Bootstrapper

Lightweight .NET Framework 4.8 WPF installer (`Oreo-Setup.exe`) for Oreo.

## What It Does

1. Checks and installs missing runtime prerequisites (VC++ Redistributables, WebView2, .NET Desktop Runtime 8.0 x64).
2. Creates the install layout under `%LOCALAPPDATA%\Oreo` (`autoexec`, `scripts`, `workspace`, `bin`, `runtimes\win-x64\native`).
3. Downloads `OreoUI.exe` into `%LOCALAPPDATA%\Oreo\OreoUI.exe`.
4. Creates the `Oreo` desktop shortcut (`%USERPROFILE%\Desktop\Oreo.lnk`).
5. Launches `OreoUI.exe`.

## Build

Requires the .NET SDK (with .NET Framework 4.8 targeting pack) on Windows:

```powershell
dotnet build Bootstrapper.csproj -c Release
```

Output binary: `bin\Release\net48\Oreo-Setup.exe`
