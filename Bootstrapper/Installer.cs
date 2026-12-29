using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace OreoBootstrap;

internal static class Installer
{
    private const string BaseUrl = "https://Oreo.yk946255.workers.dev/dl";
    private const string AppFolderName = "Oreo";

    [DataContract]
    public sealed class ManifestFile
    {
        [DataMember(Name = "path")] public string path { get; set; } = string.Empty;
        [DataMember(Name = "size")] public long size { get; set; }
        [DataMember(Name = "sha256")] public string? sha256 { get; set; }
        [DataMember(Name = "gz", EmitDefaultValue = false)] public bool gz { get; set; }
        [DataMember(Name = "parts", EmitDefaultValue = false)] public int parts { get; set; }
    }

    [DataContract]
    public sealed class Manifest
    {
        [DataMember(Name = "app")] public string? app { get; set; }
        [DataMember(Name = "entry")] public string? entry { get; set; }
        [DataMember(Name = "files")] public ManifestFile[] files { get; set; } = new ManifestFile[0];
        [DataMember(Name = "dirs")] public string[]? dirs { get; set; }
    }

    public static string InstallDir =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), AppFolderName);

    private sealed class Prerequisite
    {
        public string Name { get; set; } = string.Empty;
        public string Url { get; set; } = string.Empty;
        public string FileName { get; set; } = string.Empty;
        public string Arguments { get; set; } = string.Empty;
        public Func<bool> IsInstalled { get; set; } = () => false;
    }

    public static async Task<Manifest> RunInstallAsync(IProgress<(string text, int pct)> progress, CancellationToken ct)
    {
        PrepareExistingInstall(progress);

        Directory.CreateDirectory(InstallDir);

        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;

        using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(10) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("Oreo-Setup/1.2");

        await InstallPrerequisitesAsync(http, progress, ct);

        const string uiUrl = "https://github.com/jakebenchesalot-lab/Oreo/releases/latest/download/OreoUI.exe";
        var defaultDirs = new[] { "autoexec", "scripts", "workspace", "bin", @"runtimes\win-x64\native" };
        foreach (var d in defaultDirs)
            Directory.CreateDirectory(Path.Combine(InstallDir, d));

        string destPath = Path.Combine(InstallDir, "OreoUI.exe");
        string tmpPath = destPath + ".tmp";
        progress.Report(("Downloading OreoUI.exe...", 35));

        await WithRetry(async (attempt) =>
        {
            using var resp = await http.GetAsync(uiUrl, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            resp.EnsureSuccessStatusCode();
            long? total = resp.Content.Headers.ContentLength;
            using var src = await resp.Content.ReadAsStreamAsync().ConfigureAwait(false);
            using (var dst = new FileStream(tmpPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true))
            {
                var buffer = new byte[81920];
                long readTotal = 0;
                int n;
                while ((n = await src.ReadAsync(buffer, 0, buffer.Length, ct).ConfigureAwait(false)) > 0)
                {
                    await dst.WriteAsync(buffer, 0, n, ct).ConfigureAwait(false);
                    readTotal += n;
                    if (total.HasValue && total.Value > 0)
                    {
                        int pct = 35 + (int)(readTotal * 60 / total.Value);
                        progress.Report(($"Downloading OreoUI.exe... {pct}%", Math.Min(pct, 95)));
                    }
                }
            }
            if (File.Exists(destPath)) File.Delete(destPath);
            File.Move(tmpPath, destPath);
            return true;
        }, "download OreoUI.exe", ct);

        progress.Report(("Creating desktop shortcut...", 97));
        try
        {
            CreateDesktopShortcut(destPath, InstallDir, "Oreo");
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Shortcut creation warning: {ex.Message}");
        }

        progress.Report(("Finishing setup...", 100));
        return new Manifest
        {
            app = "Oreo",
            entry = "OreoUI.exe",
            files = new[] { new ManifestFile { path = "OreoUI.exe" } }
        };

#pragma warning disable CS0162
        Manifest manifest = new Manifest();
        long totalBytes = 0;
        long doneBytes = 0;
        int fileNo = 0;

        foreach (var file in manifest.files)
        {
            ct.ThrowIfCancellationRequested();
            fileNo++;
            string dest = Path.Combine(InstallDir, file.path.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(dest)!);

            if (File.Exists(dest))
            {
                var fi = new FileInfo(dest);
                if (fi.Length == file.size &&
                    (file.sha256 is null || string.Equals(Sha256(dest), file.sha256, StringComparison.OrdinalIgnoreCase)))
                {
                    doneBytes += file.size;
                    int overallPct = 30 + (int)(doneBytes * 65 / Math.Max(1, totalBytes));
                    progress.Report(($"Skipping {Path.GetFileName(file.path)} (already installed)",
                        Math.Min(95, overallPct)));
                    continue;
                }
            }

            int dlPct = 30 + (int)(doneBytes * 65 / Math.Max(1, totalBytes));
            progress.Report(($"Downloading {Path.GetFileName(file.path)} ({fileNo}/{manifest.files.Length})",
                Math.Min(95, dlPct)));

            try
            {
                string baseUrl = $"{BaseUrl}/files/{EncodePath(file.path)}" + (file.gz ? ".gz" : "");
                string niceName = Path.GetFileName(file.path);
                await WithRetry(async _ =>
                {
                    if (file.parts > 0)
                    {
                        await DownloadPartsAsync(http, baseUrl, file.parts, file.gz, dest, niceName, progress, ct);
                    }
                    else if (file.gz)
                    {
                        progress.Report(($"Downloading {niceName} ({fileNo}/{manifest.files.Length})", dlPct));
                        await DownloadAndGunzipAsync(http, baseUrl, dest, ct);
                    }
                    else
                    {
                        await DownloadFileAsync(http, baseUrl, dest, ct);
                    }
                    return true;
                }, $"download {niceName}", ct);

                if (file.sha256 is not null &&
                    !string.Equals(Sha256(dest), file.sha256, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        $"Checksum mismatch for {file.path} -- the download was corrupted or tampered with. Try installing again.");
                }
            }
            catch (Exception ex)
            {
                throw new InvalidOperationException(
                    $"Failed to download {file.path}: {ex.Message}\n\n" +
                    "Check your internet connection or antivirus (some AVs block downloads of .exe / .dll files silently).", ex);
            }

            doneBytes += file.size;
            int instPct = 30 + (int)(doneBytes * 65 / Math.Max(1, totalBytes));
            progress.Report(($"Installed {Path.GetFileName(file.path)} ({fileNo}/{manifest.files.Length})",
                Math.Min(95, instPct)));
        }

        string entry = manifest.entry ?? "OreoUI.exe";
        string exePath = Path.Combine(InstallDir, entry);
        progress.Report(("Creating desktop shortcutâ€¦", 97));
        try
        {
            CreateDesktopShortcut(exePath, InstallDir, "Oreo");
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Shortcut creation warning: {ex.Message}");
        }

        progress.Report(("Configuring Windows Defender exclusionâ€¦", 99));
        try
        {
            EnsureDefenderExclusion(InstallDir);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Defender exclusion warning: {ex.Message}");
        }

        progress.Report(("Installation complete", 100));
        return manifest;
    }

    private static void EnsureDefenderExclusion(string installDir)
    {
        if (IsAlreadyExcluded(installDir))
            return;

        string ps =
            $"try {{ Add-MpPreference -ExclusionPath '{installDir.Replace("'", "''")}' -ErrorAction Stop }} catch {{}};" +
            "try { Add-MpPreference -ExclusionProcess 'OreoUI.exe' -ErrorAction Stop } catch {};" +
            "try { Add-MpPreference -ExclusionProcess 'decompiler.exe' -ErrorAction Stop } catch {}";

        var psi = new ProcessStartInfo("powershell.exe")
        {
            Arguments      = $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"{ps}\"",
            UseShellExecute = true,     // required for the runas verb below
            Verb            = "runas",  // triggers the UAC prompt
            WindowStyle     = ProcessWindowStyle.Hidden,
            CreateNoWindow  = true
        };

        try
        {
            using var proc = Process.Start(psi);
            proc?.WaitForExit(10000);
        }
        catch (System.ComponentModel.Win32Exception)
        {
            Debug.WriteLine("User declined UAC for Defender exclusion; skipping.");
        }
    }

    private static void PrepareExistingInstall(IProgress<(string text, int pct)> progress)
    {
        progress.Report(("Preparing environmentâ€¦", 2));

        foreach (var name in new[] { "Oreo", "decompiler" })
        {
            try
            {
                foreach (var p in Process.GetProcessesByName(name))
                {
                    try
                    {
                        p.Kill();
                        p.WaitForExit(3000);
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }
            catch { }
        }

        Directory.CreateDirectory(InstallDir);

        RunTool("icacls.exe", $"\"{InstallDir}\" /reset /T /C /Q");
        RunTool("icacls.exe", $"\"{InstallDir}\" /grant \"*S-1-1-0:(OI)(CI)(F)\" /T /C /Q");
    }

    private static void TryPurgeTree(string root)
    {
        try
        {
            foreach (var f in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            {
                try { File.SetAttributes(f, FileAttributes.Normal); } catch { }
                try { File.Delete(f); } catch { }
            }
        }
        catch { }
    }

    private static void RunTool(string exe, string args)
    {
        try
        {
            var psi = new ProcessStartInfo(exe, args)
            {
                UseShellExecute = false,
                CreateNoWindow  = true,
                WindowStyle     = ProcessWindowStyle.Hidden,
                RedirectStandardOutput = true,
                RedirectStandardError  = true,
            };
            using var proc = Process.Start(psi);
            if (proc == null) return;
            proc.StandardOutput.ReadToEnd();
            proc.StandardError.ReadToEnd();
            proc.WaitForExit(30000);
        }
        catch { }
    }

    private static bool IsAlreadyExcluded(string installDir)
    {
        try
        {
            var psi = new ProcessStartInfo("powershell.exe")
            {
                Arguments              = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command " +
                                         "\"(Get-MpPreference).ExclusionPath -join '|'\"",
                RedirectStandardOutput = true,
                RedirectStandardError  = true,
                UseShellExecute        = false,
                CreateNoWindow         = true
            };

            using var proc = Process.Start(psi);
            if (proc == null) return false;
            string output = proc.StandardOutput.ReadToEnd();
            proc.WaitForExit(5000);

            return output
                .Split('|')
                .Any(p => string.Equals(p.Trim().TrimEnd('\\'),
                                        installDir.TrimEnd('\\'),
                                        StringComparison.OrdinalIgnoreCase));
        }
        catch { return false; }
    }

    private static async Task InstallPrerequisitesAsync(HttpClient http, IProgress<(string text, int pct)> progress, CancellationToken ct)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "Oreo_Prerequisites");
        Directory.CreateDirectory(tempDir);

        var prereqs = new List<Prerequisite>
        {
            new Prerequisite
            {
                Name = "Visual C++ 2015-2022 (x64)",
                Url = "https://aka.ms/vs/17/release/vc_redist.x64.exe",
                FileName = "vc_redist.x64.exe",
                Arguments = "/install /quiet /norestart",
                IsInstalled = () =>
                {
                    try
                    {
                        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\X64");
                        if (key?.GetValue("Installed") is int val && val == 1) return true;

                        string sys32 = Environment.GetFolderPath(Environment.SpecialFolder.System);
                        if (File.Exists(Path.Combine(sys32, "vcruntime140.dll")) &&
                            File.Exists(Path.Combine(sys32, "vcruntime140_1.dll")) &&
                            File.Exists(Path.Combine(sys32, "msvcp140.dll")))
                            return true;
                    }
                    catch { }
                    return false;
                }
            },
            new Prerequisite
            {
                Name = "Visual C++ 2015-2022 (x86)",
                Url = "https://aka.ms/vs/17/release/vc_redist.x86.exe",
                FileName = "vc_redist.x86.exe",
                Arguments = "/install /quiet /norestart",
                IsInstalled = () =>
                {
                    try
                    {
                        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\WOW6432Node\Microsoft\VisualStudio\14.0\VC\Runtimes\X86");
                        if (key?.GetValue("Installed") is int val && val == 1) return true;

                        string sysWow = Environment.GetFolderPath(Environment.SpecialFolder.SystemX86);
                        if (File.Exists(Path.Combine(sysWow, "vcruntime140.dll")) &&
                            File.Exists(Path.Combine(sysWow, "msvcp140.dll")))
                            return true;
                    }
                    catch { }
                    return false;
                }
            },
            new Prerequisite
            {
                Name = "Microsoft Edge WebView2 Runtime",
                Url = "https://go.microsoft.com/fwlink/p/?LinkId=2124703",
                FileName = "MicrosoftEdgeWebview2Setup.exe",
                Arguments = "/silent /install",
                IsInstalled = () =>
                {
                    try
                    {
                        string[] keys = new[]
                        {
                            @"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-F500-4197-A866-2C2277EC066E}",
                            @"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-F500-4197-A866-2C2277EC066E}"
                        };
                        foreach (var k in keys)
                        {
                            using var key = Registry.LocalMachine.OpenSubKey(k) ?? Registry.CurrentUser.OpenSubKey(k);
                            if (key != null)
                            {
                                var pv = key.GetValue("pv") as string;
                                if (!string.IsNullOrWhiteSpace(pv) && pv != "0.0.0.0")
                                    return true;
                            }
                        }
                    }
                    catch { }
                    return false;
                }
            },
            new Prerequisite
            {
                Name = "Microsoft .NET Desktop Runtime 8.0 (x64)",
                Url = "https://aka.ms/dotnet/8.0/windowsdesktop-runtime-win-x64.exe",
                FileName = "windowsdesktop-runtime-8.0-win-x64.exe",
                Arguments = "/install /quiet /norestart",
                IsInstalled = () =>
                {
                    try
                    {
                        string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
                        string desktopPath = Path.Combine(pf, "dotnet", "shared", "Microsoft.WindowsDesktop.App");
                        if (Directory.Exists(desktopPath))
                        {
                            var dirs = Directory.GetDirectories(desktopPath);
                            if (dirs.Any(d =>
                            {
                                string name = Path.GetFileName(d);
                                return int.TryParse(name.Split('.')[0], out int major) && major >= 8;
                            }))
                            {
                                return true;
                            }
                        }

                        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\dotnet\Setup\InstalledVersions\x64\sharedhost");
                        if (key != null)
                        {
                            string? p = key.GetValue("Path") as string;
                            if (!string.IsNullOrEmpty(p))
                            {
                                string sharedDesktop = Path.Combine(p, "shared", "Microsoft.WindowsDesktop.App");
                                if (Directory.Exists(sharedDesktop) && Directory.GetDirectories(sharedDesktop).Any(d =>
                                        int.TryParse(Path.GetFileName(d).Split('.')[0], out int major) && major >= 8))
                                    return true;
                            }
                        }
                    }
                    catch { }
                    return false;
                }
            }
        };

        for (int i = 0; i < prereqs.Count; i++)
        {
            ct.ThrowIfCancellationRequested();
            var p = prereqs[i];
            int stagePct = (int)((i + 1) * 30.0 / prereqs.Count);

            if (p.IsInstalled())
            {
                progress.Report(($"Skipping {p.Name} (already installed)", stagePct));
                await Task.Delay(100, ct);
                continue;
            }

            progress.Report(($"Downloading {p.Name}â€¦", stagePct));
            string downloadPath = Path.Combine(tempDir, p.FileName);
            try
            {
                await DownloadFileAsync(http, p.Url, downloadPath, ct);

                progress.Report(($"Installing {p.Name}â€¦", stagePct));
                var psi = new ProcessStartInfo
                {
                    FileName = downloadPath,
                    Arguments = p.Arguments,
                    UseShellExecute = true,
                    CreateNoWindow = true,
                    WindowStyle = ProcessWindowStyle.Hidden
                };

                using var proc = Process.Start(psi);
                if (proc != null)
                {
                    await Task.Run(() => proc.WaitForExit(), ct);
                }
            }
            catch (Exception ex)
            {
                Debug.WriteLine($"Prerequisite {p.Name} installation note: {ex.Message}");
            }
        }
    }

    private static Manifest CreateFallbackManifest()
    {
        return new Manifest
        {
            app = "Oreo",
            entry = "OreoUI.exe",
            dirs = new[] { "autoexec", "scripts", "workspace", "runtimes" },
            files = new ManifestFile[0]
        };
    }

    private static Manifest? Deserialize(string json)
    {
        var serializer = new DataContractJsonSerializer(typeof(Manifest));
        using var ms = new MemoryStream(Encoding.UTF8.GetBytes(json));
        return serializer.ReadObject(ms) as Manifest;
    }

    private static async Task<string> GetStringAsync(HttpClient http, string url, CancellationToken ct)
    {
        using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseContentRead, ct);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadAsStringAsync();
    }

    private static async Task DownloadFileAsync(HttpClient http, string url, string dest, CancellationToken ct)
    {
        string tmp = dest + ".part";
        using (var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct))
        {
            resp.EnsureSuccessStatusCode();
            using var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None);
            await resp.Content.CopyToAsync(fs);
        }
        if (File.Exists(dest)) File.Delete(dest);
        File.Move(tmp, dest);
    }

    private static async Task DownloadAndGunzipAsync(HttpClient http, string url, string dest, CancellationToken ct)
    {
        string tmp = dest + ".part";
        using (var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct))
        {
            resp.EnsureSuccessStatusCode();
            using var netStream = await resp.Content.ReadAsStreamAsync();
            using var gz = new System.IO.Compression.GZipStream(netStream, System.IO.Compression.CompressionMode.Decompress);
            using var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None);
            await gz.CopyToAsync(fs, 81920, ct);
        }
        if (File.Exists(dest)) File.Delete(dest);
        File.Move(tmp, dest);
    }

    private static async Task DownloadPartsAsync(
        HttpClient http, string baseUrl, int parts, bool gz, string dest,
        string niceName, IProgress<(string text, int pct)> progress, CancellationToken ct)
    {
        string tmp = dest + ".part";
        string joined = tmp + ".joined";
        using (var jfs = new FileStream(joined, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            for (int i = 0; i < parts; i++)
            {
                ct.ThrowIfCancellationRequested();
                progress.Report(($"Downloading {niceName} â€” chunk {i + 1}/{parts}", -1));
                string partUrl = $"{baseUrl}.p{i}";
                using var resp = await http.GetAsync(partUrl, HttpCompletionOption.ResponseHeadersRead, ct);
                resp.EnsureSuccessStatusCode();
                using var s = await resp.Content.ReadAsStreamAsync();
                await s.CopyToAsync(jfs, 81920, ct);
            }
        }

        if (gz)
        {
            progress.Report(($"Decompressing {niceName}â€¦", -1));
            using (var jin = new FileStream(joined, FileMode.Open, FileAccess.Read, FileShare.None))
            using (var gzs = new System.IO.Compression.GZipStream(jin, System.IO.Compression.CompressionMode.Decompress))
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                await gzs.CopyToAsync(fs, 81920, ct);
            }
            File.Delete(joined);
        }
        else
        {
            if (File.Exists(tmp)) File.Delete(tmp);
            File.Move(joined, tmp);
        }

        if (File.Exists(dest)) File.Delete(dest);
        File.Move(tmp, dest);
    }

    private static async Task<T> WithRetry<T>(Func<int, Task<T>> op, string label, CancellationToken ct)
    {
        Exception? last = null;
        int[] delays = { 1000, 2000, 4000 };
        for (int i = 0; i < delays.Length; i++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                return await op(i);
            }
            catch (OperationCanceledException) { throw; }
            catch (HttpRequestException ex) when (IsPermanent(ex))
            {
                throw;
            }
            catch (Exception ex)
            {
                last = ex;
                Debug.WriteLine($"[retry] {label} attempt {i + 1} failed: {ex.Message}");
                if (i == delays.Length - 1) break;
                try { await Task.Delay(delays[i], ct); } catch (OperationCanceledException) { throw; }
            }
        }
        throw last ?? new InvalidOperationException($"{label} failed after retries.");
    }

    private static bool IsPermanent(HttpRequestException ex)
    {
#if NET5_0_OR_GREATER
        var code = ex.StatusCode;
        if (code is null) return false;
        int c = (int)code;
        return c >= 400 && c < 500 && c != 408 && c != 429;
#else
        return false;
#endif
    }

    private static string EncodePath(string relPath) =>
        string.Join("/", relPath.Split('/').Select(Uri.EscapeDataString));

    private static string Sha256(string path)
    {
        using var sha = SHA256.Create();
        using var fs = File.OpenRead(path);
        return BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", string.Empty).ToLowerInvariant();
    }

    public static void CreateDesktopShortcut(string targetPath, string workingDir, string name)
    {
        string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        string lnk = Path.Combine(desktop, name + ".lnk");
        Type shellType = Type.GetTypeFromProgID("WScript.Shell")
            ?? throw new InvalidOperationException("Windows Script Host is unavailable.");
        dynamic shell = Activator.CreateInstance(shellType)!;
        try
        {
            dynamic sc = shell.CreateShortcut(lnk);
            sc.TargetPath = targetPath;
            sc.WorkingDirectory = workingDir;
            sc.IconLocation = targetPath + ",0";
            sc.Description = "Oreo";
            sc.Save();
        }
        finally
        {
            System.Runtime.InteropServices.Marshal.FinalReleaseComObject(shell);
        }
    }
}
