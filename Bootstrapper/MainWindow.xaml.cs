using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;

namespace OreoBootstrap;

public partial class MainWindow : Window
{
    private readonly CancellationTokenSource _cts = new();
    private string? _entryExe;
    private bool _done;
    private Exception? _lastError;

    public MainWindow()
    {
        InitializeComponent();
        Loaded += async (_, _) => await StartAsync();
        Closing += (_, _) => { if (!_done) _cts.Cancel(); };
    }

    private void TitleBar_Drag(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left) DragMove();
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private async Task StartAsync()
    {
        var progress = new Progress<(string text, int pct)>(p =>
        {
            Status.Text = p.text;
            if (p.pct >= 0) Bar.Value = p.pct > 100 ? 100 : p.pct;
        });

        try
        {
            var manifest = await Task.Run(() => Installer.RunInstallAsync(progress, _cts.Token), _cts.Token);
            _entryExe = Path.Combine(Installer.InstallDir, manifest.entry ?? "OreoUI.exe");
            _done = true;

            Headline.Text = "Oreo is ready to launch";
            Status.Text = $"Installed to {Installer.InstallDir}";
            Bar.Value = 100;
            ActionBtn.Content = "Launch Oreo";
            ActionBtn.Style = (Style)FindResource("AccentButton");
        }
        catch (OperationCanceledException)
        {
            Close();
        }
        catch (Exception ex)
        {
            _done = true;
            Headline.Text = "Something went wrong";
            Status.Foreground = new SolidColorBrush(Color.FromRgb(0xF0, 0x78, 0x78));
            Status.Text = ex.Message;
            ActionBtn.Content = "Show details";
            _lastError = ex;
        }
    }

    private void Action_Click(object sender, RoutedEventArgs e)
    {
        if (!_done)
        {
            _cts.Cancel();
            return;
        }

        if (_lastError is not null)
        {
            string detail = FormatError(_lastError);
            try { Clipboard.SetText(detail); } catch { }
            MessageBox.Show(this,
                detail + "\n\n(The full error above has been copied to your clipboard.)",
                "Oreo install error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            return;
        }

        if (_entryExe is not null && File.Exists(_entryExe))
        {
            try
            {
                Process.Start(new ProcessStartInfo(_entryExe)
                {
                    UseShellExecute = true,
                    WorkingDirectory = Installer.InstallDir
                });
            }
            catch {  }
        }
        Close();
    }

    private static string FormatError(Exception ex)
    {
        var sb = new System.Text.StringBuilder();
        var cur = ex;
        int depth = 0;
        while (cur is not null && depth < 5)
        {
            if (depth > 0) sb.AppendLine().AppendLine("Caused by:");
            sb.Append(cur.GetType().Name).Append(": ").AppendLine(cur.Message);
            if (!string.IsNullOrWhiteSpace(cur.StackTrace)) sb.AppendLine(cur.StackTrace);
            cur = cur.InnerException;
            depth++;
        }
        return sb.ToString().TrimEnd();
    }
}
